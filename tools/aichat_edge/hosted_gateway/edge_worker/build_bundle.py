#!/usr/bin/env python3
"""Generate bundled static assets and discovery manifests for the Cloudflare Worker edge layer.

Reads canonical source files without modifying them:
  - hosted_gateway/web_pages.py (UI HTML)
  - hosted_gateway/proxy.mjs (localhost universal desktop proxy)
  - run.sh (cross-platform bootstrapper)
  - hosted_gateway/discovery.py (x402 v2, A2A, OpenAPI 3.1, MCP, llms.txt, Schema V2)
  - hosted_gateway/server.py (OpenRouter models & endpoints catalog)

Enhances bundled outputs with Protocol Swarm D + Wave #4 Conversion Upgrades:
  - Live /pricing page (HTML + JSON + Markdown) wired to Holosol Stripe Card/Link Checkout & USDC packs
  - One unmistakable Pro Key CTA beside the composer on / + Holosol hs_<token> prepaid API key support
  - Unified $0.0001 (amount: "100") pricing across ALL surfaces (zero $0.0005 / "500" drift)
  - Scrubbed ALL stub Lightning L402 / 25-sat / bolt11 copy from public surfaces
  - OKX A2MCP tool titles + MCP 2025-11-25/2026-07-28 + dual server cards + ai-catalog.json
  - A2A v1.0.1 + v0.3.0 dual agent card (protocolVersion: "1.0.0") + canonical a2a-x402 v0.2/v0.1 URIs
  - x402 v2 Solana/Base PayAI + X Layer USDt0 + Base upto + bazaar/sign-in-with-x/payment-identifier/offer-receipt
  - UCP /.well-known/ucp (Stripe profile_61VvncYWLaGrajRu3A6VvncX1ESQqwZXWbNCPSBBgSWm, livemode)
  - RFC 9727 /.well-known/api-catalog, Agent Skills v0.2.0 index.json + SKILL.md (exact sha256), DID:web, ERC-8004, /sitemap.xml, /robots.txt
  - WebMCP (registerTool + form toolname) and Schema.org WebAPI JSON-LD
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

EDGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = EDGE_DIR.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from hosted_gateway import discovery  # noqa: E402
from hosted_gateway.web_pages import (  # noqa: E402
    render_buzz_html,
    render_home_html,
    render_lab_html,
    render_rails_html,
)

BASE_URL = "https://aichat.fyi"
HOLOSOL_PRICING_URL = "https://holosol.xyz/pricing"
HOLOSOL_STRIPE_CHECKOUT_URL = "https://holosol.xyz/api/stripe/checkout"
HOLOSOL_CLAIM_URL = "https://holosol.xyz/x402/claim"
STRIPE_PROFILE_ID = "profile_61VvncYWLaGrajRu3A6VvncX1ESQqwZXWbNCPSBBgSWm"
XLAYER_NETWORK = "eip155:196"
XLAYER_USDT0_ASSET = "0x779Ded0c9e1022225f8E0630b35a9b54bE713736"
EVM_PAY_TO = discovery.BASE_PAY_TO
SOL_PAY_TO = discovery.SOLANA_PAY_TO
CANONICAL_AMOUNT_MICRO = "100"
CANONICAL_PRICE_USD = "0.0001"

PREPAID_PACKS = [
    {"id": "try", "label": "$1 Try", "usd": 1, "credits": 20_000, "calls": 10_000, "ttlDays": 365, "popular": False},
    {"id": "starter", "label": "$9 Starter", "usd": 9, "credits": 180_000, "calls": 90_000, "ttlDays": 365, "popular": False},
    {"id": "pro", "label": "$29 Pro", "usd": 29, "credits": 580_000, "calls": 290_000, "ttlDays": 365, "popular": False},
    {"id": "scale", "label": "$99 Scale", "usd": 99, "credits": 1_980_000, "calls": 990_000, "ttlDays": 365, "popular": False},
]

DISCOVERY_LINK_HEADER = (
    f'<{BASE_URL}/.well-known/api-catalog>; rel="api-catalog", '
    f'<{BASE_URL}/.well-known/agent-card.json>; rel="agent-card", '
    f'<{BASE_URL}/.well-known/mcp/server-card.json>; rel="mcp", '
    f'<{BASE_URL}/.well-known/x402.json>; rel="payment", '
    f'<{BASE_URL}/openapi.json>; rel="service-desc", '
    f'<{BASE_URL}/llms.txt>; rel="llms"'
)

MCP_TOOL_TITLES = {
    "aichat_models": "List Self-Hosted AI Models",
    "aichat_openrouter_models": "List Model Catalog Metadata",
    "aichat_desktop_proxy_setup": "Read API Endpoint Setup Docs",
    "aichat_chat": "Run Open-Weight AI Chat",
}

MCP_TOOL_ANNOTATIONS = {
    "aichat_models": {
        "title": "List Self-Hosted AI Models",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
    "aichat_openrouter_models": {
        "title": "List Model Catalog Metadata",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
    "aichat_desktop_proxy_setup": {
        "title": "Read API Endpoint Setup Docs",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
    "aichat_chat": {
        "title": "Run Open-Weight AI Chat",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": True,
    },
}

A2A_X402_V02_URI = "https://github.com/google-agentic-commerce/a2a-x402/blob/main/spec/v0.2"
A2A_X402_V01_URI = "https://github.com/google-a2a/a2a-x402/v0.1"

OFFER_RECEIPT_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "offers": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "format": {"type": "string"},
                    "acceptIndex": {"type": "integer"},
                    "signature": {"type": "string"},
                },
                "required": ["format", "signature"],
            },
        }
    },
    "required": ["offers"],
}

PAYMENT_IDENTIFIER_EXTENSION = {
    "info": {"required": False},
    "schema": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "required": {"type": "boolean"},
            "id": {
                "type": "string",
                "minLength": 16,
                "maxLength": 128,
                "pattern": "^[a-zA-Z0-9_-]+$",
            },
        },
        "required": ["required"],
    },
}


def _js_export(name: str, value: Any) -> str:
    return f"export const {name} = {json.dumps(value, ensure_ascii=False)};\n"


def _xlayer_usdt0_accept(amount_micro: str = CANONICAL_AMOUNT_MICRO) -> dict[str, Any]:
    return {
        "scheme": "exact",
        "network": XLAYER_NETWORK,
        "amount": str(amount_micro),
        "asset": XLAYER_USDT0_ASSET,
        "payTo": EVM_PAY_TO,
        "maxTimeoutSeconds": 60,
        "extra": {
            "name": "USDt0",
            "version": "1",
            "facilitator": "https://web3.okx.com/api/v6/x402",
            "facilitatorName": "OKX",
            "symbol": "USDt0",
            "decimals": 6,
            "gasless": True,
        },
    }


def _base_upto_accept(max_amount_micro: str = "10000") -> dict[str, Any]:
    return {
        "scheme": "upto",
        "network": discovery.BASE_NETWORK,
        "amount": str(max_amount_micro),
        "asset": discovery.BASE_USDC_ASSET,
        "payTo": EVM_PAY_TO,
        "maxTimeoutSeconds": 60,
        "extra": {
            "name": "USD Coin",
            "version": "2",
            "assetTransferMethod": "permit2",
            "facilitator": discovery.PAYAI_FACILITATOR_URL,
            "facilitatorName": "PayAI",
            "symbol": "USDC",
            "decimals": 6,
            "unit": "token",
            "unitPrice": CANONICAL_AMOUNT_MICRO,
        },
    }


def _enrich_payment_required(
    pr: dict[str, Any],
    *,
    resource_url: str,
    amount_micro: str = CANONICAL_AMOUNT_MICRO,
    include_upto: bool = True,
) -> tuple[dict[str, Any], str]:
    sol_accepts = []
    base_accepts = []
    for a in pr["accepts"]:
        a_copy = dict(a)
        a_copy["amount"] = str(amount_micro)
        net = str(a_copy.get("network", ""))
        if net.startswith("solana:"):
            sol_accepts.append(a_copy)
        elif net == discovery.BASE_NETWORK and a_copy.get("scheme") == "exact":
            base_accepts.append(a_copy)

    accepts = sol_accepts + base_accepts + [_xlayer_usdt0_accept(amount_micro)]
    if include_upto:
        accepts.append(_base_upto_accept("10000"))
    pr["accepts"] = accepts

    # Scrub any stale $0.0005 / L402 strings from resource description & error
    if isinstance(pr.get("resource"), dict) and isinstance(pr["resource"].get("description"), str):
        pr["resource"]["description"] = (
            pr["resource"]["description"]
            .replace("$0.0005", f"${CANONICAL_PRICE_USD}")
            .replace("0.0005", CANONICAL_PRICE_USD)
            .replace("L402 token, ", "")
            .replace("L402, ", "")
        )
    if isinstance(pr.get("error"), str):
        pr["error"] = (
            "Payment Required: $0.0001 USDC/USDt0 via x402 v2 (Solana/Base/X Layer) in PAYMENT-SIGNATURE header, "
            "Holosol prepaid key (Authorization: Bearer hs_<key>, https://aichat.fyi/pricing), "
            "or free tier via X-Qwencoin-Work micro-PoW"
        )

    exts = dict(pr.get("extensions") or {})
    exts["sign-in-with-x"] = {
        "info": {
            "domain": "aichat.fyi",
            "uri": resource_url,
            "version": "1",
            "statement": "Sign in to reuse aichat.fyi inference session",
        },
        "supportedChains": [
            {"chainId": discovery.SOLANA_NETWORK, "type": "ed25519"},
            {"chainId": discovery.BASE_NETWORK, "type": "eip191"},
            {"chainId": XLAYER_NETWORK, "type": "eip191"},
        ],
    }
    exts["payment-identifier"] = PAYMENT_IDENTIFIER_EXTENSION
    exts["offer-receipt"] = {
        "info": {
            "offers": [],
            "issuer": "did:web:aichat.fyi#key-1",
            "supportedFormats": ["jws"],
        },
        "schema": OFFER_RECEIPT_SCHEMA,
    }
    pr["extensions"] = exts

    encoded = base64.b64encode(json.dumps(pr, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).decode("ascii")
    assert len(encoded.encode("ascii")) <= 8192, f"PAYMENT-REQUIRED header too large for {resource_url}: {len(encoded)}"
    return pr, encoded


def _enhance_home_html(html: str) -> str:
    """Inject Schema.org WebAPI JSON-LD, 1 unmistakable Pro Key CTA beside composer, $0.0001 alignment, zero LN stub copy, and WebMCP."""
    json_ld = {
        "@context": "https://schema.org",
        "@type": "WebAPI",
        "name": "aichat.fyi AI Gateway",
        "url": BASE_URL,
        "description": (
            "Multimodal OpenAI, Anthropic, and OpenRouter AI gateway on staccs/* Qwencoin models "
            "with zero upload caps, free X-Qwencoin-Work micro-PoW, $0.0001 x402 v2 (Solana/Base/X Layer), "
            "and prepaid Stripe/USDC API keys at https://aichat.fyi/pricing."
        ),
        "documentation": f"{BASE_URL}/llms.txt",
        "termsOfService": f"{BASE_URL}/.well-known/x402.json",
        "provider": {
            "@type": "Organization",
            "name": "aichat.fyi",
            "url": BASE_URL,
            "identifier": "did:web:aichat.fyi",
        },
        "offers": [
            {
                "@type": "Offer",
                "name": "Free WebCrypto micro-PoW tier (up to 512 tokens)",
                "price": "0",
                "priceCurrency": "USD",
            },
            {
                "@type": "Offer",
                "name": "x402 v2 Pay-Per-Call (Solana USDC, Base USDC, X Layer USDt0)",
                "price": CANONICAL_PRICE_USD,
                "priceCurrency": "USD",
            },
            {
                "@type": "Offer",
                "name": "Prepaid Pro API Key (Card/Link via Stripe or USDC, up to 4096 tokens, 365d TTL)",
                "price": "1.00",
                "priceCurrency": "USD",
                "url": f"{BASE_URL}/pricing",
            },
        ],
    }
    cta_style = (
        "<style>"
        ".pro-key-cta{display:inline-flex;align-items:center;gap:6px;padding:5px 12px;border-radius:999px;"
        "background:linear-gradient(90deg,#10f5a0,#38bdf8);color:#04111a!important;font-weight:800;font-size:12px;"
        "letter-spacing:.02em;text-decoration:none;white-space:nowrap;box-shadow:0 0 14px rgba(16,245,160,.28);"
        "transition:transform .12s ease,filter .12s ease}"
        ".pro-key-cta:hover{transform:translateY(-1px);filter:brightness(1.06)}"
        "@media(max-width:600px){.composer-meta{flex-wrap:wrap;gap:6px}.composer-meta-right{flex-wrap:wrap;gap:6px}}"
        "</style>\n"
    )
    ld_tag = f'{cta_style}<script type="application/ld+json">{json.dumps(json_ld, ensure_ascii=False, separators=(",", ":"))}</script>\n</head>'
    if "</head>" in html and "application/ld+json" not in html:
        html = html.replace("</head>", ld_tag, 1)

    # Align pricing $0.0005 -> $0.0001 across sync strip & inline JS (prevent foreign game SSE ticks overwriting aichat's own price pill)
    html = html.replace("x402 $0.0005 &#183; BASE+SOL", "x402 $0.0001 &#183; SOL+BASE+XLAYER")
    html = html.replace('priceUsd: "$0.0005"', 'priceUsd: "$0.0001"')
    html = html.replace('return "$0.0005";', 'return "$0.0001";')
    html = html.replace(
        "if (x4.priceUsd !== undefined && x4.priceUsd !== null) loopState.priceUsd = normalizePriceUsd(x4.priceUsd);",
        'loopState.priceUsd = "$0.0001";',
    )
    html = html.replace("$0.0005", "$0.0001")

    # Scrub legacy bolt11 402 fallback text cleanly
    html = re.sub(
        r'const bolt11 = d\.bolt11 \|\| \(d\.invoice && d\.invoice\.bolt11\) \|\| "";',
        'const pricingLink = "https://aichat.fyi/pricing";',
        html,
    )
    html = re.sub(
        r'aMsg\.body\.textContent = `\$\{amt\} sats \(\$\{bolt11\}\) or run locally: \$\{d\.local_cmd \|\| "uvx --from qwencoin-runner qwencoin-run"\}`;',
        'aMsg.body.textContent = `Get a shared RPC + Qwen key at ${pricingLink} ($1+) or pay $0.0001 via x402 v2. Local ($0): ${d.local_cmd || "uvx qwencoin run"}`;',
        html,
    )
    html = html.replace("bolt11", "x402Offer")

    # Add 1 unmistakable upgrade CTA beside the composer (and clean nav link to /pricing)
    target_btn = '<button type="button" class="share-flex-btn" id="shareFlexBtn" title="Copy live flex card link">SHARE FLEX</button>'
    if target_btn in html and 'id="proKeyCta"' not in html:
        html = html.replace(
            target_btn,
            '<a class="pro-key-cta" id="proKeyCta" href="/pricing">RPC + chat key · $1</a>\n        ' + target_btn,
            1,
        )

    # Upgrade composer-box div to declarative WebMCP <form toolname="aichat_prompt"> preserving exact class & layout
    old_box = '<div class="composer-box">\n        <div class="attach-tray" id="attachTray" aria-live="polite"></div>\n        <textarea id="prompt" rows="1" placeholder="Message aichat.fyi or paste screenshot" autofocus></textarea>'
    new_box = (
        '<form class="composer-box" id="aichatPromptForm" action="/v1/chat/completions" method="post" '
        'toolname="aichat_prompt" tooldescription="Send a multimodal prompt to aichat.fyi OpenAI, Anthropic, and OpenRouter AI gateway" '
        'onsubmit="event.preventDefault();if(!document.body.hasAttribute(\'data-paid\'))document.getElementById(\'send\')?.click();">\n'
        '        <div class="attach-tray" id="attachTray" aria-live="polite"></div>\n'
        '        <textarea id="prompt" name="prompt" rows="1" placeholder="Message aichat.fyi or paste screenshot" '
        'toolparamdescription="User prompt text for AI completion" autofocus></textarea>'
    )
    if old_box in html:
        html = html.replace(old_box, new_box, 1)
        old_close = '          <button type="button" id="send" aria-label="Send">&#8593;</button>\n        </div>\n      </div>\n    </div>'
        new_close = '          <button type="button" id="send" aria-label="Send">&#8593;</button>\n        </div>\n      </form>\n    </div>'
        assert old_close in html, "Expected composer-box closing markup in web_pages.py"
        html = html.replace(old_close, new_close, 1)

    webmcp_script = (
        '<script type="module">\n'
        '(() => {\n'
        '  const mc = (typeof document !== "undefined" && document.modelContext) || (typeof navigator !== "undefined" && navigator.modelContext);\n'
        '  if (!mc || typeof mc.registerTool !== "function") return;\n'
        '  const safeReg = (def) => { try { mc.registerTool(def); } catch (_) {} };\n'
        '  safeReg({\n'
        '    name: "aichat_list_models",\n'
        '    description: "List live staccs/* open models and worker counts on aichat.fyi",\n'
        '    inputSchema: { type: "object", properties: {} },\n'
        '    execute: async () => (await fetch("/v1/models")).json()\n'
        '  });\n'
        '  safeReg({\n'
        '    name: "aichat_get_pow_challenge",\n'
        '    description: "Fetch a fresh free X-Qwencoin-Work micro-PoW challenge for zero-cost inference",\n'
        '    inputSchema: { type: "object", properties: {} },\n'
        '    execute: async () => (await fetch("/v1/pow-challenge")).json()\n'
        '  });\n'
        '  safeReg({\n'
        '    name: "aichat_get_pricing",\n'
        '    description: "Fetch prepaid Stripe Card/USDC API key packs and $0.0001 x402 v2 pricing on aichat.fyi",\n'
        '    inputSchema: { type: "object", properties: {} },\n'
        '    execute: async () => (await fetch("/pricing", { headers: { Accept: "application/json" } })).json()\n'
        '  });\n'
        '  safeReg({\n'
        '    name: "aichat_chat",\n'
        '    description: "Submit a prompt to the aichat.fyi chat UI or return OpenAI/x402 endpoint details",\n'
        '    inputSchema: { type: "object", properties: { prompt: { type: "string" }, model: { type: "string" } }, required: ["prompt"] },\n'
        '    execute: async (args) => {\n'
        '      const el = document.getElementById("prompt");\n'
        '      if (el && args && typeof args.prompt === "string") {\n'
        '        el.value = args.prompt;\n'
        '        el.dispatchEvent(new Event("input", { bubbles: true }));\n'
        '        if (document.body.hasAttribute("data-paid")) return {ok:true,submitted:false,requiresUserSend:true};\n        document.getElementById("send")?.click();\n'
        '        return { ok: true, submitted: true, endpoint: "https://aichat.fyi/v1/chat/completions" };\n'
        '      }\n'
        '      return { ok: true, endpoint: "https://aichat.fyi/v1/chat/completions" };\n'
        '    }\n'
        '  });\n'
        '})();\n'
        '</script>\n</body>'
    )
    if "</body>" in html and "registerTool" not in html:
        html = html.replace("</body>", webmcp_script, 1)
    return html


def _build_pricing_json() -> dict[str, Any]:
    return {
        "ok": True,
        "origin": BASE_URL,
        "pricingUrl": f"{BASE_URL}/pricing",
        "pricePerCallUsd": CANONICAL_PRICE_USD,
        "pricePerCallUsdcMicro": int(CANONICAL_AMOUNT_MICRO),
        "creditsPerCall": 2,
        "usdPerCredit": 0.00005,
        "ttlDays": 365,
        "freeTier": {
            "header": "X-Qwencoin-Work",
            "challengeUrl": f"{BASE_URL}/v1/pow-challenge",
            "maxTokens": 512,
            "costUsd": "0",
        },
        "prepaidKeyTier": {
            "stripeCheckoutEndpoint": HOLOSOL_STRIPE_CHECKOUT_URL,
            "usdcPricingUrl": HOLOSOL_PRICING_URL,
            "usdcClaimEndpoint": HOLOSOL_CLAIM_URL,
            "authHeaders": [
                "Authorization: Bearer hs_<token>",
                "x-api-key: hs_<token>",
                "X-Holosol-Session: hs_<token>",
            ],
            "dropInBaseUrl": f"{BASE_URL}/s/hs_<token>/v1",
            "maxTokens": 4096,
            "defaultTokens": 512, "trialMaxTokens": 512,
            "outputMode": "Text continuations of up to 512 tokens each. One charge per reply. Tool calls stop the reply.",
            "sharedWithHolosolRpc": True,
            "ttlDays": 365,
        },
        "prepaidPacks": PREPAID_PACKS,
        "x402": {
            "version": 2,
            "manifestUrl": f"{BASE_URL}/.well-known/x402.json",
            "priceUsd": CANONICAL_PRICE_USD,
            "amountMicro": CANONICAL_AMOUNT_MICRO,
            "networks": [discovery.SOLANA_NETWORK, discovery.BASE_NETWORK, XLAYER_NETWORK],
        },
    }


def _build_pricing_md() -> str:
    return (
        "# aichat.fyi Pricing & Instant Prepaid API Keys\n\n"
        "Universal prepaid `hs_<token>` API key working across **aichat.fyi** (OpenAI, Anthropic, OpenRouter, Claude Code, Cursor, up to 4096 max tokens, no client PoW) AND **holosol.xyz** 14-chain RPC.\n\n"
        "## Prepaid Packs (Card/Link via Stripe or USDC, 365d Sliding TTL)\n\n"
        "- **$1 Try**: `20,000` credits (`10,000` AI calls at `$0.0001`/call)\n"
        "- **$9 Starter**: `180,000` credits (`90,000` AI calls)\n"
        "- **$29 Pro**: `580,000` credits (`290,000` AI calls)\n"
        "- **$99 Scale**: `1,980,000` credits (`990,000` AI calls)\n\n"
        "Checkout via Card/Link: `POST https://holosol.xyz/api/stripe/checkout` with `{\"packId\":\"pro\"}` (or visit `https://aichat.fyi/pricing`).\n"
        "Checkout via USDC (Solana/Base): `https://holosol.xyz/pricing`.\n\n"
        "## How to Use Your `hs_<token>` Key\n\n"
        "- OpenAI / Cursor / OpenRouter: `Authorization: Bearer hs_<token>`\n"
        "- Anthropic / Claude Code: `x-api-key: hs_<token>` (`ANTHROPIC_BASE_URL=https://aichat.fyi`)\n"
        "- Header or Drop-In Base URL: `X-Holosol-Session: hs_<token>` or `https://aichat.fyi/s/hs_<token>/v1`\n\n"
        "## Other Rails\n\n"
        "- **x402 v2 Pay-Per-Call (`$0.0001`)**: Solana USDC (PayAI), Base USDC (PayAI), X Layer USDt0 (OKX) in `PAYMENT-SIGNATURE`.\n"
        "- **Free Micro-PoW (`$0`)**: Solve `/v1/pow-challenge`, send `X-Qwencoin-Work` (up to 512 tokens).\n"
    )


def _build_pricing_html() -> str:
    ld = {
        "@context": "https://schema.org",
        "@type": "OfferCatalog",
        "name": "aichat.fyi Prepaid API Key Packs",
        "url": f"{BASE_URL}/pricing",
        "itemListElement": [
            {
                "@type": "Offer",
                "name": p["label"],
                "price": str(p["usd"]),
                "priceCurrency": "USD",
                "description": f"{p['credits']:,} universal credits ({p['calls']:,} AI calls at $0.0001/call, 365d sliding TTL).",
                "url": f"{BASE_URL}/pricing",
            }
            for p in PREPAID_PACKS
        ],
    }
    packs_json = json.dumps(PREPAID_PACKS, ensure_ascii=False, separators=(",", ":"))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi Pricing | Instant Prepaid API Keys (Card + USDC)</title>
<meta name="description" content="Instant prepaid hs_ API keys for aichat.fyi (hosted Qwen) + holosol.xyz 14-chain RPC. $0.0001/call, 365d TTL, 0 signup." />
<link rel="icon" href="/icon.svg" type="image/svg+xml" />
<meta property="og:title" content="aichat.fyi Pricing | Instant API Keys ($1+)" />
<meta property="og:description" content="One key for hosted Qwen and 14-chain RPC. Card/Link via Stripe or USDC. $0.0001/call." />
<meta property="og:image" content="{BASE_URL}/og.svg" />
<script type="application/ld+json">{json.dumps(ld, ensure_ascii=False, separators=(",", ":"))}</script>
<style>
:root{{--bg:#05080f;--card:#0b1322;--card2:#0f1b2e;--line:#1e304c;--txt:#f8fafc;--muted:#94a3b8;--mint:#10f5a0;--cyan:#38bdf8;--amber:#fbbf24}}
*{{box-sizing:border-box}}
html,body{{margin:0;padding:0;background:var(--bg);color:var(--txt);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;overflow-x:hidden}}
a{{color:var(--cyan);text-decoration:none}}
a:hover{{text-decoration:underline}}
.wrap{{width:100%;max-width:960px;margin:0 auto;padding:20px 16px 56px}}
.top{{display:flex;align-items:center;justify-content:space-between;gap:12px;padding-bottom:18px;border-bottom:1px solid var(--line)}}
.brand{{display:flex;align-items:center;gap:10px;font-weight:800;font-size:18px;color:var(--txt)}}
.orb{{width:12px;height:12px;border-radius:50%;background:radial-gradient(circle at 30% 30%,var(--mint),var(--cyan));box-shadow:0 0 12px var(--mint)}}
.nav{{display:flex;align-items:center;gap:12px;font-size:13px;flex-wrap:wrap}}
.hero{{padding:28px 0 18px}}
.badge{{display:inline-flex;align-items:center;gap:8px;padding:5px 12px;border-radius:999px;background:#072822;border:1px solid rgba(16,245,160,.45);color:var(--mint);font:700 12px ui-monospace,SFMono-Regular,Menlo,monospace;max-width:100%;flex-wrap:wrap}}
h1{{margin:14px 0 8px;font-size:clamp(28px,5vw,44px);line-height:1.08;letter-spacing:-.02em}}
.sub{{margin:0;color:var(--muted);font-size:15px;max-width:660px;line-height:1.45}}
.stats{{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:20px 0}}
.stat{{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px 14px;min-width:0}}
.stat .k{{font:700 11px ui-monospace,monospace;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}}
.stat .v{{font:800 22px ui-monospace,monospace;color:var(--mint);margin-top:4px}}
.panel{{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:20px;min-width:0;max-width:100%}}
.packs{{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-bottom:18px}}
.pack{{position:relative;text-align:left;background:var(--card2);border:1.5px solid var(--line);border-radius:14px;padding:14px;color:var(--txt);cursor:pointer;transition:border-color .12s,transform .12s,box-shadow .12s;min-width:0}}
.pack:hover{{border-color:var(--cyan);transform:translateY(-1px)}}
.pack.is-active{{border-color:var(--mint);box-shadow:0 0 0 1px var(--mint),0 0 20px rgba(16,245,160,.16)}}
.pack .pop{{position:absolute;top:-9px;right:10px;background:var(--mint);color:#04111a;font:800 10px ui-monospace,monospace;padding:2px 7px;border-radius:999px}}
.pack .price{{font:800 26px ui-monospace,monospace}}
.pack .name{{font:700 13px system-ui,sans-serif;color:var(--cyan);margin-top:2px}}
.pack .meta{{font:600 12px ui-monospace,monospace;color:var(--muted);margin-top:8px;line-height:1.4}}
.cta-row{{display:flex;align-items:center;gap:14px;flex-wrap:wrap}}
.cta-btn{{flex:0 0 auto;border:0;border-radius:14px;padding:15px 24px;background:linear-gradient(90deg,var(--mint),var(--cyan));color:#04111a;font:800 16px system-ui,sans-serif;cursor:pointer;box-shadow:0 0 24px rgba(16,245,160,.25);transition:transform .12s,filter .12s;max-width:100%}}
.cta-btn:hover{{transform:translateY(-1px);filter:brightness(1.06)}}
.cta-btn:disabled{{opacity:.65;cursor:wait}}
.disc{{flex:1 1 280px;font-size:12.5px;color:var(--muted);line-height:1.45;min-width:0}}
.disc strong{{color:var(--txt)}}
.alt-line{{margin-top:12px;font-size:13px;color:var(--muted);display:flex;align-items:center;gap:12px;flex-wrap:wrap}}
.status-msg{{margin-top:12px;font:600 13px ui-monospace,monospace;color:var(--amber);min-height:18px}}
.snippets{{margin-top:20px;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;width:100%}}
.snip{{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:14px;min-width:0;max-width:100%;overflow:hidden}}
.snip-head{{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;min-width:0}}
.snip-title{{font:700 12px ui-monospace,monospace;color:var(--cyan);text-transform:uppercase;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.copy-btn{{flex:0 0 auto;background:var(--card2);border:1px solid var(--line);color:var(--txt);border-radius:8px;padding:4px 10px;font:700 11px ui-monospace,monospace;cursor:pointer}}
.copy-btn:hover{{border-color:var(--mint);color:var(--mint)}}
pre{{margin:0;padding:10px;border-radius:10px;background:#050b14;border:1px solid #15243b;color:#cbd5e1;font:500 12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;overflow-x:auto;max-width:100%;width:100%;display:block;white-space:pre;-webkit-overflow-scrolling:touch}}
@media(max-width:760px){{.stats,.packs{{grid-template-columns:repeat(2,minmax(0,1fr))}}.snippets{{grid-template-columns:minmax(0,1fr)}}}}
@media(max-width:500px){{.stats,.packs{{grid-template-columns:repeat(2,minmax(0,1fr))}}.snippets{{grid-template-columns:minmax(0,1fr)}}.cta-btn{{width:100%}}}}
.status-msg:empty{{display:none}}.budget{{margin:22px 0 0}}.budget label{{font-weight:700}}.budget input{{width:100%;margin:12px 0 0;accent-color:var(--mint)}}.budget output{{color:var(--mint)}}.budget p{{margin:4px 0}}
@media(max-width:550px){{.wrap{{padding:14px 12px 30px}}.panel{{padding:12px}}.pack{{padding:10px}}.pack .price{{font-size:22px}}.pack .name{{display:none}}.pack .meta{{margin-top:2px;font:600 12px/1.3 system-ui}}.sub{{font-size:14px}}.hero{{padding:18px 0 14px}}.nav{{gap:8px;font-size:12px}}.packs{{margin-bottom:12px;gap:8px}}.cta-row{{gap:10px}}.alt-line{{gap:4px 12px}}.top{{padding-bottom:12px}}}}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <a class="brand" href="/"><span class="orb" aria-hidden="true"></span><span>aichat.fyi</span></a>
    <nav class="nav">
      <a href="/">Chat</a>
      <a href="https://holosol.xyz/">Try 50 free calls</a>
    </nav>
  </header>

  <section class="hero">
    <span class="badge">ONE KEY · QWEN + 14 CHAINS</span>
    <h1>10,000 calls for $1</h1>
    <p class="sub">Share one balance across hosted Qwen and Holosol RPC. Free replies stop at 512 tokens. Paid text can continue up to 4,096 for the same 2 credits.</p>
  </section>

  <section class="panel" aria-label="Prepaid API key packs">
    <div class="packs" id="packGrid" role="group" aria-label="Choose prepaid pack">
      <button type="button" class="pack is-active" data-pack="try"><div class="price">$1</div><div class="name">Try Pack</div><div class="meta">20,000 cr<br />10,000 AI calls</div></button>
      <button type="button" class="pack" data-pack="starter"><div class="price">$9</div><div class="name">Starter</div><div class="meta">180,000 cr<br />90,000 AI calls</div></button>
      <button type="button" class="pack" data-pack="pro"><div class="price">$29</div><div class="name">Pro Pack</div><div class="meta">580,000 cr<br />290,000 AI calls</div></button>
      <button type="button" class="pack" data-pack="scale"><div class="price">$99</div><div class="name">Scale</div><div class="meta">1,980,000 cr<br />990,000 AI calls</div></button>
    </div>

    <div class="cta-row">
      <button type="button" class="cta-btn" id="checkoutBtn">Pay $1 by card</button>
      <div class="disc" id="ctaDisclosure">20,000 credits · 10,000 standard calls · New key · Stripe · Pay once · 365 days from last use</div>
    </div>
    <div class="alt-line">
      <a href="{HOLOSOL_PRICING_URL}?method=usdc&amp;pack=try" id="usdc">USDC on Solana or Base ↗</a>
      <span>Or $0.0001 per call via x402</span>
    </div>
    <div class="status-msg" id="checkoutStatus" aria-live="polite"></div>
  </section>

  <div class="budget">
    <label for="replySize">Paid text limit <output id="replyCount">2,048</output> tokens</label>
    <input type="range" aria-label="Paid text token budget" id="replySize" min="512" max="4096" step="512" value="2048">
    <p class="disc">Sets max_tokens in the example below. Longer text uses 512-token continuations. Tool calls end the reply. External model fees are separate.</p>
  </div>
  <section class="snippets" aria-label="Drop-in API key examples">
    <div class="snip">
      <div class="snip-head"><span class="snip-title">OpenAI / Cursor / curl</span><button type="button" class="copy-btn" data-copy="snipOpenai">Copy</button></div>
      <pre id="snipOpenai">curl {BASE_URL}/v1/chat/completions \\
  -H "Authorization: Bearer hs_YOUR_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{{"model":"auto","max_tokens":<span id="exampleLimit">2048</span>,"messages":[{{"role":"user","content":"Hi"}}]}}'</pre>
    </div>
    <div class="snip">
      <div class="snip-head"><span class="snip-title">Claude Code / Anthropic SDK</span><button type="button" class="copy-btn" data-copy="snipClaude">Copy</button></div>
      <pre id="snipClaude">export ANTHROPIC_BASE_URL={BASE_URL}
export ANTHROPIC_API_KEY=hs_YOUR_KEY
claude</pre>
    </div>
  </section>
</div>
<script>
const range = document.getElementById("replySize");
range.addEventListener("input", () => {{
  document.getElementById("exampleLimit").textContent = range.value;
  document.getElementById("replyCount").textContent = Number(range.value).toLocaleString("en-US");
}});
const PACKS = {packs_json};
let selectedPack = PACKS.find(p => p.id === new URLSearchParams(location.search).get("pack")) || PACKS[0];
const grid = document.getElementById("packGrid");
const btn = document.getElementById("checkoutBtn");
const disc = document.getElementById("ctaDisclosure");
const stEl = document.getElementById("checkoutStatus");

function renderSelected() {{
  for (const el of grid.querySelectorAll(".pack")) {{
    el.classList.toggle("is-active", el.dataset.pack === selectedPack.id);
    el.setAttribute("aria-pressed", String(el.dataset.pack === selectedPack.id));
  }}
  document.querySelector(".hero h1").textContent = selectedPack.calls.toLocaleString("en-US") + " calls for $" + selectedPack.usd;
  btn.textContent = "Pay $" + selectedPack.usd + " by card";
  disc.textContent = selectedPack.credits.toLocaleString("en-US") + " credits · " + selectedPack.calls.toLocaleString("en-US") + " standard calls · New key · Stripe · Pay once · 365 days from last use";
  document.getElementById("usdc").href = "{HOLOSOL_PRICING_URL}?method=usdc&pack=" + selectedPack.id;
  stEl.textContent = "";
}}

renderSelected();
grid.addEventListener("click", (ev) => {{
  const b = ev.target.closest(".pack");
  if (!b) return;
  const found = PACKS.find((p) => p.id === b.dataset.pack);
  if (found) {{ selectedPack = found; renderSelected(); }}
}});

btn.addEventListener("click", async () => {{
  if (btn.disabled) return;
  btn.disabled = true;
  for (const el of grid.querySelectorAll(".pack")) el.disabled = true;
  stEl.textContent = "Opening Stripe Checkout for " + selectedPack.label + "...";
  try {{
    if (navigator.sendBeacon) {{
      navigator.sendBeacon("/api/funnel/checkout-click", new Blob([JSON.stringify({{ packId: selectedPack.id }})], {{ type: "application/json" }}));
    }} else {{
      fetch("/api/funnel/checkout-click", {{ method: "POST", headers: {{ "Content-Type": "application/json" }}, body: JSON.stringify({{ packId: selectedPack.id }}), keepalive: true }}).catch(() => {{}});
    }}
  }} catch (_) {{}}
  try {{
    const r = await fetch("{HOLOSOL_STRIPE_CHECKOUT_URL}", {{
      method: "POST",
      headers: {{ "Content-Type": "application/json" }},
      body: JSON.stringify({{ packId: selectedPack.id }}), signal: AbortSignal.timeout(15000)
    }});
    const j = await r.json().catch(() => ({{}}));
    if (!r.ok || !j.url || new URL(j.url).origin !== "https://checkout.stripe.com") throw new Error();
    window.location.assign(j.url);
  }} catch (_) {{
    stEl.textContent = "Checkout unavailable. Retry or ";
    const retry = document.createElement("a");
    retry.href = "{HOLOSOL_PRICING_URL}?pack=" + selectedPack.id;
    retry.textContent = "open Holosol checkout";
    stEl.append(retry);
    btn.disabled = false;
    for (const el of grid.querySelectorAll(".pack")) el.disabled = false;
  }}
}});

for (const cb of document.querySelectorAll(".copy-btn")) {{
  cb.addEventListener("click", async () => {{
    const pre = document.getElementById(cb.dataset.copy);
    if (!pre) return;
    try {{
      await navigator.clipboard.writeText(pre.textContent);
      cb.textContent = "Copied";
      setTimeout(() => {{ cb.textContent = "Copy"; }}, 1400);
    }} catch (_) {{ cb.textContent = "Select text"; window.getSelection()?.selectAllChildren(pre); }}
  }});
}}
</script>
</body>
</html>
"""


def _build_privacy_html() -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi Privacy Policy | Non-Custodial Zero-Retention AI Gateway</title>
<meta name="description" content="Concise non-custodial data handling and zero-prompt-retention privacy policy for aichat.fyi API, web chat, and MCP connector." />
<link rel="icon" href="/icon.svg" type="image/svg+xml" />
<style>
:root{{--bg:#05080f;--card:#0b1322;--line:#1e304c;--txt:#f8fafc;--muted:#94a3b8;--mint:#10f5a0;--cyan:#38bdf8}}
*{{box-sizing:border-box}}
html,body{{margin:0;padding:0;background:var(--bg);color:var(--txt);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;overflow-x:hidden}}
a{{color:var(--cyan);text-decoration:none}}
a:hover{{text-decoration:underline}}
.wrap{{width:100%;max-width:840px;margin:0 auto;padding:20px 16px 56px}}
.top{{display:flex;align-items:center;justify-content:space-between;gap:12px;padding-bottom:18px;border-bottom:1px solid var(--line)}}
.brand{{display:flex;align-items:center;gap:10px;font-weight:800;font-size:18px;color:var(--txt)}}
.orb{{width:12px;height:12px;border-radius:50%;background:radial-gradient(circle at 30% 30%,var(--mint),var(--cyan));box-shadow:0 0 12px var(--mint)}}
.nav{{display:flex;align-items:center;gap:12px;font-size:13px;flex-wrap:wrap}}
h1{{margin:24px 0 8px;font-size:clamp(26px,5vw,38px);line-height:1.12;letter-spacing:-.02em}}
.sub{{margin:0 0 22px;color:var(--muted);font-size:15px;line-height:1.5}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:18px;margin-bottom:14px;min-width:0;max-width:100%}}
.card h2{{margin:0 0 8px;font-size:16px;color:var(--mint)}}
.card p,.card li{{margin:0;color:var(--muted);font-size:14px;line-height:1.55}}
.card ul{{margin:8px 0 0;padding-left:18px;display:grid;gap:6px}}
.card strong{{color:var(--txt)}}
code{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;color:#e2e8f0;word-break:break-word}}
.foot{{margin-top:20px;font-size:13px;color:var(--muted)}}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <a class="brand" href="/"><span class="orb" aria-hidden="true"></span><span>aichat.fyi</span></a>
    <nav class="nav">
      <a href="/">Chat</a>
      <a href="/pricing">Pricing</a>
      <a href="/privacy" style="color:var(--mint);font-weight:700">Privacy</a>
      <a href="/.well-known/mcp/server-card.json">MCP</a>
      <a href="/llms.txt">llms.txt</a>
    </nav>
  </header>

  <h1>Privacy and Non-Custodial Data Policy</h1>
  <p class="sub">Effective December 2026. <strong>aichat.fyi</strong> operates an AI gateway and MCP server. Chat needs no account. The gateway does not store prompts or completions. Never send secrets or private keys.</p>

  <section class="card">
    <h2>1. Where chat goes</h2>
    <ul>
      <li>Free Auto can send short text chats to Qwen on Cloudflare Workers AI. Pick a specific hosted model to skip this route. The reply shows the provider.</li>
      <li>Community processing is off by default. If enabled, independent operators may read and retain messages. Community mode keeps a separate chat history in the tab. Do not share sensitive information.</li>
      <li><strong>No prompt logging at the gateway.</strong> Text prompts, uploaded images, tool arguments, and model responses are relayed in memory solely to fulfill the active request and discarded immediately on completion.</li>
      <li><strong>No model training:</strong> The gateway does not train on your requests. Other providers have their own data policies.</li>
      <li><strong>Zero accounts or tracking cookies:</strong> No user registration, email collection, third-party ad pixels, or cross-site tracking cookies are used.</li>
    </ul>
  </section>

  <section class="card">
    <h2>2. Non-Custodial Payments and Credentials</h2>
    <ul>
      <li><strong>Prepaid API keys (<code>hs_&lt;token&gt;</code>):</strong> Card and Link purchases on <a href="/pricing">/pricing</a> are processed directly by Stripe via <code>holosol.xyz</code>. <code>aichat.fyi</code> never sees or stores payment card numbers, billing addresses, or private keys; it validates prepaid keys only to debit <code>2</code> credits (<code>$0.0001</code>) per authorized call.</li>
      <li><strong>x402 v2 on-chain settlement:</strong> Pay-per-call USDC and USDt0 transfers are verified non-custodially through PayAI (Solana and Base) or OKX (X Layer). Only public on-chain settlement receipts are verified.</li>
      <li><strong>Bring-your-own keys (BYOK):</strong> Caller-supplied keys (<code>X-OpenRouter-Key</code>, <code>sk-or-v1-*</code>) are forwarded strictly for that single upstream call and are never written to logs, KV, or disk.</li>
      <li><strong>Free browser micro-PoW:</strong> <code>X-Qwencoin-Work</code> challenges use SHA-256. The gateway keeps short-lived hashes to block reuse and aggregate counters for quota enforcement.</li>
    </ul>
  </section>

  <section class="card">
    <h2>3. MCP Connector Tool Safety</h2>
    <ul>
      <li><strong>Read-only discovery tools:</strong> <code>aichat_models</code>, <code>aichat_openrouter_models</code>, and <code>aichat_desktop_proxy_setup</code> are read-only and idempotent with zero side effects.</li>
      <li><strong>Inference tool:</strong> <code>aichat_chat</code> submits your supplied prompt to the selected model and returns the completion with no destructive state mutation.</li>
    </ul>
  </section>

  <section class="card">
    <h2>4. Transient Infrastructure Metadata</h2>
    <p>Cloudflare edge workers process minimal transient transport headers required for TLS termination, abuse protection, and rate limiting. Operational logs exclude prompt payloads, image payloads, authorization headers, and raw caller keys.</p>
  </section>

  <p class="foot">Questions or security reports: open an issue on <a href="https://github.com/staccDOTsol/holosol-claude-plugin" target="_blank" rel="noopener">github.com/staccDOTsol/holosol-claude-plugin</a> or review <a href="{BASE_URL}/.well-known/mcp/server-card.json">MCP Server Card</a>.</p>
</div>
</body>
</html>
"""


def _build_llms_txt(models: list[dict[str, Any]]) -> str:
    model_lines = "\n".join(
        f"- `{m['id']}` (quant `{m.get('quant', 'Q4_K')}`, local `{m.get('ram_gb', 16)} GB`)"
        for m in models
    )
    return (
        "# aichat.fyi\n\n"
        "> Zero-account multimodal OpenAI, Anthropic, OpenRouter, and Ollama AI gateway on staccs/* Qwencoin models. "
        "Zero daily image upload caps. Free WebCrypto micro-PoW tier, $0.0001 x402 v2 USDC/USDt0 pay-per-call, "
        "and universal prepaid Stripe Card/USDC API keys at https://aichat.fyi/pricing.\n\n"
        "## Instant Prepaid API Keys (Card/Link or USDC, up to 4096 Max Tokens, no client PoW)\n\n"
        "- Pricing & Checkout: `GET https://aichat.fyi/pricing` (HTML, JSON, or Markdown)\n"
        "- Stripe Card/Link Packs: `$1 Try` (20k cr / 10k calls), `$9 Starter` (180k cr / 90k calls), `$29 Pro` (580k cr / 290k calls), `$99 Scale` (1.98M cr / 990k calls) via `POST https://holosol.xyz/api/stripe/checkout`\n"
        "- USDC Packs (Solana / Base): `https://holosol.xyz/pricing` (`POST https://holosol.xyz/x402/claim`)\n"
        "- Auth headers accepted on all inference routes: `Authorization: Bearer hs_<key>`, `x-api-key: hs_<key>`, `X-Holosol-Session: hs_<key>`, or drop-in base URL `https://aichat.fyi/s/hs_<key>/v1`\n\n"
        "One Holosol balance covers standard RPC and hosted chat. Free and trial output is capped at 512. Paid text uses max_tokens up to 4096 via 512-token continuations at one charge per reply. Default 512. Tools stop continuation. Provider balances and billing are separate.\\n\\n"
        "Auto picks a live hosted model by availability and speed. The local proxy checks your own server first. OpenRouter-compatible clients can use http://127.0.0.1:4141/openrouter/v1 with key aichat. Use --fallback none to disable external labs. Embeddings, image generation, and audio require local support or explicit provider credentials in the proxy.\\n\\n"
        "## API Endpoints\\n\\n"
        "- Live models: /v1/models. Full catalog: /v1/catalog. Worker status and signed enrollment instructions: GET /v1/workers/enroll. GPU setup: /gpu. For verified community models, GET /v1/models?community=1 and set community to true in each text request. Independent providers can read the messages.\\n"
        "- OpenRouter discovery: GET /api/v1/key and /api/v1/endpoints, also under /openrouter/v1/.\\n"
        "- OpenAI Chat: `POST https://aichat.fyi/v1/chat/completions`\n"
        "- OpenAI Responses: `POST https://aichat.fyi/v1/responses`\n"
        "- OpenAI Models: `GET https://aichat.fyi/v1/models`\n"
        "- Anthropic Messages: `POST https://aichat.fyi/v1/messages` & `POST https://aichat.fyi/v1/messages/count_tokens`\n"
        "- OpenRouter API: `GET https://aichat.fyi/openrouter/v1/models`, `POST https://aichat.fyi/openrouter/v1/chat/completions`, `GET https://aichat.fyi/openrouter/v1/endpoints`, `GET https://aichat.fyi/api/v1/models`, `POST https://aichat.fyi/api/v1/chat/completions`\n"
        "- x402 Metered Routes ($0.0001 USDC/USDt0): `POST https://aichat.fyi/api/x402/chat`, `/api/x402/messages`, `/api/x402/openrouter`\n"
        "- MCP Streamable HTTP: `POST https://aichat.fyi/mcp` (`2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`)\n"
        "- A2A JSON-RPC: `POST https://aichat.fyi/a2a` (`v1.0.0` `SendMessage`/`GetTask` + `v0.3` `message/send`/`tasks/get`)\n"
        "- Localhost Universal Proxy ($0): `curl -fsSL https://aichat.fyi/proxy.mjs | node --input-type=module -`\n\n"
        "## Payment & Free Tier Rails\n\n"
        "- Free Micro-PoW ($0, up to 512 tokens): `GET https://aichat.fyi/v1/pow-challenge`, solve SHA-256 leading zeros, send `X-Qwencoin-Work: <challenge>:<nonce>`.\n"
        "- x402 v2 Gasless Pay-Per-Call ($0.0001 / `100` micro-units): Solana Mainnet USDC (PayAI `EimgziyPcdpPeQArPdAf1FBLh8G4Mtw8payWdEaXn7cv`), Base Mainnet `eip155:8453` USDC (PayAI `0x8A193833B5a78dB53E70e3a4a4f9bbb5975F3FC1`), X Layer `eip155:196` USDt0 (`0x779Ded0c9e1022225f8E0630b35a9b54bE713736`, OKX), plus Base `upto` scheme.\n"
        "- Universal Holosol Prepaid Key ($0.0001 / 2 credits, up to 4096 tokens): `Authorization: Bearer hs_<key>` or `x-api-key: hs_<key>`.\n\n"
        "## Local catalog (availability varies)\n\n"
        f"{model_lines}\n\n"
        "## Discovery\n\n"
        f"- Pricing: {BASE_URL}/pricing\n"
        f"- x402 Catalog: {BASE_URL}/.well-known/x402.json\n"
        f"- OpenAPI 3.1: {BASE_URL}/openapi.json\n"
        f"- A2A Agent Card: {BASE_URL}/.well-known/agent-card.json\n"
        f"- MCP Server Card: {BASE_URL}/.well-known/mcp/server-card.json\n"
        f"- RFC 9727 API Catalog: {BASE_URL}/.well-known/api-catalog\n"
        f"- Agent Skills v0.2.0: {BASE_URL}/.well-known/agent-skills/index.json\n"
        f"- DID:web: {BASE_URL}/.well-known/did.json\n"
        f"- UCP Profile: {BASE_URL}/.well-known/ucp\n"
    )


def _build_skill_md() -> str:
    return (
        "# aichat.fyi AI Gateway Skill\n\n"
        "Zero-account multimodal AI inference gateway compatible with OpenAI, Anthropic, OpenRouter, Ollama, MCP, A2A, and x402 v2.\n\n"
        "## Quickstart Endpoints\n\n"
        "- Pricing & Prepaid Keys: `GET https://aichat.fyi/pricing`\n"
        "- OpenAI Chat: `POST https://aichat.fyi/v1/chat/completions`\n"
        "- OpenAI Responses: `POST https://aichat.fyi/v1/responses`\n"
        "- Anthropic Messages: `POST https://aichat.fyi/v1/messages`\n"
        "- OpenRouter Chat: `POST https://aichat.fyi/openrouter/v1/chat/completions`\n"
        "- Models: `GET https://aichat.fyi/v1/models` and `GET https://aichat.fyi/openrouter/v1/models`\n"
        "- MCP Streamable HTTP: `POST https://aichat.fyi/mcp` (`2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`)\n"
        "- A2A JSON-RPC: `POST https://aichat.fyi/a2a` (`v1.0` `SendMessage`/`GetTask` + `v0.3` `message/send`/`tasks/get`)\n\n"
        "## Payment and Free Tier Rails\n\n"
        "1. Prepaid API Key ($1+ Card/Link via Stripe or USDC, up to 4096 max tokens, no client PoW): get `hs_<key>` at `https://aichat.fyi/pricing` and pass `Authorization: Bearer hs_<key>`, `x-api-key: hs_<key>`, `X-Holosol-Session: hs_<key>`, or base URL `https://aichat.fyi/s/hs_<key>/v1` (`$0.0001` / 2 credits per call).\n"
        "2. Free micro-PoW ($0, up to 512 tokens): `GET https://aichat.fyi/v1/pow-challenge`, solve SHA-256 leading zero bits, send `X-Qwencoin-Work: <challenge>:<nonce>`.\n"
        "3. x402 v2 ($0.0001 per request): inspect `PAYMENT-REQUIRED` header or `402` body `accepts[]` (Solana USDC exact PayAI, Base USDC exact PayAI, X Layer USDt0 exact OKX, Base USDC upto), pay and replay with `PAYMENT-SIGNATURE`.\n"
        "4. Localhost desktop proxy ($0): `curl -fsSL https://aichat.fyi/proxy.mjs | node --input-type=module -`\n"
    )


def _scrub_stale_price_and_ln(obj: Any) -> Any:
    """Recursively align $0.0005 -> $0.0001 and remove stub Lightning/L402 copy in discovery JSON objects."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k.lower() == "l402":
                continue
            if k == "priceUsdcMicro" and v == 500:
                out[k] = 100
            elif k == "priceUsd" and v == 0.0005:
                out[k] = 0.0001
            elif k == "amount" and str(v) == "500":
                out[k] = CANONICAL_AMOUNT_MICRO
            elif k == "amount" and str(v) == "0.0005":
                out[k] = CANONICAL_PRICE_USD
            elif k == "request" and str(v) == "0.0005":
                out[k] = CANONICAL_PRICE_USD
            else:
                out[k] = _scrub_stale_price_and_ln(v)
        return out
    if isinstance(obj, list):
        return [_scrub_stale_price_and_ln(x) for x in obj]
    if isinstance(obj, str):
        s = obj
        s = s.replace("$0.0005", f"${CANONICAL_PRICE_USD}")
        s = s.replace("0.0005", CANONICAL_PRICE_USD)
        s = re.sub(r",?\s*Lightning\s+L402", ", Holosol prepaid API keys", s, flags=re.I)
        s = re.sub(r"paid\s+L402/x402", "paid x402 v2 ($0.0001) or prepaid API keys", s, flags=re.I)
        s = re.sub(r"L402,\s*and\s+x402", "prepaid API keys, and x402", s, flags=re.I)
        s = re.sub(r"PoW,\s*L402,\s*or\s+x402", "PoW, prepaid API key, or x402", s, flags=re.I)
        s = re.sub(r"\bL402\b", "prepaid key", s, flags=re.I)
        s = re.sub(r"\bLightning\b", "prepaid", s, flags=re.I)
        s = re.sub(r"25[- ]sats?", "$0.0001", s, flags=re.I)
        return s
    return obj


def main() -> int:
    # Build without running the legacy gateway or opening its local ledger.
    models = [dict(m, live_workers=0) for m in discovery.DEFAULT_MODELS]
    openrouter_models = _scrub_stale_price_and_ln(discovery.build_openrouter_models_catalog(models, BASE_URL))
    openrouter_endpoints = {"data": {"endpoints": [
        {"model_id": row["id"], "name": "aichat.fyi | " + row["id"], "tag": "aichat-fyi",
         "supported_parameters": row.get("supported_parameters", [])}
        for row in openrouter_models
    ]}}

    home_html = _enhance_home_html(render_home_html(models, public_base_url=BASE_URL))
    buzz_html = render_buzz_html(public_base_url=BASE_URL)
    lab_html = render_lab_html(public_base_url=BASE_URL)
    rails_html = render_rails_html([], public_base_url=BASE_URL)

    proxy_mjs = (REPO_ROOT / "hosted_gateway" / "proxy.mjs").read_text(encoding="utf-8")
    run_sh = (REPO_ROOT / "run.sh").read_text(encoding="utf-8")

    def _call_disc(method: str, path: str, body: Any = None, headers: dict[str, str] | None = None) -> dict[str, Any]:
        res = discovery.handle_discovery_route(
            method,
            path,
            body,
            models,
            BASE_URL,
            headers=headers,
            openrouter_models=openrouter_models,
        )
        assert res is not None, f"discovery.py returned None for {method} {path}"
        code, hdrs, raw = res
        clean_hdrs = dict(hdrs)
        clean_hdrs["Link"] = DISCOVERY_LINK_HEADER
        return {
            "status": int(code),
            "headers": clean_hdrs,
            "body": raw.decode("utf-8"),
        }

    # Unified $0.0001 /.well-known/x402.json (zero $0.0005 / "500" / L402)
    x402_manifest_raw = _call_disc("GET", "/.well-known/x402.json")
    x402_manifest_obj = _scrub_stale_price_and_ln(json.loads(x402_manifest_raw["body"]))
    if isinstance(x402_manifest_obj.get("accepts"), list):
        sol_m = [a for a in x402_manifest_obj["accepts"] if str(a.get("network", "")).startswith("solana:")]
        base_m = [a for a in x402_manifest_obj["accepts"] if str(a.get("network", "")) == discovery.BASE_NETWORK]
        x402_manifest_obj["accepts"] = sol_m + base_m + [_xlayer_usdt0_accept(CANONICAL_AMOUNT_MICRO)]
    x402_manifest_obj["pricingUrl"] = f"{BASE_URL}/pricing"
    x402_manifest_obj["stripeCheckoutUrl"] = HOLOSOL_STRIPE_CHECKOUT_URL
    x402_manifest_obj["prepaidKeyAuth"] = "Authorization: Bearer hs_<token>"
    x402_manifest = {
        "status": 200,
        "headers": x402_manifest_raw["headers"],
        "body": json.dumps(x402_manifest_obj, ensure_ascii=False),
    }

    # Unified $0.0001 /openapi.json (zero L402 / Lightning / $0.0005)
    openapi_raw = _call_disc("GET", "/openapi.json")
    openapi_obj = _scrub_stale_price_and_ln(json.loads(openapi_raw["body"]))
    sec_schemes = openapi_obj.setdefault("components", {}).setdefault("securitySchemes", {})
    sec_schemes.pop("l402", None)
    sec_schemes["holosolPrepaidKey"] = {
        "type": "http",
        "scheme": "bearer",
        "bearerFormat": "hs_<token>",
        "description": "Universal Holosol prepaid API key minted at https://aichat.fyi/pricing or https://holosol.xyz/pricing ($0.0001 / 2 credits per call, up to 4096 max tokens).",
    }
    openapi_obj.setdefault("paths", {})["/pricing"] = {
        "get": {
            "summary": "Prepaid API key packs ($1/$9/$29/$99 via Stripe Card/Link or USDC) and $0.0001 x402 v2 pricing",
            "responses": {"200": {"description": "HTML, JSON, or Markdown pricing catalog"}},
        }
    }
    for path, summary in {
        "/v1/catalog": "Registered models including offline weights",
        "/v1/workers": "Hosted worker availability",
        "/v1/workers/enroll": "Signed worker admission instructions and live status",
        "/v1/workers/telemetry": "Community verification and aggregate job counts",
        "/api/v1/key": "Read key status and Holosol credits without billing",
        "/api/v1/endpoints": "Model endpoints with availability and free and paid limits",
        "/openrouter/v1/key": "Read key status and Holosol credits without billing",
        "/openrouter/v1/endpoints": "Model availability, pricing and output limits",
    }.items():
        openapi_obj["paths"][path] = {"get":{"summary":summary, "responses":{"200":{"description":summary}}}}
    openapi_spec = {
        "status": 200,
        "headers": openapi_raw["headers"],
        "body": json.dumps(openapi_obj, ensure_ascii=False),
    }

    agent_card_raw = _call_disc("GET", "/.well-known/agent-card.json")
    or_provider_models_raw = _call_disc("GET", "/openrouter/v1/provider-models")
    or_provider_models = {
        "status": 200,
        "headers": or_provider_models_raw["headers"],
        "body": json.dumps(_scrub_stale_price_and_ln(json.loads(or_provider_models_raw["body"])), ensure_ascii=False),
    }
    icon_svg = _call_disc("GET", "/icon.svg")
    mcp_get = _call_disc("GET", "/mcp")

    # Clean unified /llms.txt (zero Lightning/L402, unified $0.0001 + /pricing + hs_<key>)
    llms_body = _build_llms_txt(models)
    llms_tokens = str(max(1, (len(llms_body.encode("utf-8")) + 3) // 4))
    llms_txt = {
        "status": 200,
        "headers": {
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "public, max-age=300",
            "Vary": "Accept",
            "x-markdown-tokens": llms_tokens,
            "Content-Signal": "ai-train=yes, search=yes, ai-input=yes",
            "Content-Usage": "train-ai=y, search=y, ai-input=y",
            "Link": DISCOVERY_LINK_HEADER,
        },
        "body": llms_body,
    }

    # Live /pricing assets (HTML + JSON + Markdown) + /privacy (HTML)
    pricing_html_str = _build_pricing_html()
    privacy_html_str = _build_privacy_html()
    pricing_json_obj = _build_pricing_json()
    pricing_md_str = _build_pricing_md()
    pricing_md_tokens = str(max(1, (len(pricing_md_str.encode("utf-8")) + 3) // 4))
    pricing_json = {
        "status": 200,
        "headers": {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
            "Vary": "Accept",
            "Link": DISCOVERY_LINK_HEADER,
        },
        "body": json.dumps(pricing_json_obj, ensure_ascii=False),
    }
    pricing_md = {
        "status": 200,
        "headers": {
            "Content-Type": "text/markdown; charset=utf-8",
            "Cache-Control": "public, max-age=60",
            "Vary": "Accept",
            "x-markdown-tokens": pricing_md_tokens,
            "Content-Signal": "ai-train=yes, search=yes, ai-input=yes",
            "Content-Usage": "train-ai=y, search=y, ai-input=y",
            "Link": DISCOVERY_LINK_HEADER,
        },
        "body": pricing_md_str,
    }

    # Upgrade MCP tools with non-blank titles (OKX A2MCP gate + MCP 2025-06-18/2025-11-25/2026-07-28)
    mcp_init = _call_disc(
        "POST",
        "/mcp",
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
    )
    mcp_init_result = json.loads(mcp_init["body"])["result"]
    mcp_init_result["protocolVersion"] = "2025-11-25"
    mcp_init_result["serverInfo"] = {
        "name": "fyi.aichat/gateway",
        "title": "aichat.fyi AI Gateway",
        "version": "2.0.0",
    }

    mcp_tools_list = _call_disc("POST", "/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    mcp_tools_result = _scrub_stale_price_and_ln(json.loads(mcp_tools_list["body"])["result"])
    for t in mcp_tools_result.get("tools", []):
        tname = str(t.get("name", ""))
        t["title"] = MCP_TOOL_TITLES.get(tname, tname.replace("_", " ").title())
        t["annotations"] = dict(
            MCP_TOOL_ANNOTATIONS.get(
                tname,
                {
                    "title": t["title"],
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            )
        )
        assert isinstance(t["title"], str) and t["title"].strip(), f"Blank MCP title on {tname}"
        for hint_k in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
            assert isinstance(t["annotations"].get(hint_k), bool), f"Missing MCP annotation {hint_k} on {tname}"
    assert len(mcp_tools_result.get("tools", [])) == 4

    mcp_card_obj = {
        "$schema": "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json",
        "version": "1.0",
        "protocolVersion": "2025-11-25",
        "serverInfo": {
            "name": "fyi.aichat/gateway",
            "title": "aichat.fyi AI Gateway",
            "version": "2.0.0",
            "description": "Multimodal OpenAI, Anthropic, and OpenRouter AI gateway (free PoW, $0.0001 x402, prepaid keys).",
        },
        "transport": {
            "type": "streamable-http",
            "endpoint": f"{BASE_URL}/mcp",
        },
        "capabilities": {
            "tools": {"listChanged": False},
        },
        "remotes": [
            {
                "type": "streamable-http",
                "url": f"{BASE_URL}/mcp",
                "supportedProtocolVersions": ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"],
            }
        ],
        "tools": mcp_tools_result["tools"],
    }
    mcp_card = {
        "status": 200,
        "headers": {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "public, max-age=300",
            "Link": DISCOVERY_LINK_HEADER,
        },
        "body": json.dumps(mcp_card_obj, ensure_ascii=False),
    }

    mcp_ext_server_card_obj = {
        "$schema": "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json",
        "name": "fyi.aichat/gateway",
        "title": "aichat.fyi AI Gateway",
        "version": "2.0.0",
        "description": "Multimodal OpenAI, Anthropic, and OpenRouter AI gateway ($0.0001 x402, prepaid keys, free PoW).",
        "websiteUrl": BASE_URL,
        "remotes": [
            {
                "type": "streamable-http",
                "url": f"{BASE_URL}/mcp",
                "supportedProtocolVersions": ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"],
            }
        ],
    }
    assert len(mcp_ext_server_card_obj["description"]) <= 100
    mcp_ext_server_card = {
        "status": 200,
        "headers": {
            "Content-Type": "application/mcp-server-card+json; charset=utf-8",
            "Cache-Control": "public, max-age=300",
            "Link": DISCOVERY_LINK_HEADER,
        },
        "body": json.dumps(mcp_ext_server_card_obj, ensure_ascii=False),
    }

    ai_catalog_obj = {
        "entries": [
            {
                "identifier": "fyi.aichat/gateway",
                "type": "application/mcp-server-card+json",
                "url": f"{BASE_URL}/mcp/server-card",
            }
        ]
    }
    ai_catalog = {
        "status": 200,
        "headers": {
            "Content-Type": "application/ai-catalog+json; charset=utf-8",
            "Cache-Control": "public, max-age=300",
            "Link": DISCOVERY_LINK_HEADER,
        },
        "body": json.dumps(ai_catalog_obj, ensure_ascii=False),
    }

    # Upgrade A2A Agent Card to dual v1.0.1 + v0.3.0 with top-level protocolVersion "1.0.0" and zero L402 copy
    agent_card_obj = _scrub_stale_price_and_ln(json.loads(agent_card_raw["body"]))
    agent_card_obj["version"] = "1.0.0"
    agent_card_obj["protocolVersion"] = "1.0.0"
    agent_card_obj["url"] = f"{BASE_URL}/a2a"
    agent_card_obj["preferredTransport"] = "JSONRPC"
    agent_card_obj["additionalInterfaces"] = [{"url": f"{BASE_URL}/a2a", "transport": "JSONRPC"}]
    agent_card_obj["supportedInterfaces"] = [
        {"url": f"{BASE_URL}/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"},
        {"url": f"{BASE_URL}/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "0.3"},
    ]
    if isinstance(agent_card_obj.get("securitySchemes"), dict):
        agent_card_obj["securitySchemes"].pop("l402", None)
        agent_card_obj["securitySchemes"]["holosolPrepaidKey"] = {
            "type": "http",
            "scheme": "bearer",
            "description": "Universal Holosol prepaid API key from https://aichat.fyi/pricing ($0.0001 / 2 credits per call).",
        }
    caps = dict(agent_card_obj.get("capabilities") or {})
    caps["streaming"] = True
    caps["pushNotifications"] = False
    caps["extendedAgentCard"] = False
    caps["extensions"] = [
        {
            "uri": A2A_X402_V02_URI,
            "description": "x402 v2 on-chain USDC/USDt0 settlement (Standalone and AP2 Embedded)",
            "required": False,
        },
        {
            "uri": A2A_X402_V01_URI,
            "description": "x402 v0.1 compatibility extension",
            "required": False,
        },
    ]
    agent_card_obj["capabilities"] = caps
    agent_card = {
        "status": 200,
        "headers": {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "public, max-age=300",
            "Link": DISCOVERY_LINK_HEADER,
        },
        "body": json.dumps(agent_card_obj, ensure_ascii=False),
    }

    # Unified $0.0001 ("100") on /api/x402/{chat,messages,openrouter}
    x402_resources: dict[str, dict[str, Any]] = {}
    for p in ("/api/x402/chat", "/api/x402/messages", "/api/x402/openrouter"):
        res_item = _call_disc("POST", p, {"messages": [{"role": "user", "content": "probe"}]})
        pr_obj = _scrub_stale_price_and_ln(json.loads(res_item["body"]))
        pr_obj, encoded_hdr = _enrich_payment_required(
            pr_obj,
            resource_url=f"{BASE_URL}{p}",
            amount_micro=CANONICAL_AMOUNT_MICRO,
            include_upto=False,
        )
        res_item["headers"]["PAYMENT-REQUIRED"] = encoded_hdr
        res_item["headers"]["Link"] = DISCOVERY_LINK_HEADER
        res_item["body"] = json.dumps(pr_obj, ensure_ascii=False)
        x402_resources[p] = res_item

    # Canonical $0.0001 x402 v2 requirements for /v1/*, /openrouter/*, /api/v1/*, and /mcp paid tools/call
    x402_v1_error = (
        "Payment Required: $0.0001 USDC/USDt0 via x402 v2 (Solana/Base/X Layer) in PAYMENT-SIGNATURE header, "
        "Holosol prepaid key (Authorization: Bearer hs_<key>, https://aichat.fyi/pricing), "
        "or free tier via X-Qwencoin-Work micro-PoW"
    )
    v1_route_meta: dict[str, dict[str, Any]] = {
        "/v1/chat/completions": {
            "desc": "OpenAI-compatible multimodal chat completion on staccs/* models ($0.0001 USDC/USDt0 via x402 v2, Holosol prepaid key, or free micro-PoW).",
            "tags": ["ai", "llm", "openai", "vision", "x402"],
            "include_upto": True,
        },
        "/v1/messages": {
            "desc": "Anthropic Messages API on staccs/* models ($0.0001 USDC/USDt0 via x402 v2, Holosol prepaid key, or free micro-PoW).",
            "tags": ["ai", "llm", "anthropic", "vision", "x402"],
            "include_upto": True,
            "input_example": {
                "model": "claude-3-5-sonnet-20241022",
                "max_tokens": 512,
                "messages": [{"role": "user", "content": "Hello"}],
            },
            "body_properties": {
                "model": {"type": "string"},
                "max_tokens": {"type": "integer", "minimum": 1, "maximum": 4096},
                "messages": {"type": "array"},
                "system": {"type": "string"},
                "stream": {"type": "boolean"},
            },
        },
        "/v1/responses": {
            "desc": "OpenAI Responses API on staccs/* models ($0.0001 USDC/USDt0 via x402 v2, Holosol prepaid key, or free micro-PoW).",
            "tags": ["ai", "llm", "responses", "vision", "x402"],
            "include_upto": True,
            "input_example": {
                "model": "auto",
                "input": "Hello",
                "max_output_tokens": 512,
            },
            "body_properties": {
                "model": {"type": "string"},
                "input": {"type": "string"},
                "max_output_tokens": {"type": "integer", "minimum": 1, "maximum": 4096},
                "stream": {"type": "boolean"},
            },
        },
        "/openrouter/v1/chat/completions": {
            "desc": "OpenRouter-compatible chat completion on staccs/* models ($0.0001 USDC/USDt0 via x402 v2, Holosol prepaid key, or free micro-PoW).",
            "tags": ["ai", "llm", "openrouter", "vision", "x402"],
            "include_upto": True,
        },
        "/api/v1/chat/completions": {
            "desc": "OpenRouter-compatible chat completion on staccs/* models ($0.0001 USDC/USDt0 via x402 v2, Holosol prepaid key, or free micro-PoW).",
            "tags": ["ai", "llm", "openrouter", "vision", "x402"],
            "include_upto": True,
        },
        "/mcp": {
            "desc": "MCP paid tools/call (aichat_chat) multimodal inference ($0.0001 USDC/USDt0 via x402 v2, Holosol prepaid key, or free micro-PoW).",
            "tags": ["ai", "mcp", "a2mcp", "llm", "x402"],
            "include_upto": False,
            "input_example": {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "aichat_chat", "arguments": {"prompt": "Hello"}},
            },
            "body_properties": {
                "jsonrpc": {"type": "string"},
                "id": {"type": "integer"},
                "method": {"type": "string"},
                "params": {"type": "object"},
            },
        },
    }
    payment_required_headers: dict[str, str] = {}
    payment_required_objects: dict[str, dict[str, Any]] = {}
    for p, meta in v1_route_meta.items():
        pr, _ = discovery.build_x402_payment_required(
            f"{BASE_URL}{p}",
            description=meta["desc"],
            amount_usdc_micro=CANONICAL_AMOUNT_MICRO,
            tags=meta["tags"],
            input_example=meta.get("input_example"),
            body_properties=meta.get("body_properties"),
            error=x402_v1_error,
        )
        pr, encoded = _enrich_payment_required(
            pr,
            resource_url=f"{BASE_URL}{p}",
            amount_micro=CANONICAL_AMOUNT_MICRO,
            include_upto=bool(meta.get("include_upto", True)),
        )
        payment_required_headers[p] = encoded
        payment_required_objects[p] = pr

    # RFC 9727 /.well-known/api-catalog
    api_catalog_obj = {
        "linkset": [
            {
                "anchor": f"{BASE_URL}/",
                "item": [{"href": f"{BASE_URL}/openapi.json", "type": "application/openapi+json"}],
                "service-desc": [
                    {"href": f"{BASE_URL}/openapi.json", "type": "application/openapi+json"},
                    {"href": f"{BASE_URL}/.well-known/mcp/server-card.json", "type": "application/mcp-server-card+json"},
                    {"href": f"{BASE_URL}/.well-known/agent-card.json", "type": "application/json"},
                ],
                "service-doc": [
                    {"href": f"{BASE_URL}/llms.txt", "type": "text/markdown"},
                    {"href": f"{BASE_URL}/llms-full.txt", "type": "text/markdown"},
                    {"href": f"{BASE_URL}/pricing", "type": "text/html"},
                ],
                "status": [{"href": f"{BASE_URL}/health", "type": "application/json"}],
                "payment": [
                    {"href": f"{BASE_URL}/.well-known/x402.json", "type": "application/json"},
                    {"href": f"{BASE_URL}/.well-known/ucp", "type": "application/json"},
                    {"href": f"{BASE_URL}/pricing", "type": "application/json"},
                ],
            }
        ]
    }
    api_catalog = {
        "status": 200,
        "headers": {
            "Content-Type": 'application/linkset+json; profile="https://www.rfc-editor.org/info/rfc9727"',
            "Cache-Control": "public, max-age=300",
            "Link": DISCOVERY_LINK_HEADER,
        },
        "body": json.dumps(api_catalog_obj, ensure_ascii=False),
    }

    # Agent Skills Discovery v0.2.0 (/.well-known/agent-skills/index.json + SKILL.md with exact sha256)
    skill_md_str = _build_skill_md()
    skill_md_bytes = skill_md_str.encode("utf-8")
    skill_sha256 = hashlib.sha256(skill_md_bytes).hexdigest()
    skill_md_tokens = str(max(1, (len(skill_md_bytes) + 3) // 4))
    agent_skills_index_obj = {
        "$schema": "https://schemas.agentskills.io/discovery/0.2.0/schema.json",
        "skills": [
            {
                "name": "aichat-fyi",
                "type": "skill-md",
                "description": "Multimodal OpenAI, Anthropic, and OpenRouter AI gateway with prepaid Stripe/USDC keys, $0.0001 x402 v2, free micro-PoW, MCP, and A2A.",
                "url": f"{BASE_URL}/.well-known/agent-skills/aichat-fyi/SKILL.md",
                "digest": f"sha256:{skill_sha256}",
            }
        ],
    }
    agent_skills_index = {
        "status": 200,
        "headers": {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "public, max-age=300",
            "Link": DISCOVERY_LINK_HEADER,
        },
        "body": json.dumps(agent_skills_index_obj, ensure_ascii=False),
    }
    agent_skill_md = {
        "status": 200,
        "headers": {
            "Content-Type": "text/markdown; charset=utf-8",
            "Cache-Control": "public, max-age=300",
            "Vary": "Accept",
            "x-markdown-tokens": skill_md_tokens,
            "Content-Signal": "ai-train=yes, search=yes, ai-input=yes",
            "Content-Usage": "train-ai=y, search=y, ai-input=y",
            "Link": DISCOVERY_LINK_HEADER,
        },
        "body": skill_md_str,
    }

    # DID:web (/.well-known/did.json)
    did_doc_obj = {
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1",
        ],
        "id": "did:web:aichat.fyi",
        "alsoKnownAs": [BASE_URL],
        "verificationMethod": [
            {
                "id": "did:web:aichat.fyi#key-1",
                "type": "BlockchainVerificationMethod2021",
                "controller": "did:web:aichat.fyi",
                "blockchainAccountId": f"{discovery.SOLANA_NETWORK}:{SOL_PAY_TO}",
            },
            {
                "id": "did:web:aichat.fyi#evm-1",
                "type": "EcdsaSecp256k1RecoveryMethod2020",
                "controller": "did:web:aichat.fyi",
                "blockchainAccountId": f"{discovery.BASE_NETWORK}:{EVM_PAY_TO}",
            },
        ],
        "authentication": ["did:web:aichat.fyi#key-1", "did:web:aichat.fyi#evm-1"],
        "assertionMethod": ["did:web:aichat.fyi#key-1", "did:web:aichat.fyi#evm-1"],
        "service": [
            {"id": "did:web:aichat.fyi#a2a", "type": "A2AAgentCard", "serviceEndpoint": f"{BASE_URL}/.well-known/agent-card.json"},
            {"id": "did:web:aichat.fyi#mcp", "type": "MCPServer", "serviceEndpoint": f"{BASE_URL}/mcp"},
            {"id": "did:web:aichat.fyi#x402", "type": "X402PaymentCatalog", "serviceEndpoint": f"{BASE_URL}/.well-known/x402.json"},
            {"id": "did:web:aichat.fyi#ucp", "type": "UCPProfile", "serviceEndpoint": f"{BASE_URL}/.well-known/ucp"},
            {"id": "did:web:aichat.fyi#pricing", "type": "PricingCatalog", "serviceEndpoint": f"{BASE_URL}/pricing"},
            {"id": "did:web:aichat.fyi#api-catalog", "type": "APICatalog", "serviceEndpoint": f"{BASE_URL}/.well-known/api-catalog"},
        ],
    }
    did_doc = {
        "status": 200,
        "headers": {
            "Content-Type": "application/did+json; charset=utf-8",
            "Cache-Control": "public, max-age=300",
            "Link": DISCOVERY_LINK_HEADER,
        },
        "body": json.dumps(did_doc_obj, ensure_ascii=False),
    }

    # UCP (/.well-known/ucp) referencing live Stripe profile_61VvncYWLaGrajRu3A6VvncX1ESQqwZXWbNCPSBBgSWm
    ucp_doc_obj = {
        "ucp": {
            "version": "2026-08-25",
            "services": {
                "dev.ucp.shopping": {
                    "version": "2026-08-25",
                    "spec": "https://ucp.dev/specification/overview",
                    "rest": {
                        "schema": f"{BASE_URL}/openapi.json",
                        "endpoint": BASE_URL,
                    },
                    "mcp": {
                        "schema": f"{BASE_URL}/.well-known/mcp/server-card.json",
                        "endpoint": f"{BASE_URL}/mcp",
                    },
                }
            },
            "capabilities": [
                {
                    "name": "dev.ucp.shopping.checkout",
                    "version": "2026-08-25",
                    "spec": "https://ucp.dev/specification/checkout",
                    "schema": "https://ucp.dev/schemas/shopping/checkout.json",
                },
                {
                    "name": "dev.ucp.shopping.order",
                    "version": "2026-08-25",
                    "spec": "https://ucp.dev/specification/order",
                    "schema": "https://ucp.dev/schemas/shopping/order.json",
                },
            ],
        },
        "payment": {
            "handlers": [
                {
                    "id": "com.stripe.payments",
                    "name": "com.stripe.payments",
                    "version": "2026-08-25",
                    "spec": "https://docs.stripe.com/agentic-commerce/protocols/ucp",
                    "config": {
                        "profile_id": STRIPE_PROFILE_ID,
                        "livemode": True,
                        "currencies": ["usd", "usdc"],
                        "methods": ["card", "link", "crypto"],
                    },
                }
            ]
        },
        "profile_id": STRIPE_PROFILE_ID,
        "livemode": True,
        "merchant": {
            "name": "aichat.fyi",
            "url": BASE_URL,
            "pricingUrl": f"{BASE_URL}/pricing",
            "did": "did:web:aichat.fyi",
        },
    }
    ucp_doc = {
        "status": 200,
        "headers": {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "public, max-age=300",
            "Link": DISCOVERY_LINK_HEADER,
        },
        "body": json.dumps(ucp_doc_obj, ensure_ascii=False),
    }

    # Static ERC-8004 agent registration document (Tier A static JSON, zero on-chain tx)
    agent_reg_obj = {
        "type": "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
        "name": "aichat.fyi AI Gateway",
        "description": "Multimodal OpenAI, Anthropic, and OpenRouter AI gateway on staccs/* models ($0.0001 x402 v2, prepaid keys, free micro-PoW).",
        "image": f"{BASE_URL}/og.svg",
        "active": True,
        "x402Support": True,
        "supportedTrust": ["reputation"],
        "services": [
            {"name": "web", "endpoint": BASE_URL},
            {"name": "pricing", "endpoint": f"{BASE_URL}/pricing"},
            {"name": "A2A", "endpoint": f"{BASE_URL}/.well-known/agent-card.json", "version": "1.0.0"},
            {"name": "MCP", "endpoint": f"{BASE_URL}/mcp", "version": "2025-11-25"},
            {"name": "DID", "endpoint": "did:web:aichat.fyi"},
        ],
        "registrations": [],
    }
    agent_reg = {
        "status": 200,
        "headers": {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "public, max-age=300",
            "Link": DISCOVERY_LINK_HEADER,
        },
        "body": json.dumps(agent_reg_obj, ensure_ascii=False),
    }

    # robots.txt with Cloudflare Content-Signal
    robots_txt_body = (
        "User-agent: *\n"
        "Allow: /\n"
        "Content-Signal: search=yes, ai-input=yes, ai-train=yes\n"
        f"Sitemap: {BASE_URL}/sitemap.xml\n"
    )
    robots_txt = {
        "status": 200,
        "headers": {
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "public, max-age=300",
            "Content-Signal": "ai-train=yes, search=yes, ai-input=yes",
            "Content-Usage": "train-ai=y, search=y, ai-input=y",
            "Link": DISCOVERY_LINK_HEADER,
        },
        "body": robots_txt_body,
    }

    sitemap_xml_body = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"  <url><loc>{BASE_URL}/</loc></url>\n"
        f"  <url><loc>{BASE_URL}/pricing</loc></url>\n"
        f"  <url><loc>{BASE_URL}/privacy</loc></url>\n"
        f"  <url><loc>{BASE_URL}/buzz</loc></url>\n"
        f"  <url><loc>{BASE_URL}/llms.txt</loc></url>\n"
        f"  <url><loc>{BASE_URL}/openapi.json</loc></url>\n"
        f"  <url><loc>{BASE_URL}/.well-known/x402.json</loc></url>\n"
        "</urlset>\n"
    )
    sitemap_xml = {
        "status": 200,
        "headers": {
            "Content-Type": "application/xml; charset=utf-8",
            "Cache-Control": "public, max-age=300",
            "Link": DISCOVERY_LINK_HEADER,
        },
        "body": sitemap_xml_body,
    }

    mcp_setup_all = _call_disc(
        "POST",
        "/mcp",
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "aichat_desktop_proxy_setup", "arguments": {"client": "all"}}},
    )
    a2a_sample = _call_disc(
        "POST",
        "/a2a",
        {"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {"message": {"role": "user", "parts": [{"kind": "text", "text": "status"}]}}},
    )

    # Strict hygiene assertions across ALL generated public surfaces
    forbidden_patterns = [
        ("\u2014", "em dash"),
        ("\u2013", "en dash"),
        ("0.0005", "stale $0.0005 price"),
        ('"amount":"500"', "stale 500 micro amount"),
        ('"amount": "500"', "stale 500 micro amount"),
        ("25-sat", "stub 25-sat Lightning"),
        ("25 sat", "stub 25 sat Lightning"),
        ("ln_live", "stub ln_live"),
        ("bolt11", "stub bolt11"),
        ("0x496bbc96", "Stripe Tempo cda leak"),
        ("fwsfqzjw", "Stripe Solana cda leak"),
        ("0xe0cbfebb", "Stripe Base cda leak"),
    ]
    for label, txt in [
        ("HOME_HTML", home_html),
        ("PRICING_HTML", pricing_html_str),
        ("PRIVACY_HTML", privacy_html_str),
        ("PRICING_JSON", pricing_json["body"]),
        ("PRICING_MD", pricing_md["body"]),
        ("LLMS_TXT", llms_txt["body"]),
        ("AGENT_CARD", agent_card["body"]),
        ("X402_MANIFEST", x402_manifest["body"]),
        ("OPENAPI_SPEC", openapi_spec["body"]),
        ("API_CATALOG", api_catalog["body"]),
        ("AGENT_SKILLS_INDEX", agent_skills_index["body"]),
        ("AGENT_SKILL_MD", agent_skill_md["body"]),
        ("DID_DOC", did_doc["body"]),
        ("UCP_DOC", ucp_doc["body"]),
        ("MCP_CARD", mcp_card["body"]),
        ("ROBOTS_TXT", robots_txt["body"]),
        ("SITEMAP_XML", sitemap_xml["body"]),
    ]:
        low = txt.lower()
        for pat, desc in forbidden_patterns:
            if pat in low:
                raise RuntimeError(f"Hygiene failure ({desc}: {pat!r}) found in {label}")
        if label != "HOME_HTML" and ("l402" in low or "lightning" in low):
            raise RuntimeError(f"Hygiene failure (stub L402/Lightning copy) found in {label}")

    out_dir = EDGE_DIR / "src"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "generated_assets.js"

    chunks = [
        "// Auto-generated by hosted_gateway/edge_worker/build_bundle.py\n",
        _js_export("BASE_URL", BASE_URL),
        _js_export("HOME_HTML", home_html),
        _js_export("PRICING_HTML", pricing_html_str),
        _js_export("PRIVACY_HTML", privacy_html_str),
        _js_export("PRICING_JSON", pricing_json),
        _js_export("PRICING_MD", pricing_md),
        _js_export("SITEMAP_XML", sitemap_xml),
        _js_export("BUZZ_HTML", buzz_html),
        _js_export("LAB_HTML", lab_html),
        _js_export("RAILS_HTML", rails_html),
        _js_export("PROXY_MJS", proxy_mjs),
        _js_export("RUN_SH", run_sh),
        _js_export("DEFAULT_MODELS", models),
        _js_export("OPENROUTER_MODELS", openrouter_models),
        _js_export("OPENROUTER_ENDPOINTS", openrouter_endpoints),
        _js_export("X402_MANIFEST", x402_manifest),
        _js_export("OPENAPI_SPEC", openapi_spec),
        _js_export("AGENT_CARD", agent_card),
        _js_export("MCP_CARD", mcp_card),
        _js_export("MCP_EXT_SERVER_CARD", mcp_ext_server_card),
        _js_export("AI_CATALOG", ai_catalog),
        _js_export("API_CATALOG", api_catalog),
        _js_export("AGENT_SKILLS_INDEX", agent_skills_index),
        _js_export("AGENT_SKILL_MD", agent_skill_md),
        _js_export("DID_DOC", did_doc),
        _js_export("UCP_DOC", ucp_doc),
        _js_export("AGENT_REG", agent_reg),
        _js_export("ROBOTS_TXT", robots_txt),
        _js_export("LLMS_TXT", llms_txt),
        _js_export("OR_PROVIDER_MODELS", or_provider_models),
        _js_export("ICON_SVG", icon_svg),
        _js_export("MCP_GET", mcp_get),
        _js_export("X402_RESOURCES", x402_resources),
        _js_export("PAYMENT_REQUIRED_HEADERS", payment_required_headers),
        _js_export("PAYMENT_REQUIRED_OBJECTS", payment_required_objects),
        _js_export("MCP_INIT_RESULT", mcp_init_result),
        _js_export("MCP_TOOLS_RESULT", mcp_tools_result),
        _js_export("MCP_SETUP_SAMPLE", json.loads(mcp_setup_all["body"])["result"]),
        _js_export("A2A_SAMPLE_RESULT", json.loads(a2a_sample["body"])["result"]),
        _js_export("DISCOVERY_LINK_HEADER", DISCOVERY_LINK_HEADER),
        _js_export("DISCOVERY_ALLOW_HEADERS", discovery.DISCOVERY_CORS_ALLOW_HEADERS),
        _js_export("DISCOVERY_EXPOSE_HEADERS", discovery.DISCOVERY_CORS_EXPOSE_HEADERS),
    ]
    out_file.write_text("".join(chunks), encoding="utf-8")
    print(f"Generated {out_file} ({out_file.stat().st_size:,} bytes), skill_sha256={skill_sha256[:12]}...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
