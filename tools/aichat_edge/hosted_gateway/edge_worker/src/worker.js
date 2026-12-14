import { gpuPage } from "./gpu-page.js";
import { quickChat, FAST } from "./fast-chat.js";
export { CommunityOrigin } from "./community-origin.js";
export { EdgeQuota } from "./edge-quota.js";
import { quota, challenge, connect, combinedHealth, scopedSnapshot, supportedText, inferCommunity } from "./pools.js";
import { FREE_LIMIT as HOSTED_FREE_MAX_TOKENS, PAID_LIMIT as HOSTED_PREPAID_MAX_TOKENS, paidLimit, invalidLimit, hostedOutput } from "./paid-output.js";
import { supportsCommunityRouting, workerDirectory } from "./worker-directory.js";
// Cloudflare Worker edge compatibility & Discoverability++ layer for https://aichat.fyi.
// Fronts the live RunPod tunnel origin with zero DNS edits and zero downtime.
// Never logs, stores, or echoes caller BYOK keys, tokens, or raw IPs.

import {
  A2A_SAMPLE_RESULT,
  AGENT_CARD,
  AGENT_REG,
  AGENT_SKILL_MD,
  AGENT_SKILLS_INDEX,
  AI_CATALOG,
  API_CATALOG,
  BASE_URL,
  BUZZ_HTML,
  DEFAULT_MODELS,
  DID_DOC,
  DISCOVERY_ALLOW_HEADERS,
  DISCOVERY_EXPOSE_HEADERS,
  DISCOVERY_LINK_HEADER,
  HOME_HTML,
  ICON_SVG,
  LLMS_TXT,
  MCP_CARD,
  MCP_EXT_SERVER_CARD,
  MCP_GET,
  MCP_INIT_RESULT,
  MCP_SETUP_SAMPLE,
  MCP_TOOLS_RESULT,
  OPENAPI_SPEC,
  OPENROUTER_ENDPOINTS,
  OPENROUTER_MODELS,
  OR_PROVIDER_MODELS,
  PAYMENT_REQUIRED_HEADERS,
  PAYMENT_REQUIRED_OBJECTS,
  PRICING_HTML,
  PRICING_JSON,
  PRICING_MD,
  PRIVACY_HTML,
  PROXY_MJS,
  ROBOTS_TXT,
  RUN_SH,
  SITEMAP_XML,
  UCP_DOC,
  X402_MANIFEST,
  X402_RESOURCES,
} from "./generated_assets.js";

const DEFAULT_MODEL_ID = "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF";
const DEFAULT_ANTHROPIC_VERSION = "2023-06-01";
const HX402_MINT = "CbVwNM5WuBhrGbZTc1Yfxy8Ec2r85trYznuZe4uJb24D";
const TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
const HOLOSOL_PULSE_URL = "https://holosol.xyz/pulse";
const PULSE_LOOP_URL = "https://holosol.xyz/pulse/api/loop";
const PULSE_SNAPSHOT_URL = "https://holosol.xyz/pulse/api/snapshot";
const PULSE_INGEST_URL = "https://holosol.xyz/pulse/api/ingest";
const SOLANA_RPC_FALLBACK = "https://solana.api.pocket.network";
const EDGE_UA = "aichat-edge-compat/1 (stacc-fleet)";
const CACHE_KEY_URL = "https://aichat.fyi/__internal/feedback-loop-cache-v4";

let _liveFeedbackCache = { ts: 0, state: null };

const FUNNEL_DO_NAME = "aichat-fyi-funnel-v2";
const INTERNAL_FUNNEL_UA_RE =
  /stacc-fleet|adv-proto-verify|adv-ui-e2e|holosol-|surebets-x402|torosol-worker|aichat-funnel-verify|aichat-verify|aichat-edge-compat/i;

const FUNNEL_KEYS = [
  "x402.challenged_402",
  "x402.attempted_payment",
  "x402.verify_failed",
  "x402.settled_200",
  "prepaidKey.authAttempts",
  "prepaidKey.served_200",
  "trial.keyServed",
  "prepaidKey.rejected_402",
  "mcp.initializeCalls",
  "mcp.toolsListCalls",
  "mcp.toolsCallFree",
  "mcp.toolsCall402",
  "mcp.toolsCallPaid",
  "a2a.cardFetches",
  "a2a.sendMessageCalls",
  "a2a.sendMessage402",
  "a2a.sendMessagePaid",
  "pricing.pricingViews",
  "pricing.checkoutClicks",
  "trial.powFreeServed",
  "trial.fastVisible",
  "trial.fastCapacityErrors",
  "staccInternal.totalCalls",
  "staccInternal.x402",
  "staccInternal.prepaidKey",
  "staccInternal.mcp",
  "staccInternal.a2a",
  "staccInternal.pricing",
  "staccInternal.trial",
];
const FUNNEL_KEY_SET = new Set(FUNNEL_KEYS);

function isInternalFunnelRequest(request) {
  if (!request?.headers) return false;
  const ua = String(request.headers.get("User-Agent") || "");
  if (INTERNAL_FUNNEL_UA_RE.test(ua)) return true;
  const caller = String(request.headers.get("X-Holosol-Caller") || "").trim().toLowerCase();
  if (caller === "stacc-fleet") return true;
  const probe = String(request.headers.get("X-Holosol-Probe") || "").trim().toLowerCase();
  if (probe === "1" || probe === "true") return true;
  return false;
}

function buildFunnelPayload(counts, meta = {}) {
  const n = (k) => Number(counts[k] || 0);
  const x402 = {
    challenged_402: n("x402.challenged_402"),
    attempted_payment: n("x402.attempted_payment"),
    verify_failed: n("x402.verify_failed"),
    settled_200: n("x402.settled_200"),
  };
  const prepaidKey = {
    authAttempts: n("prepaidKey.authAttempts"),
    served_200: n("prepaidKey.served_200"),
    rejected_402: n("prepaidKey.rejected_402"),
  };
  const mcp = {
    initializeCalls: n("mcp.initializeCalls"),
    toolsListCalls: n("mcp.toolsListCalls"),
    toolsCallFree: n("mcp.toolsCallFree"),
    toolsCall402: n("mcp.toolsCall402"),
    toolsCallPaid: n("mcp.toolsCallPaid"),
  };
  const a2a = {
    cardFetches: n("a2a.cardFetches"),
    sendMessageCalls: n("a2a.sendMessageCalls"),
    sendMessage402: n("a2a.sendMessage402"),
    sendMessagePaid: n("a2a.sendMessagePaid"),
  };
  const pricing = {
    pricingViews: n("pricing.pricingViews"),
    checkoutClicks: n("pricing.checkoutClicks"),
  };
  const trial = {
    powFreeServed: n("trial.powFreeServed"),
    fastVisible: n("trial.fastVisible"),
    fastCapacityErrors: n("trial.fastCapacityErrors"),
    keyServed: n("trial.keyServed"),
  };
  const staccInternal = {
    totalCalls: n("staccInternal.totalCalls"),
    x402: n("staccInternal.x402"),
    prepaidKey: n("staccInternal.prepaidKey"),
    mcp: n("staccInternal.mcp"),
    a2a: n("staccInternal.a2a"),
    pricing: n("staccInternal.pricing"),
    trial: n("staccInternal.trial"),
  };
  return {
    schema: "holosol.funnel.v1",
    ok: true,
    site: BASE_URL,
    service: "aichat.fyi",
    storage: "cloudflare-sqlite-do",
    persistence: "cloudflare-sqlite-do",
    cumulative: true,
    startedAt: meta.startedAt || null,
    updatedAt: meta.updatedAt || null,
    x402,
    prepaidKey,
    mcp,
    a2a,
    pricing,
    trial,
    staccInternal,
    totals: {
      paidServed: x402.settled_200 + prepaidKey.served_200,
      freeTrialServed: trial.powFreeServed + trial.keyServed,
      totalChallenged402: x402.challenged_402,
    },
  };
}

export class FunnelCounterDO {
  constructor(state) {
    this.sql = state.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS funnel_counters (
        k TEXT PRIMARY KEY,
        v INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS funnel_meta (
        k TEXT PRIMARY KEY,
        v TEXT NOT NULL
      );
    `);
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "POST" && url.pathname === "/inc") {
      let body = null;
      try {
        body = await request.json();
      } catch {
        return new Response(JSON.stringify({ ok: false, error: "bad_json" }), {
          status: 400,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        });
      }
      const deltas = body && typeof body.deltas === "object" && body.deltas ? body.deltas : {};
      const nowIso = new Date().toISOString();
      let applied = 0;
      for (const [k, rawVal] of Object.entries(deltas)) {
        if (!FUNNEL_KEY_SET.has(k)) continue;
        const delta = Math.trunc(Number(rawVal));
        if (!Number.isFinite(delta) || delta < 1 || delta > 1000) continue;
        this.sql.exec(
          "INSERT INTO funnel_counters (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = v + excluded.v",
          k,
          delta
        );
        applied += 1;
      }
      if (applied > 0) {
        this.sql.exec("INSERT OR IGNORE INTO funnel_meta (k, v) VALUES ('startedAt', ?)", nowIso);
        this.sql.exec(
          "INSERT INTO funnel_meta (k, v) VALUES ('updatedAt', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
          nowIso
        );
      }
      return new Response(JSON.stringify({ ok: true, applied }), {
        status: 200,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      });
    }

    if (request.method === "GET" && url.pathname === "/snapshot") {
      const counts = {};
      for (const row of this.sql.exec("SELECT k, v FROM funnel_counters")) {
        counts[String(row.k)] = Number(row.v || 0);
      }
      const meta = {};
      for (const row of this.sql.exec("SELECT k, v FROM funnel_meta")) {
        meta[String(row.k)] = String(row.v || "");
      }
      return new Response(JSON.stringify(buildFunnelPayload(counts, meta)), {
        status: 200,
        headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
      });
    }

    return new Response("not_found", { status: 404 });
  }
}

async function recordFunnel(env, request, deltas) {
  if (!env?.FUNNEL_DO || !deltas || typeof deltas !== "object") return;
  const clean = {};
  let hasAny = false;
  if (isInternalFunnelRequest(request)) {
    const seenGroups = new Set();
    for (const [k, v] of Object.entries(deltas)) {
      if (FUNNEL_KEY_SET.has(k) && Number(v) > 0) {
        const grp = k.split(".")[0];
        const ik = `staccInternal.${grp}`;
        if (FUNNEL_KEY_SET.has(ik)) seenGroups.add(ik);
        hasAny = true;
      }
    }
    if (!hasAny) return;
    clean["staccInternal.totalCalls"] = 1;
    for (const ik of seenGroups) clean[ik] = 1;
  } else {
    for (const [k, v] of Object.entries(deltas)) {
      if (FUNNEL_KEY_SET.has(k) && !k.startsWith("staccInternal.") && Number(v) > 0) {
        clean[k] = Math.trunc(Number(v));
        hasAny = true;
      }
    }
    if (!hasAny) return;
  }
  try {
    const stub = env.FUNNEL_DO.get(env.FUNNEL_DO.idFromName(FUNNEL_DO_NAME));
    await stub.fetch("https://funnel.internal/inc", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ deltas: clean }),
    });
  } catch {
    // Fail-open so telemetry never blocks live requests.
  }
}

async function readFunnelSnapshot(env) {
  if (!env?.FUNNEL_DO) return buildFunnelPayload({}, {});
  try {
    const stub = env.FUNNEL_DO.get(env.FUNNEL_DO.idFromName(FUNNEL_DO_NAME));
    const resp = await stub.fetch("https://funnel.internal/snapshot", { method: "GET" });
    if (resp.ok) return await resp.json();
  } catch {
    // Fall through to zeroed payload only if DO binding unavailable.
  }
  return buildFunnelPayload({}, {});
}

const SHORT_MODEL_ALIASES = {
  "staccs/qwen3-4b": "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
  "qwen3-4b": "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
  "qwen3:4b": "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
  "qwen-4b": "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
  "staccs/qwen3.5-9b": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
  "qwen3.5-9b": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
  "qwen3.5:9b": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
  "qwen3.5-9b-ablit": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
  "qwen-9b": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
  "staccs/qwen4-35b": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
  "qwen4-35b": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
  "qwen4:35b": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
  "qwen-35b": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
  "staccs/deepseek-v4.1": "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF",
  "deepseek-v4.1": "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF",
  "deepseek-v4.1:latest": "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF",
  "deepseek-v4.1-flash": "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF",
};

const AUTO_MODELS = new Set(["", "auto", "aichat/auto", "openrouter/auto"]);
const HOSTED_CATALOG_URL = BASE_URL + "/v1/models?include_offline=1";
const HOSTED_REQUEST_USD = "0.0001";


const CORS_ALLOW_HEADERS = Array.from(
  new Set([
    ...DISCOVERY_ALLOW_HEADERS.split(",").map((s) => s.trim()),
    "Accept",
    "Content-Type",
    "Authorization",
    "x-api-key",
    "anthropic-version",
    "anthropic-beta",
    "HTTP-Referer",
    "X-Title",
    "X-OpenRouter-Key",
    "X-Anthropic-Key",
    "X-OpenAI-Key",
    "X-API-KEY",
    "X-API-EXPIRES",
    "X-API-NONCE",
    "X-API-SIGNATURE",
    "X-Qwencoin-Work",
    "X-Aichat-Preimage",
    "X-Aichat-Elysium-Tx",
    "X-Payment-Token",
    "X-Aichat-Payment-Token",
    "X-Aichat-Mode",
    "X-Aichat-Max-Sats",
    "X-Aichat-Approval-Id",
    "Mcp-Session-Id",
    "MCP-Protocol-Version",
    "A2A-Version",
    "X-A2A-Extensions",
    "UCP-Agent",
    "SIGN-IN-WITH-X",
    "Last-Event-ID",
    "PAYMENT-SIGNATURE",
    "X-PAYMENT",
    "X-Holosol-Session",
  ])
).join(", ");

const CORS_EXPOSE_HEADERS = Array.from(
  new Set([
    ...DISCOVERY_EXPOSE_HEADERS.split(",").map((s) => s.trim()),
    "WWW-Authenticate",
    "Payment-Receipt",
    "PAYMENT-REQUIRED",
    "PAYMENT-RESPONSE",
    "EXTENSION-RESPONSES",
    "MCP-Protocol-Version",
    "A2A-Version",
    "X-A2A-Extensions",
    "x-markdown-tokens",
    "Content-Signal",
    "Content-Usage",
    "Link",
    "X-Qwencoin-HF-Repo",
    "X-Qwencoin-Run-Local",
    "X-Aichat-Rail",
    "X-Aichat-Cost-Sats",
    "X-Aichat-Receipt-Id",
    "X-Aichat-Tx-Hash",
    "X-Aichat-Resolved-Model",
    "X-Aichat-Requested-Model",
    "X-Aichat-Vision-Mode",
    "X-Aichat-Upload-Limit",
    "X-Aichat-Max-Tokens-Tier", "X-Aichat-Token-Cap", "X-Aichat-Output-Mode",
    "X-Holosol-Credits-Charged",
    "X-Holosol-Credits-Remaining",
    "anthropic-version",
    "request-id",
  ])
).join(", ");

const HTML_CSP =
  "default-src 'self'; style-src 'unsafe-inline' 'self'; script-src 'self' 'unsafe-inline' https://static.cloudflareinsights.com; " +
  "img-src 'self' data: blob:; connect-src 'self' ws: wss: https://huggingface.co https://holosol.xyz https://cloudflareinsights.com http://127.0.0.1:*; " +
  "base-uri 'none'; form-action 'self'";

function randHex(bytesLen = 8) {
  const arr = new Uint8Array(bytesLen);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
}

function estimateTokens(str) {
  if (!str) return 0;
  return Math.max(1, Math.ceil(str.length / 4));
}

function corsHeaders(extra = {}) {
  const h = new Headers({
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, HEAD, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": CORS_ALLOW_HEADERS,
    "Access-Control-Expose-Headers": CORS_EXPOSE_HEADERS,
  });
  for (const [k, v] of Object.entries(extra)) {
    if (v !== undefined && v !== null) h.set(k, String(v));
  }
  return h;
}

function jsonResponse(obj, status = 200, extra = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: corsHeaders({ "Content-Type": "application/json; charset=utf-8", ...extra }),
  });
}

function staticAssetResponse(asset, method, extra = {}) {
  const h = corsHeaders(asset.headers || {});
  for (const [k, v] of Object.entries(extra)) {
    if (v !== undefined && v !== null) h.set(k, String(v));
  }
  return new Response(method === "HEAD" ? null : asset.body, {
    status: asset.status || 200,
    headers: h,
  });
}

function prefersMarkdown(request) {
  const accept = (request.headers.get("Accept") || "").toLowerCase();
  return accept.includes("text/markdown") && !accept.includes("text/html");
}

function extractBearer(authHeader) {
  const ah = String(authHeader || "").trim();
  if (ah.toLowerCase().startsWith("bearer ")) return ah.slice(7).trim();
  return "";
}

function detectByok(routeKind, requestedModel, headers) {
  const auth = String(headers.get("Authorization") || "").trim();
  const bearer = extractBearer(auth);
  const xApiKey = String(headers.get("x-api-key") || "").trim();
  const xOrKey = String(headers.get("X-OpenRouter-Key") || "").trim();
  const xAntKey = String(headers.get("X-Anthropic-Key") || "").trim();
  const xOaiKey = String(headers.get("X-OpenAI-Key") || "").trim();

  const model = String(requestedModel || "").trim().toLowerCase();
  if (model && (model.startsWith("staccs/") || AUTO_MODELS.has(model) || Object.hasOwn(SHORT_MODEL_ALIASES, model))) return null;
  if (xOrKey) return { provider: "openrouter", apiKey: xOrKey };
  if (bearer.startsWith("sk-or-v1-") || xApiKey.startsWith("sk-or-v1-")) {
    return { provider: "openrouter", apiKey: bearer.startsWith("sk-or-v1-") ? bearer : xApiKey };
  }
  if (routeKind === "anthropic") {
    if (xAntKey) return { provider: "anthropic", apiKey: xAntKey };
    if (xApiKey.startsWith("sk-ant-")) return { provider: "anthropic", apiKey: xApiKey };
    if (bearer.startsWith("sk-ant-")) return { provider: "anthropic", apiKey: bearer };
    return null;
  }
  if (xOaiKey) return { provider: "openai", apiKey: xOaiKey };
  const lowM = String(requestedModel || "").trim().toLowerCase();
  if (bearer.startsWith("sk-") && !bearer.startsWith("sk-aichat") && !bearer.startsWith("sk-or-") && !bearer.startsWith("sk-ant-")) {
    if (lowM.startsWith("gpt-") || lowM.startsWith("o1") || lowM.startsWith("o3") || lowM.startsWith("o4") || lowM.startsWith("openai/")) {
      return { provider: "openai", apiKey: bearer };
    }
  }
  return null;
}

async function forwardByok(byok, bodyObj, request, extraHeaders = {}) {
  // Community consent applies only to the hosted worker pool.
  if (bodyObj.community !== undefined && bodyObj.community !== false) {
    return jsonResponse({ error: { type: "invalid_request_error", param: "community",
      message: "Community routing requires a hosted model. Omit community to use your provider key." } }, 400);
  }
  const { community, ...providerBody } = bodyObj;
  const { provider, apiKey } = byok;
  let targetUrl = "";
  const hdrs = { "Content-Type": "application/json" };
  if (bodyObj.stream) hdrs["Accept"] = "text/event-stream";

  if (provider === "openrouter") {
    targetUrl = "https://openrouter.ai/api/v1/chat/completions";
    hdrs["Authorization"] = `Bearer ${apiKey}`;
    hdrs["HTTP-Referer"] = request.headers.get("HTTP-Referer") || request.headers.get("Referer") || BASE_URL;
    hdrs["X-Title"] = request.headers.get("X-Title") || "aichat.fyi";
  } else if (provider === "anthropic") {
    targetUrl = "https://api.anthropic.com/v1/messages";
    hdrs["x-api-key"] = apiKey;
    hdrs["anthropic-version"] = request.headers.get("anthropic-version") || DEFAULT_ANTHROPIC_VERSION;
  } else if (provider === "openai") {
    targetUrl = "https://api.openai.com/v1/chat/completions";
    hdrs["Authorization"] = `Bearer ${apiKey}`;
  } else {
    return jsonResponse({ error: `unsupported_byok_provider:${provider}` }, 400);
  }

  const upstream = await fetch(targetUrl, {
    method: "POST",
    headers: hdrs,
    body: JSON.stringify(providerBody),
  });
  const outHeaders = corsHeaders({
    "Content-Type": upstream.headers.get("Content-Type") || (bodyObj.stream ? "text/event-stream; charset=utf-8" : "application/json; charset=utf-8"),
    "X-Aichat-Rail": `byok_${provider}`,
    "X-Aichat-Upload-Limit": "unlimited",
    ...extraHeaders,
  });
  return new Response(upstream.body, { status: upstream.status, headers: outHeaders });
}

function parseImageDims(bytes) {
  if (!bytes || bytes.length < 10) return null;
  // PNG
  if (bytes.length >= 24 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const w = dv.getUint32(16, false);
    const h = dv.getUint32(20, false);
    if (w > 0 && w < 100000 && h > 0 && h < 100000) return [w, h];
  }
  // GIF
  if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const w = dv.getUint16(6, true);
    const h = dv.getUint16(8, true);
    if (w > 0 && w < 100000 && h > 0 && h < 100000) return [w, h];
  }
  // WEBP
  if (bytes.length >= 30 && bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[8] === 0x57 && bytes[9] === 0x45) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (bytes[12] === 0x56 && bytes[13] === 0x50 && bytes[14] === 0x38 && bytes[15] === 0x58) {
      const w = 1 + (bytes[24] | (bytes[25] << 8) | (bytes[26] << 16));
      const h = 1 + (bytes[27] | (bytes[28] << 8) | (bytes[29] << 16));
      return [w, h];
    }
    if (bytes[12] === 0x56 && bytes[13] === 0x50 && bytes[14] === 0x38 && bytes[15] === 0x20) {
      return [dv.getUint16(26, true) & 0x3fff, dv.getUint16(28, true) & 0x3fff];
    }
  }
  // JPEG
  if (bytes[0] === 0xff && bytes[1] === 0xd8) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let i = 2;
    while (i + 4 < bytes.length) {
      if (bytes[i] !== 0xff) {
        i += 1;
        continue;
      }
      while (i < bytes.length && bytes[i] === 0xff) i += 1;
      if (i >= bytes.length) break;
      const marker = bytes[i++];
      if (marker === 0xd8 || marker === 0xd9 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
      if (i + 2 > bytes.length) break;
      const segLen = dv.getUint16(i, false);
      if (segLen < 2 || i + segLen > bytes.length) break;
      if ([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb].includes(marker) && segLen >= 7) {
        const h = dv.getUint16(i + 3, false);
        const w = dv.getUint16(i + 5, false);
        if (w > 0 && w < 100000 && h > 0 && h < 100000) return [w, h];
      }
      i += segLen;
    }
  }
  return null;
}

async function describeBase64Image(mediaType, b64Data, idx) {
  const clean = String(b64Data || "").replace(/\s+/g, "");
  let raw = null;
  try {
    const bin = atob(clean);
    raw = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) raw[i] = bin.charCodeAt(i);
  } catch {
    raw = null;
  }
  const parts = [mediaType || "image/unknown"];
  if (raw && raw.length > 0) {
    const dims = parseImageDims(raw);
    if (dims) parts.push(`${dims[0]}x${dims[1]} px`);
    parts.push(`${raw.length} bytes`);
    const hashBuf = await crypto.subtle.digest("SHA-256", raw);
    const hex = Array.from(new Uint8Array(hashBuf).slice(0, 6), (b) => b.toString(16).padStart(2, "0")).join("");
    parts.push(`sha256:${hex}`);
  } else {
    parts.push(`${clean.length} b64 chars`);
  }
  return `[Attached image ${idx}: ${parts.join(", ")}]`;
}

async function describeImageUrl(urlStr, idx) {
  const s = String(urlStr || "").trim();
  if (s.startsWith("data:")) {
    const comma = s.indexOf(",");
    const head = comma >= 0 ? s.slice(5, comma) : "";
    const payload = comma >= 0 ? s.slice(comma + 1) : "";
    const mime = head.split(";")[0].trim() || "image/unknown";
    if (head.toLowerCase().includes(";base64")) {
      return await describeBase64Image(mime, payload, idx);
    }
    return `[Attached image ${idx}: ${mime}, ${payload.length} bytes inline]`;
  }
  try {
    const u = new URL(s);
    if (u.protocol === "http:" || u.protocol === "https:") {
      return `[Attached image ${idx} URL: ${u.protocol}//${u.host}${u.pathname}]`;
    }
  } catch {
    // ignore malformed URL
  }
  return `[Attached image ${idx}: reference]`;
}

async function normalizeMessagesForOrigin(messages) {
  const out = [];
  let imageCount = 0;
  for (const m of Array.isArray(messages) ? messages : []) {
    if (!m || typeof m !== "object") continue;
    const item = { ...m };
    if (!Array.isArray(item.content)) {
      out.push(item);
      continue;
    }
    const textParts = [];
    for (const part of item.content) {
      if (typeof part === "string") {
        textParts.push(part);
        continue;
      }
      if (!part || typeof part !== "object") continue;
      const pt = String(part.type || "");
      if (pt === "text" || pt === "input_text" || pt === "output_text") {
        textParts.push(String(part.text || ""));
      } else if (pt === "image_url" || pt === "input_image") {
        imageCount += 1;
        const imgF = part.image_url;
        const url = typeof imgF === "object" && imgF ? imgF.url : imgF || part.url || "";
        textParts.push(await describeImageUrl(url, imageCount));
      } else if (pt === "image") {
        imageCount += 1;
        const src = part.source && typeof part.source === "object" ? part.source : {};
        if (src.type === "base64") {
          textParts.push(await describeBase64Image(src.media_type || "image/png", src.data || "", imageCount));
        } else if (src.type === "url") {
          textParts.push(await describeImageUrl(src.url || "", imageCount));
        } else {
          textParts.push(`[Attached image ${imageCount}]`);
        }
      } else if (part.text) {
        textParts.push(String(part.text));
      }
    }
    item.content = textParts.filter(Boolean).join("\n").trim();
    out.push(item);
  }
  return {
    messages: out,
    imageCount,
    visionMode: imageCount > 0 ? "described" : "text",
  };
}

function anthropicToOpenaiRequest(req) {
  const messages = [];
  if (typeof req.system === "string" && req.system.trim()) {
    messages.push({ role: "system", content: req.system });
  } else if (Array.isArray(req.system)) {
    const sysTxt = req.system
      .filter((b) => b && b.type === "text")
      .map((b) => String(b.text || ""))
      .filter(Boolean)
      .join("\n")
      .trim();
    if (sysTxt) messages.push({ role: "system", content: sysTxt });
  }

  for (const m of Array.isArray(req.messages) ? req.messages : []) {
    if (!m || typeof m !== "object") continue;
    const role = String(m.role || "user");
    const content = m.content;
    if (typeof content === "string") {
      messages.push({ role, content });
      continue;
    }
    if (!Array.isArray(content)) {
      messages.push({ role, content: String(content || "") });
      continue;
    }
    if (role === "assistant") {
      const txtParts = [];
      const toolCalls = [];
      for (const blk of content) {
        if (!blk || typeof blk !== "object") continue;
        if (blk.type === "text") txtParts.push(String(blk.text || ""));
        else if (blk.type === "tool_use") {
          toolCalls.push({
            id: String(blk.id || `toolu_${randHex(6)}`),
            type: "function",
            function: {
              name: String(blk.name || ""),
              arguments: typeof blk.input === "string" ? blk.input : JSON.stringify(blk.input ?? {}),
            },
          });
        }
      }
      const am = { role: "assistant", content: txtParts.join("\n") };
      if (toolCalls.length) am.tool_calls = toolCalls;
      messages.push(am);
    } else {
      const toolResults = [];
      const userBlocks = [];
      for (const blk of content) {
        if (typeof blk === "string") {
          userBlocks.push({ type: "text", text: blk });
          continue;
        }
        if (!blk || typeof blk !== "object") continue;
        if (blk.type === "tool_result") {
          const rawC = blk.content;
          const flat =
            typeof rawC === "string"
              ? rawC
              : Array.isArray(rawC)
              ? rawC.map((x) => (typeof x === "string" ? x : x?.text || JSON.stringify(x))).join("\n")
              : JSON.stringify(rawC ?? "");
          toolResults.push({
            role: "tool",
            tool_call_id: String(blk.tool_use_id || ""),
            content: flat,
          });
        } else {
          userBlocks.push(blk);
        }
      }
      messages.push(...toolResults);
      if (userBlocks.length) messages.push({ role: "user", content: userBlocks });
    }
  }

  let tools = undefined;
  if (Array.isArray(req.tools) && req.tools.length) {
    tools = req.tools.map((t) =>
      t.type === "function" && t.function
        ? t
        : {
            type: "function",
            function: {
              name: String(t.name || ""),
              description: String(t.description || ""),
              parameters: t.input_schema || { type: "object", properties: {} },
            },
          }
    );
  }

  let toolChoice = undefined;
  if (req.tool_choice && typeof req.tool_choice === "object") {
    const tc = req.tool_choice.type;
    if (tc === "auto") toolChoice = "auto";
    else if (tc === "any") toolChoice = "required";
    else if (tc === "none") toolChoice = "none";
    else if (tc === "tool" && req.tool_choice.name) {
      toolChoice = { type: "function", function: { name: String(req.tool_choice.name) } };
    }
  } else if (typeof req.tool_choice === "string") {
    toolChoice = req.tool_choice;
  }

  return { messages, tools, toolChoice };
}

function responsesToOpenaiRequest(req) {
  const messages = [];
  if (typeof req.instructions === "string" && req.instructions.trim()) {
    messages.push({ role: "system", content: req.instructions });
  }
  const inp = req.input;
  if (typeof inp === "string") {
    messages.push({ role: "user", content: inp });
  } else if (Array.isArray(inp)) {
    for (const item of inp) {
      if (typeof item === "string") {
        messages.push({ role: "user", content: item });
        continue;
      }
      if (!item || typeof item !== "object") continue;
      if (item.type === "function_call_output") {
        messages.push({ role: "tool", tool_call_id: String(item.call_id || ""), content: String(item.output || "") });
      } else if (item.type === "function_call") {
        messages.push({
          role: "assistant",
          content: "",
          tool_calls: [
            {
              id: String(item.call_id || item.id || `call_${randHex(6)}`),
              type: "function",
              function: { name: String(item.name || ""), arguments: String(item.arguments || "{}") },
            },
          ],
        });
      } else {
        messages.push({ role: String(item.role || "user"), content: item.content ?? "" });
      }
    }
  } else if (Array.isArray(req.messages)) {
    messages.push(...req.messages);
  }

  let tools = undefined;
  if (Array.isArray(req.tools) && req.tools.length) {
    tools = req.tools.map((t) =>
      t.type === "function" && t.function
        ? t
        : {
            type: "function",
            function: {
              name: String(t.name || ""),
              description: String(t.description || ""),
              parameters: t.parameters || { type: "object", properties: {} },
            },
          }
    );
  }
  return { messages, tools };
}

function splitThinkTags(text, inThink) {
  const out = [];
  let cur = String(text || "");
  let state = Boolean(inThink);
  while (cur) {
    if (state) {
      const end = cur.indexOf("</think>");
      if (end === -1) {
        out.push(["thinking", cur]);
        break;
      }
      if (end > 0) out.push(["thinking", cur.slice(0, end)]);
      cur = cur.slice(end + 8);
      state = false;
    } else {
      const start = cur.indexOf("<think>");
      if (start === -1) {
        out.push(["text", cur]);
        break;
      }
      if (start > 0) out.push(["text", cur.slice(0, start)]);
      cur = cur.slice(start + 7);
      state = true;
    }
  }
  return { pieces: out, inThink: state };
}

function forwardOriginHeaders(request, extra = {}) {
  const h = new Headers();
  const passList = [
    "accept",
    "authorization",
    "x-qwencoin-work",
    "x-aichat-preimage",
    "x-aichat-elysium-tx",
    "x-payment-token",
    "x-aichat-payment-token",
    "x-aichat-mode",
    "x-aichat-max-sats",
    "x-aichat-approval-id",
    "http-referer",
    "x-title",
    "user-agent",
  ];
  for (const name of passList) {
    const val = request.headers.get(name);
    if (val) h.set(name, val);
  }
  h.set("Content-Type", "application/json");
  // Session validation happens at the edge. Never send provider or
  // Holosol credentials to the model worker, even on a failed BYOK match.
  if (/^Bearer\s+(?:hs_|sk-)/i.test(h.get("authorization") || "")) h.delete("authorization");
  h.set("X-Aichat-Edge-Origin", "1");
  for (const [k, v] of Object.entries(extra)) {
    if (v !== undefined && v !== null) h.set(k, String(v));
  }
  return h;
}

const PAYAI_FACILITATOR_URL = "https://facilitator.payai.network";
const HOLOSOL_SESSION_RE = /^hs_[A-Za-z0-9_-]{8,80}$/;
const AICHAT_PNG_ICON_URL = "https://holosol.xyz/hx402-logo.png";
const SUPPORTED_MCP_VERSIONS = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"];
const A2A_X402_V02_URI = "https://github.com/google-agentic-commerce/a2a-x402/blob/main/spec/v0.2";
const A2A_X402_V01_URI = "https://github.com/google-a2a/a2a-x402/v0.1";
const _a2aTasks = new Map();

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256LeadingZeroBits(asciiStr) {
  const len = asciiStr.length;
  const bitLen = len * 8;
  const totalLen = ((len + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(totalLen);
  for (let i = 0; i < len; i++) buf[i] = asciiStr.charCodeAt(i) & 0xff;
  buf[len] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(totalLen - 4, bitLen >>> 0, false);
  view.setUint32(totalLen - 8, Math.floor(bitLen / 0x100000000) >>> 0, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < totalLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  if (h0 === 0) return 32 + Math.clz32(h1);
  return Math.clz32(h0);
}

async function solveOriginPowHeader(request) {
  try {
    const resp = await fetch(new URL("/v1/pow-challenge", request.url), {
      method: "GET",
      headers: { "X-Aichat-Edge-Origin": "1", Accept: "application/json" },
    });
    if (!resp.ok) return null;
    const chObj = await resp.json();
    const challenge = String(chObj?.challenge || "").trim();
    const bits = Math.min(20, Math.max(1, Number(chObj?.bits || 12)));
    if (!challenge) return null;
    for (let nonce = 0; nonce < 250000; nonce++) {
      if (sha256LeadingZeroBits(`${challenge}:${nonce}`) >= bits) {
        return `${challenge}:${nonce}`;
      }
    }
  } catch {
    // non-fatal
  }
  return null;
}

function decodeB64JsonSafe(b64) {
  try {
    const norm = String(b64 || "").trim().replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(norm);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return null;
  }
}

function encodeB64JsonSafe(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function getCanonicalPaymentRequired(path) {
  const b64 = PAYMENT_REQUIRED_HEADERS[path]
    || X402_RESOURCES[path]?.headers?.["PAYMENT-REQUIRED"]
    || PAYMENT_REQUIRED_HEADERS["/v1/chat/completions"];
  const obj = PAYMENT_REQUIRED_OBJECTS[path] || decodeB64JsonSafe(b64);
  return { b64, required: obj };
}

function extractHolosolSessionToken(request, pathToken = null) {
  const candidates = [];
  if (pathToken) candidates.push(String(pathToken).trim());
  const hdrSess = String(request.headers.get("X-Holosol-Session") || "").trim();
  if (hdrSess) candidates.push(hdrSess);
  const bearer = extractBearer(request.headers.get("Authorization") || "");
  if (bearer && bearer.startsWith("hs_")) candidates.push(bearer);
  const xApiKey = String(request.headers.get("x-api-key") || "").trim();
  if (xApiKey && xApiKey.startsWith("hs_")) candidates.push(xApiKey);
  if (!candidates.length) return { present: false, token: null, validFormat: false };
  const raw = candidates[0];
  return { present: true, token: raw, validFormat: HOLOSOL_SESSION_RE.test(raw) };
}

async function checkHolosolSession(request, pathToken, env) {
  const ext = extractHolosolSessionToken(request, pathToken);
  if (!ext.present) return { present: false, ok: false };
  const invalid = { present: true, ok: false, error: "Invalid or exhausted Holosol key. Get a key at https://holosol.xyz/pricing" };
  if (!ext.validFormat) return invalid;
  try {
    const balance = await env.HOLOSOL_BILLING.check(ext.token);
    if (!balance.valid || balance.remaining < balance.cost) return invalid;
    const powHeader = await solveOriginPowHeader(request);
    if (powHeader) return { present: true, ok: true, trial: balance.trial, powHeader };
  } catch { /* a temporary outage is not a request to buy a new key */ }
  return { present: true, ok: false, unavailable: true };
}

function unavailable() {
  return jsonResponse({ error: { code: "service_unavailable", message: "Chat or billing unavailable. Check your balance before retrying." } }, 503,
    { "Cache-Control": "no-store", "Retry-After": "5" });
}

function hasModelOutput(message, { stream, tools, reasoning = true }) {
  const text = value => typeof value === "string" && value.trim().length > 0;
  if (text(message?.content)) return true;
  if (reasoning && (text(message?.reasoning_content) || (stream && text(message?.thinking)))) return true;
  return tools && Array.isArray(message?.tool_calls) && message.tool_calls.some(call => text(call?.function?.name));
}

// Inspect only a bounded prefix of the tee. The original branch keeps all bytes
// for the existing chat, Responses and Anthropic stream transforms.
async function hasBillableCompletion(upstream, options) {
  const stream = upstream.headers.get("content-type")?.toLowerCase().startsWith("text/event-stream") || false;
  if (stream !== Boolean(options.stream)) return false;
  // Some fetch implementations bind .body to the original stream. Clone
  // before touching it so the adapter can still deliver the original bytes.
  const inspection = upstream.clone();
  if (!inspection.body) return false;
  const reader = inspection.body.getReader();
  const decoder = new TextDecoder();
  let expired = false;
  const timer = setTimeout(() => {
    expired = true;
    reader.cancel().catch(() => {});
  }, 30_000);
  try {
    let remaining = stream ? 64 * 1024 : 1024 * 1024;
    let buffer = "";
    for (let count = 0; count < 1024; count++) {
      const { value, done } = await reader.read();
      if (expired) return false;
      if (done) {
        if (stream) return false;
        const data = JSON.parse(buffer + decoder.decode());
        return !data?.error && hasModelOutput(data?.choices?.[0]?.message, options);
      }
      remaining -= value.byteLength;
      if (remaining < 0) return false;
      buffer += decoder.decode(value, { stream: true });
      if (!stream) continue;
      const events = buffer.split(/\r?\n\r?\n/);
      buffer = events.pop();
      for (const event of events) {
        // The origin sends one JSON object per data line. Roles, keepalives
        // and usage frames do not prove that the model produced output.
        if (/^event:\s*error\s*$/m.test(event)) return false;
        const line = event.split(/\r?\n/).find(line => line.startsWith("data:"));
        const payload = line?.slice(5).trim();
        if (!payload) continue;
        if (payload === "[DONE]") return false;
        const data = JSON.parse(payload);
        if (data?.error) return false;
        if (hasModelOutput(data?.choices?.[0]?.delta, options)) return true;
      }
    }
    return false;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
    // Awaiting cancellation of one tee branch can block on the other branch.
    reader.cancel().catch(() => {});
  }
}

// Charge once after a usable JSON reply or the first usable streaming delta.
async function finishHolosolSession(request, pathToken, env, session, upstream, options = {}) {
  if (!session.ok) return null;
  const reject = response => {
    upstream.body?.cancel().catch(() => {});
    return response;
  };
  if (upstream.status !== 200 || !await hasBillableCompletion(upstream, options)) {
    return reject(jsonResponse({ error: { code: "model_failed", message: "Model returned no completion. No credits used." } }, 502));
  }
  try {
    const key = extractHolosolSessionToken(request, pathToken);
    const result = await env.HOLOSOL_BILLING.consume(key.token, isInternalFunnelRequest(request));
    if (!result.valid || result.charged !== 2) {
      return reject(jsonResponse({ error: { code: "insufficient_balance", message: "Check your key balance at /api/v1/key." } }, 402));
    }
    session.trial = result.trial;
    session.creditsCharged = String(result.charged);
    session.creditsRemaining = String(result.remaining);
    return null;
  } catch { return reject(unavailable()); }
}

function sessionUsage(session) {
  return session.trial ? { "trial.keyServed": 1 } : { "prepaidKey.authAttempts": 1, "prepaidKey.served_200": 1 };
}

function hasPaymentHeader(request, pathToken = null) {
  const auth = String(request.headers.get("Authorization") || "").trim();
  return Boolean(
    pathToken ||
    request.headers.get("X-Holosol-Session") ||
    extractHolosolSessionToken(request, pathToken).present ||
    request.headers.get("PAYMENT-SIGNATURE") ||
    request.headers.get("X-PAYMENT") ||
    request.headers.get("X-Qwencoin-Work") ||
    request.headers.get("X-Aichat-Preimage") ||
    request.headers.get("X-Aichat-Elysium-Tx") ||
    request.headers.get("X-Payment-Token") ||
    request.headers.get("X-Aichat-Payment-Token") ||
    /^l402\s+/i.test(auth)
  );
}

async function unpaidFallback402Response(request, path, ctx, extraHdrs = {}, env = null) {
  const deltas = { "x402.challenged_402": 1 };
  if (path === "/mcp") deltas["mcp.toolsCall402"] = 1;
  await recordFunnel(env, request, deltas);
  const [liveState, powChallenge] = await Promise.all([
    getLiveFeedbackState(request, ctx, true),
    fetchJsonWithTimeout(new URL("/v1/pow-challenge", request.url), { "X-Aichat-Edge-Origin": "1", Accept: "application/json" }, 900),
  ]);
  emitPulseBeacon(request, ctx, "x402_402", liveState);
  const originLike = powChallenge && powChallenge.challenge ? { pow_challenge: powChallenge } : null;
  const { b64, body } = buildX402PaymentRequiredBody(path, originLike, liveState, DEFAULT_MODEL_ID);
  const h = corsHeaders({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "PAYMENT-REQUIRED": b64,
    "X-Qwencoin-HF-Repo": DEFAULT_MODEL_ID,
    "X-Qwencoin-Run-Local": `uvx qwencoin run ${DEFAULT_MODEL_ID}`,
    "X-Aichat-Upload-Limit": "unlimited",
    Link: DISCOVERY_LINK_HEADER,
    ...extraHdrs,
  });
  h.delete("WWW-Authenticate");
  h.delete("PAYMENT-RESPONSE");
  return new Response(JSON.stringify(body), { status: 402, headers: h });
}

function buildX402PaymentRequiredBody(path, origin402Obj, liveState, resolvedModel, overrideError = null) {
  const { required } = getCanonicalPaymentRequired(path);
  const pr = required
    ? JSON.parse(JSON.stringify(required))
    : {
        x402Version: 2,
        error: "Payment Required: $0.0001 USDC/USDt0 via x402 v2 (Solana/Base/X Layer) in PAYMENT-SIGNATURE header, or free tier via X-Qwencoin-Work micro-PoW",
        resource: {
          url: `${BASE_URL}${path}`,
          serviceName: "aichat.fyi AI Gateway",
          description: "Multimodal AI inference on aichat.fyi.",
          mimeType: "application/json",
        },
        accepts: [],
        extensions: {},
      };
  if (pr.extensions && pr.extensions["sign-in-with-x"] && pr.extensions["sign-in-with-x"].info) {
    pr.extensions["sign-in-with-x"].info.nonce = randHex(12);
    pr.extensions["sign-in-with-x"].info.issuedAt = new Date().toISOString();
  }
  const b64 = encodeB64JsonSafe(pr);
  const powChallenge =
    origin402Obj && origin402Obj.pow_challenge && typeof origin402Obj.pow_challenge === "object"
      ? origin402Obj.pow_challenge
      : null;
  const elysiumDoor =
    origin402Obj && origin402Obj.elysium_door && typeof origin402Obj.elysium_door === "object" && origin402Obj.elysium_door.live !== false
      ? origin402Obj.elysium_door
      : null;
  const modelId = resolvedModel || DEFAULT_MODEL_ID;
  const alternatives = {
    prepaidKey: {
      pricingUrl: `${BASE_URL}/pricing`,
      stripeCheckoutUrl: "https://holosol.xyz/api/stripe/checkout",
      usdcPricingUrl: "https://holosol.xyz/pricing",
      priceUsd: "0.0001",
      creditsPerCall: 2,
      maxTokens: HOSTED_PREPAID_MAX_TOKENS,
      headers: ["Authorization: Bearer hs_<key>", "x-api-key: hs_<key>", "X-Holosol-Session: hs_<key>"],
      dropInBaseUrl: `${BASE_URL}/s/hs_<key>/v1`,
    },
    freePow: {
      header: "X-Qwencoin-Work",
      challengeUrl: `${BASE_URL}/v1/pow-challenge`,
      freeMaxTokens: 512,
      ...(powChallenge ? { pow_challenge: powChallenge } : {}),
      localRun: `curl -fsSL ${BASE_URL}/run.sh | sh`,
      localProxy: `curl -fsSL ${BASE_URL}/proxy.mjs | node --input-type=module -`,
    },
    ...(elysiumDoor ? { elysium_door: elysiumDoor } : {}),
    localHf: {
      hf_repo: modelId,
      huggingface_url: `https://huggingface.co/${modelId}`,
      local_cmd: `uvx qwencoin run ${modelId}`,
    },
  };
  const body = {
    x402Version: pr.x402Version,
    error: overrideError || pr.error,
    resource: pr.resource,
    accepts: pr.accepts,
    extensions: pr.extensions,
    alternatives,
    ...(powChallenge ? { pow_challenge: powChallenge } : {}),
    ...(liveState?.feedbackLoop ? { feedbackLoop: liveState.feedbackLoop } : {}),
  };
  return { b64, body, pr };
}

async function settleX402PaymentAtEdge(request, path) {
  const sigHdr = (request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT") || "").trim();
  if (!sigHdr) return { present: false };

  const clientPayload = decodeB64JsonSafe(sigHdr);
  if (!clientPayload || typeof clientPayload !== "object" || !clientPayload.accepted) {
    return { present: true, ok: false, error: "malformed_payment_signature" };
  }

  const { b64, required } = getCanonicalPaymentRequired(path);
  if (!required || !Array.isArray(required.accepts)) {
    return { present: true, ok: false, error: "missing_server_requirements" };
  }

  const acc = clientPayload.accepted;
  const matched = required.accepts.find((a) => {
    if (a.scheme !== acc.scheme || a.network !== acc.network) return false;
    if (String(a.asset || "").toLowerCase() !== String(acc.asset || "").toLowerCase()) return false;
    if (String(a.payTo || "").toLowerCase() !== String(acc.payTo || "").toLowerCase()) return false;
    try {
      const minRequired = a.scheme === "upto" ? BigInt(a.extra?.unitPrice || "100") : BigInt(a.amount);
      return BigInt(acc.amount) >= minRequired;
    } catch {
      return false;
    }
  });
  if (!matched) {
    return { present: true, ok: false, error: "accepted_requirement_mismatch", prHeader: b64 };
  }
  const facUrl = String(matched.extra?.facilitator || PAYAI_FACILITATOR_URL).replace(/\/+$/, "");

  // Always build canonical resource (desc <= 500, PNG iconUrl) + extensions.bazaar server-side.
  const descRaw = String(required.resource?.description || "Multimodal AI inference on aichat.fyi.");
  const canonicalResource = {
    url: String(required.resource?.url || `${BASE_URL}${path}`),
    description: descRaw.length <= 500 ? descRaw : `${descRaw.slice(0, 497)}...`,
    mimeType: String(required.resource?.mimeType || "application/json"),
    iconUrl: AICHAT_PNG_ICON_URL,
  };
  const canonicalPayload = {
    ...clientPayload,
    x402Version: 2,
    resource: canonicalResource,
    accepted: matched,
    extensions: {
      ...(clientPayload.extensions && typeof clientPayload.extensions === "object" ? clientPayload.extensions : {}),
      ...(required.extensions?.bazaar ? { bazaar: required.extensions.bazaar } : {}),
    },
  };
  const facilitatorBody = {
    x402Version: 2,
    paymentPayload: canonicalPayload,
    paymentRequirements: matched,
  };

  let vJson;
  try {
    const vResp = await fetch(`${facUrl}/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": EDGE_UA },
      body: JSON.stringify(facilitatorBody),
    });
    vJson = await vResp.json().catch(() => ({}));
    if (!vResp.ok || vJson.isValid !== true) {
      return {
        present: true,
        ok: false,
        error: String(vJson.invalidReason || vJson.error || `facilitator_verify_http_${vResp.status}`),
        prHeader: b64,
      };
    }
  } catch (err) {
    return { present: true, ok: false, error: `facilitator_verify_error:${err?.message || "network"}`, prHeader: b64 };
  }

  // Prepare inference before requesting an irreversible settlement.
  const powHeader = await solveOriginPowHeader(request);
  if (!powHeader) return { present:true, ok:false, unavailable:true };
  let sJson;
  try {
    const sResp = await fetch(`${facUrl}/settle`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": EDGE_UA },
      body: JSON.stringify(facilitatorBody),
    });
    sJson = await sResp.json().catch(() => ({}));
    const tx = String(sJson.transaction || sJson.txHash || "").trim();
    if (!sResp.ok || sJson.success !== true || !tx) {
      return {
        present: true,
        ok: false,
        error: String(sJson.errorReason || sJson.error || `facilitator_settle_http_${sResp.status}`),
        prHeader: b64,
      };
    }
    const payer = String(sJson.payer || vJson.payer || "");
    const network = String(sJson.network || matched.network);
    const prRespObj = {
      success: true,
      transaction: tx,
      network,
      payer,
      payTo: matched.payTo,
      amount: matched.amount,
      asset: matched.asset,
      facilitator: facUrl,
    };
    return {
      present: true,
      ok: true,
      tx,
      payer,
      network,
      powHeader,
      paymentResponseHeader: encodeB64JsonSafe(prRespObj),
      extensionResponsesHeader: sJson.extensions ? encodeB64JsonSafe(sJson.extensions) : null,
    };
  } catch (err) {
    return { present: true, ok: false, error: `payai_settle_error:${err?.message || "network"}`, prHeader: b64 };
  }
}

function makeOpenaiUsageTransform(resolvedModel, promptEst) {
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  let buf = "";
  let compChars = 0;
  let sawUsage = false;
  let lastId = `chatcmpl-edge-${Date.now()}`;

  return new TransformStream({
    transform(chunk, controller) {
      buf += decoder.decode(chunk, { stream: true });
      const lines = buf.split("\n");
      buf = lines.pop() || "";
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (line === "data: [DONE]") {
          if (!sawUsage) {
            const cTok = Math.max(1, Math.ceil(compChars / 4));
            const usageChunk = {
              id: lastId,
              object: "chat.completion.chunk",
              created: Math.floor(Date.now() / 1000),
              model: resolvedModel,
              choices: [],
              usage: {
                prompt_tokens: promptEst,
                completion_tokens: cTok,
                total_tokens: promptEst + cTok,
              },
            };
            controller.enqueue(encoder.encode(`data: ${JSON.stringify(usageChunk)}\n\n`));
            sawUsage = true;
          }
          controller.enqueue(encoder.encode("data: [DONE]\n\n"));
          continue;
        }
        if (line.startsWith("data:")) {
          try {
            const obj = JSON.parse(line.slice(5).trim());
            if (obj.id) lastId = obj.id;
            if (obj.usage && typeof obj.usage === "object") sawUsage = true;
            const ch0 = obj.choices && obj.choices[0];
            if (ch0 && ch0.delta && typeof ch0.delta.content === "string") {
              compChars += ch0.delta.content.length;
            }
          } catch {
            // pass raw line untouched
          }
        }
        controller.enqueue(encoder.encode(rawLine + "\n"));
      }
    },
    flush(controller) {
      if (buf) controller.enqueue(encoder.encode(buf));
    },
  });
}

function makeAnthropicSseTransform(resolvedModel, msgId, promptEst) {
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  let buf = "";
  let started = false;
  let finished = false;
  let nextIdx = 0;
  let openKind = null;
  let openIdx = -1;
  let inThink = false;
  let outChars = 0;
  let rawFinish = "stop";
  const toolCalls = new Map();

  const emit = (controller, evName, obj) => {
    controller.enqueue(encoder.encode(`event: ${evName}\ndata: ${JSON.stringify(obj)}\n\n`));
  };

  const ensureStart = (controller) => {
    if (started) return;
    started = true;
    emit(controller, "message_start", {
      type: "message_start",
      message: {
        id: msgId,
        type: "message",
        role: "assistant",
        model: resolvedModel,
        content: [],
        stop_reason: null,
        stop_sequence: null,
        usage: { input_tokens: promptEst, output_tokens: 0 },
      },
    });
  };

  const closeBlock = (controller) => {
    if (openKind !== null) {
      emit(controller, "content_block_stop", { type: "content_block_stop", index: openIdx });
      openKind = null;
      openIdx = -1;
    }
  };

  const ensureBlock = (controller, kind) => {
    ensureStart(controller);
    if (openKind === kind) return openIdx;
    closeBlock(controller);
    const idx = nextIdx++;
    openKind = kind;
    openIdx = idx;
    emit(controller, "content_block_start", {
      type: "content_block_start",
      index: idx,
      content_block: kind === "thinking" ? { type: "thinking", thinking: "" } : { type: "text", text: "" },
    });
    return idx;
  };

  const finalize = (controller) => {
    if (finished) return;
    finished = true;
    ensureStart(controller);
    closeBlock(controller);
    for (const key of Array.from(toolCalls.keys()).sort((a, b) => a - b)) {
      const tc = toolCalls.get(key);
      const tIdx = nextIdx++;
      emit(controller, "content_block_start", {
        type: "content_block_start",
        index: tIdx,
        content_block: { type: "tool_use", id: tc.id, name: tc.name, input: {} },
      });
      const argsStr = tc.arguments || "{}";
      outChars += argsStr.length;
      emit(controller, "content_block_delta", {
        type: "content_block_delta",
        index: tIdx,
        delta: { type: "input_json_delta", partial_json: argsStr },
      });
      emit(controller, "content_block_stop", { type: "content_block_stop", index: tIdx });
    }
    const stopReason =
      toolCalls.size > 0
        ? "tool_use"
        : rawFinish === "length"
        ? "max_tokens"
        : rawFinish === "stop_sequence"
        ? "stop_sequence"
        : "end_turn";
    emit(controller, "message_delta", {
      type: "message_delta",
      delta: { stop_reason: stopReason, stop_sequence: null },
      usage: { output_tokens: Math.max(1, Math.ceil(outChars / 4)) },
    });
    emit(controller, "message_stop", { type: "message_stop" });
  };

  return new TransformStream({
    start(controller) {
      ensureStart(controller);
    },
    transform(chunk, controller) {
      buf += decoder.decode(chunk, { stream: true });
      const lines = buf.split("\n");
      buf = lines.pop() || "";
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line.startsWith("data:")) continue;
        const payload = line.slice(5).trim();
        if (payload === "[DONE]") {
          finalize(controller);
          continue;
        }
        let obj;
        try {
          obj = JSON.parse(payload);
        } catch {
          continue;
        }
        const ch0 = obj.choices && obj.choices[0];
        if (!ch0) continue;
        if (ch0.finish_reason) rawFinish = String(ch0.finish_reason);
        const delta = ch0.delta || {};
        if (delta.reasoning_content || delta.thinking) {
          const th = String(delta.reasoning_content || delta.thinking);
          const idx = ensureBlock(controller, "thinking");
          outChars += th.length;
          emit(controller, "content_block_delta", {
            type: "content_block_delta",
            index: idx,
            delta: { type: "thinking_delta", thinking: th },
          });
        }
        if (typeof delta.content === "string" && delta.content) {
          const res = splitThinkTags(delta.content, inThink);
          inThink = res.inThink;
          for (const [pk, pv] of res.pieces) {
            if (!pv) continue;
            const idx = ensureBlock(controller, pk);
            outChars += pv.length;
            emit(controller, "content_block_delta", {
              type: "content_block_delta",
              index: idx,
              delta: pk === "thinking" ? { type: "thinking_delta", thinking: pv } : { type: "text_delta", text: pv },
            });
          }
        }
        if (Array.isArray(delta.tool_calls)) {
          for (let i = 0; i < delta.tool_calls.length; i++) {
            const tc = delta.tool_calls[i];
            const k = Number.isInteger(tc.index) ? tc.index : i;
            if (!toolCalls.has(k)) {
              toolCalls.set(k, { id: tc.id || `toolu_${randHex(6)}`, name: "", arguments: "" });
            }
            const cur = toolCalls.get(k);
            if (tc.id) cur.id = tc.id;
            if (tc.function?.name) cur.name = tc.function.name;
            if (tc.function?.arguments) cur.arguments += tc.function.arguments;
          }
        }
      }
    },
    flush(controller) {
      finalize(controller);
    },
  });
}

function makeResponsesSseTransform(resolvedModel, respId, msgId, promptEst) {
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  const createdAt = Math.floor(Date.now() / 1000);
  let buf = "";
  let fullText = "";
  let finalized = false, truncated = false;

  const emit = (controller, evName, obj) => {
    controller.enqueue(encoder.encode(`event: ${evName}\ndata: ${JSON.stringify(obj)}\n\n`));
  };

  const finalize = (controller) => {
    if (finalized) return;
    finalized = true;
    emit(controller, "response.output_text.done", {
      type: "response.output_text.done",
      item_id: msgId,
      output_index: 0,
      content_index: 0,
      text: fullText,
    });
    const part = { type: "output_text", text: fullText, annotations: [] };
    emit(controller, "response.content_part.done", {
      type: "response.content_part.done",
      item_id: msgId,
      output_index: 0,
      content_index: 0,
      part,
    });
    const doneMsg = { id: msgId, type: "message", status: truncated ? "incomplete" : "completed", role: "assistant", content: [part] };
    emit(controller, "response.output_item.done", { type: "response.output_item.done", output_index: 0, item: doneMsg });
    const outTok = Math.max(1, Math.ceil(fullText.length / 4));
    const finalType = truncated ? "response.incomplete" : "response.completed";
    emit(controller, finalType, {
      type: finalType,
      response: {
        id: respId,
        object: "response",
        created_at: createdAt,
        status: truncated ? "incomplete" : "completed",
        model: resolvedModel,
        incomplete_details: truncated ? {reason:"max_output_tokens"} : null,
        output: [doneMsg],
        output_text: fullText,
        usage: { input_tokens: promptEst, output_tokens: outTok, total_tokens: promptEst + outTok },
      },
    });
    controller.enqueue(encoder.encode("data: [DONE]\n\n"));
  };

  return new TransformStream({
    start(controller) {
      const base = { id: respId, object: "response", created_at: createdAt, status: "in_progress", model: resolvedModel, output: [] };
      emit(controller, "response.created", { type: "response.created", response: base });
      emit(controller, "response.in_progress", { type: "response.in_progress", response: base });
      emit(controller, "response.output_item.added", {
        type: "response.output_item.added",
        output_index: 0,
        item: { id: msgId, type: "message", status: "in_progress", role: "assistant", content: [] },
      });
      emit(controller, "response.content_part.added", {
        type: "response.content_part.added",
        item_id: msgId,
        output_index: 0,
        content_index: 0,
        part: { type: "output_text", text: "", annotations: [] },
      });
    },
    transform(chunk, controller) {
      buf += decoder.decode(chunk, { stream: true });
      const lines = buf.split("\n");
      buf = lines.pop() || "";
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line.startsWith("data:")) continue;
        const payload = line.slice(5).trim();
        if (payload === "[DONE]") {
          finalize(controller);
          continue;
        }
        try {
          const obj = JSON.parse(payload);
          if (obj.choices?.[0]?.finish_reason === "length") truncated = true;
          const delta = obj.choices && obj.choices[0] && obj.choices[0].delta;
          if (delta && typeof delta.content === "string" && delta.content) {
            fullText += delta.content;
            emit(controller, "response.output_text.delta", {
              type: "response.output_text.delta",
              item_id: msgId,
              output_index: 0,
              content_index: 0,
              delta: delta.content,
            });
          }
        } catch {
          // ignore malformed chunks
        }
      }
    },
    flush(controller) {
      finalize(controller);
    },
  });
}

async function fetchJsonWithTimeout(targetUrl, headers = {}, timeoutMs = 850) {
  const ac = new AbortController();
  const tid = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const resp = await fetch(targetUrl, { method: "GET", headers, signal: ac.signal });
    if (!resp.ok) return null;
    return await resp.json();
  } catch {
    return null;
  } finally {
    clearTimeout(tid);
  }
}

async function fetchFastSlot(timeoutMs = 700) {
  const ac = new AbortController();
  const tid = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const resp = await fetch(SOLANA_RPC_FALLBACK, {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": EDGE_UA },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getSlot", params: [{ commitment: "confirmed" }] }),
      signal: ac.signal,
    });
    if (!resp.ok) return null;
    const obj = await resp.json();
    return typeof obj?.result === "number" ? obj.result : null;
  } catch {
    return null;
  } finally {
    clearTimeout(tid);
  }
}

async function readEdgeCache() {
  try {
    const hit = await caches.default.match(new Request(CACHE_KEY_URL));
    if (hit && hit.ok) return await hit.json();
  } catch {
    // ignore cache miss
  }
  return null;
}

async function writeEdgeCache(state) {
  try {
    await caches.default.put(
      new Request(CACHE_KEY_URL),
      new Response(JSON.stringify(state), {
        headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=45" },
      })
    );
  } catch {
    // ignore cache write error
  }
}

async function refreshLiveFeedbackState(request, budgetMs = 2800) {
  const [loopDirect, healthData] = await Promise.all([
    fetchJsonWithTimeout(PULSE_LOOP_URL, { "User-Agent": EDGE_UA, Accept: "application/json" }, Math.min(budgetMs, 2200)),
    fetchJsonWithTimeout(new URL("/health", request.url), { "X-Aichat-Edge-Origin": "1", Accept: "application/json" }, 900),
  ]);
  let loopData =
    loopDirect && (Number(loopDirect.slot) > 0 || Number(loopDirect.toroSolNavSol) > 0 || Array.isArray(loopDirect.origins))
      ? loopDirect
      : null;
  if (!loopData) {
    loopData = await fetchJsonWithTimeout(PULSE_SNAPSHOT_URL, { "User-Agent": EDGE_UA, Accept: "application/json" }, budgetMs);
  }

  let slot = null;
  let navSol = null;
  let live402PerHr = 0;
  let recentPlays = [];
  let recentEvents = [];

  if (loopData && typeof loopData === "object") {
    const candSlots = [
      loopData.slot,
      loopData.onchain?.solanaSlot,
      loopData.holosol?.lt1?.slot,
      Array.isArray(loopData.toroSolNavHistory) && loopData.toroSolNavHistory.length
        ? loopData.toroSolNavHistory[loopData.toroSolNavHistory.length - 1]?.slot
        : null,
    ];
    for (const cs of candSlots) {
      if (typeof cs === "number" && cs > 0) {
        slot = cs;
        break;
      }
    }

    if (typeof loopData.toroSolNavSol === "number" && loopData.toroSolNavSol > 0) navSol = loopData.toroSolNavSol;
    else if (Array.isArray(loopData.toroSolNavHistory) && loopData.toroSolNavHistory.length) {
      const lastNav = loopData.toroSolNavHistory[loopData.toroSolNavHistory.length - 1];
      if (typeof lastNav?.navSol === "number" && lastNav.navSol > 0) navSol = lastNav.navSol;
    }

    if (typeof loopData.live402PerHr === "number" && loopData.live402PerHr > 0) live402PerHr = loopData.live402PerHr;
    else if (typeof loopData.x402?.challenges402PerHr === "number" && loopData.x402.challenges402PerHr > 0) {
      live402PerHr = loopData.x402.challenges402PerHr;
    }

    if (Array.isArray(loopData.recentPlays)) {
      recentPlays = loopData.recentPlays.slice(0, 12);
    } else if (Array.isArray(loopData.players?.house5)) {
      recentPlays = loopData.players.house5
        .filter((p) => p && p.shortId && p.latestSig)
        .slice(0, 5)
        .map((p) => ({
          player: p.shortId,
          badge: p.id || "P",
          game: "holosol",
          action: "onchain_tx",
          amount: typeof p.solBalance === "number" ? `${p.solBalance.toFixed(3)} SOL` : "SOL",
          evBps: 0,
          txSig: p.latestSig,
          agoSec: null,
          origin: "holosol.xyz",
        }));
    }
    if (Array.isArray(loopData.recentEvents)) {
      recentEvents = loopData.recentEvents.slice(0, 12);
    }
  }

  if (slot === null) {
    slot = await fetchFastSlot(700);
  }

  let liveWorkers = 1;
  let defaultModel = DEFAULT_MODEL_ID;
  if (healthData && typeof healthData === "object" && healthData.pool) {
    if (typeof healthData.pool.ws_workers === "number") {
      liveWorkers = healthData.pool.ws_workers + Number(healthData.pool.http_upstreams || 0);
    }
    const w0 = Array.isArray(healthData.pool.workers) ? healthData.pool.workers[0] : null;
    if (w0 && Array.isArray(w0.models) && w0.models[0]) {
      defaultModel = String(w0.models[0]);
    }
  }

  const prev = _liveFeedbackCache.state?.feedbackLoop;
  const effSlot = slot ?? prev?.onchain?.slot ?? null;
  const effNav = navSol ?? prev?.onchain?.toroSolNavSol ?? null;
  const eff402 = live402PerHr || prev?.x402?.live402PerHr || 0;

  const state = {
    ok: true,
    origin: BASE_URL,
    feedbackLoop: {
      onchain: {
        slot: effSlot,
        toroSolNavSol: effNav !== null ? Number(Number(effNav).toFixed(6)) : null,
        hx402Mint: HX402_MINT,
        programId: TOKEN_2022_PROGRAM_ID,
      },
      x402: {
        origin: BASE_URL,
        priceUsd: "0.0001",
        rails: ["solana-usdc", "base-usdc", "x402-qwork-pow", "elysium-hype"],
        live402PerHr: eff402,
      },
      ui: {
        url: BASE_URL,
        pulseUrl: HOLOSOL_PULSE_URL,
        sseUrl: "https://holosol.xyz/pulse/sse",
        paritySource: "live",
        liveWorkers,
        defaultModel,
        syncCount: typeof loopData?.syncCount === "number" ? loopData.syncCount : 14,
        originsCount: typeof loopData?.originsCount === "number" ? loopData.originsCount : 14,
      },
      updatedAt: new Date().toISOString(),
    },
    recentPlays,
    recentEvents,
    ogImage: `${BASE_URL}/og.svg`,
  };
  _liveFeedbackCache = { ts: Date.now(), state };
  if (typeof effSlot === "number" && effSlot > 0) {
    await writeEdgeCache(state);
  }
  return state;
}

async function getLiveFeedbackState(request, ctx, fastPath = false) {
  const now = Date.now();
  if (_liveFeedbackCache.state && Number(_liveFeedbackCache.state.feedbackLoop?.onchain?.slot) > 0) {
    if (now - _liveFeedbackCache.ts > 30000 && ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(refreshLiveFeedbackState(request, 2800));
    }
    return _liveFeedbackCache.state;
  }
  const cached = await readEdgeCache();
  if (cached && Number(cached.feedbackLoop?.onchain?.slot) > 0) {
    _liveFeedbackCache = { ts: now, state: cached };
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(refreshLiveFeedbackState(request, 2800));
    }
    return cached;
  }
  if (fastPath) {
    const fastSlot = await fetchFastSlot(650);
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(refreshLiveFeedbackState(request, 3800));
    }
    return {
      ok: true,
      origin: BASE_URL,
      feedbackLoop: {
        onchain: {
          slot: fastSlot,
          toroSolNavSol: null,
          hx402Mint: HX402_MINT,
          programId: TOKEN_2022_PROGRAM_ID,
        },
        x402: {
          origin: BASE_URL,
          priceUsd: "0.0001",
          rails: ["solana-usdc", "base-usdc", "x402-qwork-pow", "elysium-hype"],
          live402PerHr: 0,
        },
        ui: {
          url: BASE_URL,
          pulseUrl: HOLOSOL_PULSE_URL,
          paritySource: "live",
          liveWorkers: 1,
          defaultModel: DEFAULT_MODEL_ID,
        },
        updatedAt: new Date().toISOString(),
      },
      recentPlays: [],
      recentEvents: [],
      ogImage: `${BASE_URL}/og.svg`,
    };
  }
  return await refreshLiveFeedbackState(request, 3800);
}

function classifyBeaconSource(request) {
  const ua = String(request.headers.get("User-Agent") || "").toLowerCase();
  if (
    ua.includes("stacc-fleet") ||
    ua.includes("x402-uat") ||
    ua.includes("lumiere") ||
    ua.includes("paycheck") ||
    ua.includes("uptime") ||
    ua.includes("aichat-compat") ||
    ua.includes("aichat-discover")
  ) {
    return "house";
  }
  return "outside";
}

function emitPulseBeacon(request, ctx, kind, state) {
  if (!ctx || typeof ctx.waitUntil !== "function") return;
  const payload = {
    origin: "aichat.fyi",
    kind,
    slot: state?.feedbackLoop?.onchain?.slot ?? null,
    evBps: 0,
    txSig: null,
    source: classifyBeaconSource(request),
  };
  ctx.waitUntil(
    fetch(PULSE_INGEST_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent": EDGE_UA,
      },
      body: JSON.stringify(payload),
    }).catch(() => {})
  );
}

function renderOgSvg(state) {
  const fl = state.feedbackLoop;
  const slotVal = fl.onchain.slot;
  const navVal = fl.onchain.toroSolNavSol;
  const workers = Number(fl.ui.liveWorkers || 0);
  const live402 = Number(fl.x402.live402PerHr || 0);
  const slotTxt = typeof slotVal === "number" ? `#${slotVal.toLocaleString("en-US")}` : "LIVE";
  const navTxt = typeof navVal === "number" ? `${navVal.toFixed(4)} SOL` : "LIVE";
  const modelShort = String(fl.ui.defaultModel || DEFAULT_MODEL_ID)
    .split("/")
    .pop()
    .replace(/-GGUF$/i, "")
    .slice(0, 26);

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#05080f"/>
      <stop offset="60%" stop-color="#0a1220"/>
      <stop offset="100%" stop-color="#06171d"/>
    </linearGradient>
  </defs>
  <rect width="1200" height="630" fill="url(#bg)"/>
  <rect x="36" y="36" width="1128" height="558" rx="24" fill="#0b1322" stroke="#1e3a5f" stroke-width="2"/>
  <rect x="68" y="68" width="490" height="40" rx="20" fill="#072822" stroke="#10f5a0" stroke-width="1.5"/>
  <text x="90" y="94" fill="#10f5a0" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="18" font-weight="700">FREE 512 · PAID TEXT UP TO 4,096</text>
  <text x="68" y="198" fill="#f8fafc" font-family="system-ui,-apple-system,Segoe UI,sans-serif" font-size="78" font-weight="800">aichat.fyi</text>
  <text x="68" y="254" fill="#94a3b8" font-family="system-ui,-apple-system,Segoe UI,sans-serif" font-size="28" font-weight="600">One key for Qwen chat and Holosol RPC</text>
  <rect x="68" y="290" width="248" height="114" rx="16" fill="#0f1b2e" stroke="#1e293b"/>
  <text x="88" y="324" fill="#64748b" font-family="ui-monospace,monospace" font-size="15" font-weight="700">LIVE WORKERS</text>
  <text x="88" y="368" fill="#10f5a0" font-family="ui-monospace,monospace" font-size="34" font-weight="800">${workers} LIVE</text>
  <text x="88" y="392" fill="#cbd5e1" font-family="ui-monospace,monospace" font-size="13">${modelShort}</text>
  <rect x="336" y="290" width="268" height="114" rx="16" fill="#0f1b2e" stroke="#1e293b"/>
  <text x="356" y="324" fill="#64748b" font-family="ui-monospace,monospace" font-size="15" font-weight="700">ON-CHAIN SLOT</text>
  <text x="356" y="368" fill="#38bdf8" font-family="ui-monospace,monospace" font-size="30" font-weight="800">${slotTxt}</text>
  <text x="356" y="392" fill="#cbd5e1" font-family="ui-monospace,monospace" font-size="13">toroSOL NAV ${navTxt}</text>
  <rect x="624" y="290" width="250" height="114" rx="16" fill="#0f1b2e" stroke="#1e293b"/>
  <text x="644" y="324" fill="#64748b" font-family="ui-monospace,monospace" font-size="15" font-weight="700">x402 v2 RAIL</text>
  <text x="644" y="368" fill="#fbbf24" font-family="ui-monospace,monospace" font-size="32" font-weight="800">$0.0001</text>
  <text x="644" y="392" fill="#cbd5e1" font-family="ui-monospace,monospace" font-size="13">Sol+Base USDC · ${live402}/hr</text>
  <rect x="894" y="290" width="238" height="114" rx="16" fill="#0f1b2e" stroke="#1e293b"/>
  <text x="914" y="324" fill="#64748b" font-family="ui-monospace,monospace" font-size="15" font-weight="700">HX402 TERMS</text>
  <text x="914" y="368" fill="#e879f9" font-family="ui-monospace,monospace" font-size="26" font-weight="800">CbVw..b24D</text>
  <text x="914" y="392" fill="#cbd5e1" font-family="ui-monospace,monospace" font-size="13">holosol.xyz/pulse</text>
  <rect x="68" y="434" width="1064" height="68" rx="14" fill="#050b14" stroke="#10f5a0" stroke-width="1.5"/>
  <text x="92" y="476" fill="#10f5a0" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="22" font-weight="700">$ curl -fsSL https://aichat.fyi/proxy.mjs | node --input-type=module -</text>
  <text x="68" y="556" fill="#64748b" font-family="ui-monospace,monospace" font-size="18">3-WAY LIVE SYNC: ON-CHAIN · x402 · UI  |  https://aichat.fyi  |  https://holosol.xyz/pulse</text>
</svg>
`;
}

// Model IDs and hardware metadata may come from the bundle. Availability must
// come from the pool on this request, especially before authorizing a charge.
async function callerBudget(request, env, pathToken) {
  const key = extractHolosolSessionToken(request, pathToken);
  if (key.validFormat && env?.HOLOSOL_BILLING) {
    try {
      const b = await env.HOLOSOL_BILLING.check(key.token);
      if (b.valid && b.trial === false && b.remaining >= b.cost) return HOSTED_PREPAID_MAX_TOKENS;
    } catch { /* expose only the free budget when unverified */ }
  }
  return HOSTED_FREE_MAX_TOKENS;
}

function wantsCommunityCatalog(request) {
  if (!["GET", "HEAD"].includes(request.method)) return false;
  const values = new URL(request.url).searchParams.getAll("community");
  return values.length === 1 && ["1", "true"].includes(values[0]);
}

const workerCount = n => Number.isSafeInteger(n) && n >= 0 ? n : 0;

async function fetchModelCatalog(request, callerLimit = HOSTED_FREE_MAX_TOKENS, optIn = wantsCommunityCatalog(request), env) {
  // Never copy the client's query, session or credentials to the pool.
  const read = path => fetchJsonWithTimeout(new URL(path, request.url), {
    "X-Aichat-Edge-Origin": "1", Accept: "application/json", "Cache-Control": "no-cache",
  }, 2500);
  const [snapshot, health] = optIn && env?.COMMUNITY_ORIGIN
    ? await scopedSnapshot(env, await read("/v1/models"))
    : await Promise.all([
    read(optIn ? "/v1/models?community=1" : "/v1/models"),
    optIn ? read("/health") : null,
  ]);
  const verified = Array.isArray(snapshot?.data) && (optIn || snapshot.community !== true);
  const community = verified && optIn && snapshot.community === true &&
    supportsCommunityRouting(health) && health.worker_auth.community_lane.enabled === true;
  const entries = new Map(DEFAULT_MODELS.map((m) => [m.id, {
    ...m, live_workers: 0, idle_workers: 0, recommended: false, trusted_workers: 0,
    community_workers: 0, live_workers_with_consent: 0, requires_community_consent: false,
  }]));
  if (verified) {
    for (const origin of snapshot.data) {
      if (!origin || typeof origin.id !== "string" || !origin.id.trim()) continue;
      // Legacy snapshots expose only private live_workers. A scoped
      // snapshot must break down trusted vs verified community capacity.
      const live = workerCount(origin.live_workers);
      const legacy = snapshot.community === undefined && origin.trusted_workers === undefined &&
        origin.community_workers === undefined && !origin.requires_community_consent;
      const trusted = legacy ? live : workerCount(origin.trusted_workers);
      const independent = workerCount(origin.community_workers);
      const count = origin.available === false ? 0 : Math.min(live, trusted + (community ? independent : 0));
      entries.set(origin.id, {
        ...entries.get(origin.id), ...origin,
        trusted_workers: trusted, community_workers: independent,
        live_workers_with_consent: trusted + independent,
        requires_community_consent: trusted === 0 && independent > 0,
        live_workers: count,
        idle_workers: Math.min(count, workerCount(origin.idle_workers)),
      });
    }
  }
  const catalog = Array.from(entries.values(), (entry) => {
    const { routed_fallback_model, spot_sats, fastest_worker_id, ...m } = entry;
    const available = m.live_workers > 0;
    const meta = OPENROUTER_MODELS.find((row) => row.id === m.id);
    return {
      ...m,
      quant: m.quant || meta?.quantization || DEFAULT_MODELS.find(row=>row.id===m.id)?.quant || null,
      context_length: m.context_length ?? meta?.context_length ?? null,
      available,
      availability: verified ? (available ? "live" : "offline") : "unknown",
      pricing: { prompt: "0", completion: "0", request: HOSTED_REQUEST_USD },
      free_max_tokens: HOSTED_FREE_MAX_TOKENS,
      prepaid_max_tokens: HOSTED_PREPAID_MAX_TOKENS,
      max_completion_tokens: callerLimit,
      paid_output: {mode:"text_continuations", segment_tokens:512, max_tokens:4096, credits_per_reply:2},
      free_tier: { method: "micro_pow", price_usd: "0", max_tokens: HOSTED_FREE_MAX_TOKENS },
      prepaid_credits_per_call: 2,
    };
  });
  // Prefer spare capacity, then the origin's speed recommendation, then
  // measured throughput. Preserve origin ordering on ties.
  catalog.sort((a, b) =>
    Number(b.available) - Number(a.available) ||
    Number(b.idle_workers || 0) - Number(a.idle_workers || 0) ||
    (community ? Number(!!b.community_idle) - Number(!!a.community_idle) : 0) ||
    Number(!!b.recommended) - Number(!!a.recommended) ||
    Number(b.avg_tps || 0) - Number(a.avg_tps || 0) ||
    b.live_workers - a.live_workers
  );
  return { community, catalog: catalog.map((m, i) => ({ ...m, recommended: m.available && i === 0 })) };
}

async function fetchLiveModels(request) {
  return (await fetchModelCatalog(request)).catalog.filter((m) => m.available);
}

function lookupModel(catalog, requested) {
  const name = String(requested ?? "").trim().toLowerCase();
  if (AUTO_MODELS.has(name)) return catalog.find((m) => m.available);
  const id = Object.hasOwn(SHORT_MODEL_ALIASES, name) ? SHORT_MODEL_ALIASES[name].toLowerCase() : name;
  return catalog.find((m) => m.id.toLowerCase() === id);
}

function modelFailure(catalog, requested) {
  const unknown = !lookupModel(catalog, requested) && !AUTO_MODELS.has(String(requested ?? "").trim().toLowerCase());
  return {
    status: unknown ? 404 : 503,
    error: {
      type: unknown ? "invalid_request_error" : "service_unavailable_error",
      code: unknown ? "model_not_found" : "model_unavailable",
      param: "model",
      message: unknown
        ? "Unknown hosted model. Choose a live ID from /v1/models or supply a supported provider key."
        : "No live worker is available for this model. Check /v1/models or retry later.",
      available_models: catalog.filter((m) => m.available).map((m) => m.id),
    },
  };
}

function catalogResponse(request, body, status = 200, headers = {}) {
  const response = jsonResponse(body, status, {
    "Cache-Control": "no-store",
    Link: "<" + HOSTED_CATALOG_URL + '>; rel="collection"',
    ...headers,
  });
  return request.method === "HEAD" ? new Response(null, { status, headers: response.headers }) : response;
}

function modelErrorResponse(request, failure, extra = {}) {
  const headers = failure.status === 503 ? { "Retry-After": "5", ...extra } : extra;
  return catalogResponse(request, { type: "error", error: failure.error }, failure.status, headers);
}

async function resolveLiveModel(request, requested, consent, env) {
  if (consent !== undefined && typeof consent !== "boolean") {
    return { failure: { status: 400, error: {
      type: "invalid_request_error", code: "invalid_community_consent", param: "community",
      message: "Use a JSON boolean for community. Only true permits independent providers to read messages and tools.",
    } } };
  }
  const { catalog, community } = await fetchModelCatalog(request, HOSTED_FREE_MAX_TOKENS, consent === true, env);
  if (consent === true && !community) {
    return { failure: { status: 503, error: {
      type: "service_unavailable_error", code: "community_unavailable", param: "community",
      message: "Community routing is unavailable. Check /v1/workers or retry without community for trusted workers only.",
    } } };
  }
  const found = lookupModel(catalog, requested);
  const useCommunity = !!(community && consent === true && env?.COMMUNITY_ORIGIN && found?.community_origin === "edge" &&
      (found?.community_idle > 0 || !found?.trusted_workers));
  if (useCommunity && !found.community_idle) return {failure:{status:503,error:{code:"community_busy",message:"Community model is busy. Retry shortly."}}};
  return found?.available ? { model: found.id, useCommunity } : { failure: modelFailure(catalog, requested) };
}

function openrouterModel(m) {
  const template = OPENROUTER_MODELS.find((row) => row.id === m.id);
  const { spot_sats, ...meta } = template || {};
  return {
    ...meta, ...m,
    description: "Hosted GGUF. $0.0001 per paid request or free with micro-PoW.",
    top_provider: {
      ...meta.top_provider, context_length: m.context_length, max_completion_tokens: m.max_completion_tokens,
    },
  };
}

async function buildLiveOpenrouterModels(request, includeOffline = false, limit = HOSTED_FREE_MAX_TOKENS, env) {
  const { catalog, community } = await fetchModelCatalog(request, limit, undefined, env);
  const models = catalog.filter((m) => includeOffline || m.available).map(openrouterModel);
  const selected = models.find((m) => m.available);
  if (selected) {
    for (const alias of ["aichat/auto", "openrouter/auto"]) {
      models.push({
        ...selected, id: alias, name: alias, canonical_slug: alias,
        recommended: false, is_alias: true, resolved_model: selected.id,
        description: "Selects a live aichat.fyi worker by availability and speed. Resolution can change per request.",
      });
    }
  }
  return { models, community };
}

function providerModels(catalog) {
  const templates = JSON.parse(OR_PROVIDER_MODELS.body).data;
  return catalog.flatMap((model) => {
    const template = templates.find((entry) => entry.id === model.id);
    if (!template) return [];
    // Provider schema 2.4 places flat fees at the root. Avoid invented
    // per-token costs, capacity, and datacenter locations.
    const { datacenters, deployment_region, ...row } = template;
    for (const modality of [...row.input_modalities, ...row.output_modalities]) {
      delete modality.capacity;
      for (const price of modality.pricing || []) price.cost_usd = "0";
      if (modality.max_length) modality.max_length.value = model.max_completion_tokens;
      if (modality.supported_parameters?.max_tokens) {
        modality.supported_parameters.max_tokens.max = model.max_completion_tokens;
      }
    }
    return [{
      ...row, is_ready: model.available, live_workers: model.live_workers, availability: model.availability,
      requires_community_consent: model.requires_community_consent,
      description: openrouterModel(model).description,
      pricing: [{ type: "request", unit: "request", cost_usd: HOSTED_REQUEST_USD }],
      free_tier: model.free_tier, quant: model.quant,
    }];
  });
}

function invalidBudget() {
  return jsonResponse({error:{type:"invalid_request_error",message:"Output limit must be a positive integer."}},400);
}

async function runInference(request, body, session, x402, communityEnv) {
  const cap = paidLimit(session, x402);
  const paidOrTrial = session.ok || x402.ok;
  if (communityEnv && !paidOrTrial) {
    const proof = request.headers.get("X-Qwencoin-Work");
    if (!proof) return jsonResponse({error:{code:"free_proof_required"}},402);
    const allowed = await quota(communityEnv,"consume",{proof});
    if (!allowed.ok) return allowed;
  }
  let first = true;
  const generate = async (input, signal) => {
    if (communityEnv) return inferCommunity(communityEnv, input, signal || request.signal);
    const proof = first ? (session.powHeader || x402.powHeader) : await solveOriginPowHeader(request);
    first = false;
    if (paidOrTrial && !proof) return unavailable();
    const headers = forwardOriginHeaders(request, proof ? {"X-Qwencoin-Work":proof} : {});
    if (paidOrTrial) {
      for (const name of ["authorization","x-aichat-preimage","x-aichat-elysium-tx","x-payment-token","x-aichat-payment-token"]) headers.delete(name);
    }
    return fetch(new URL("/v1/chat/completions", request.url), {
      method:"POST", headers, body:JSON.stringify(input), signal:signal || request.signal,
    });
  };
  try {
    // Native origin payment rails retain their own authenticated budgets.
    if (!paidOrTrial && !request.headers.has("X-Qwencoin-Work")) return await generate(body);
    return await hostedOutput(body, cap, generate);
  } catch {
    return jsonResponse({error:{code:"inference_failed", message:"Model service unavailable."}},502);
  }
}

function outputHeaders(session, x402) {
  const cap = paidLimit(session, x402);
  return {"X-Aichat-Token-Cap":String(cap), "X-Aichat-Max-Tokens-Tier":String(cap),
    "X-Aichat-Output-Mode":cap > HOSTED_FREE_MAX_TOKENS ? "text-continuations" : "single"};
}

async function handleChatProxy(request, path, openrouterMode, ctx, pathSessionToken = null, env = null) {
  let req = null;
  try {
    req = await request.json();
  } catch {
    if (!hasPaymentHeader(request, pathSessionToken) && !detectByok(openrouterMode ? "openrouter" : "openai", "", request.headers)) {
      return await unpaidFallback402Response(request, path, ctx, {}, env);
    }
    return jsonResponse({ error: { message: "invalid_json", type: "invalid_request_error" } }, 400);
  }
  if (!req || typeof req !== "object") {
    if (!hasPaymentHeader(request, pathSessionToken) && !detectByok(openrouterMode ? "openrouter" : "openai", "", request.headers)) {
      return await unpaidFallback402Response(request, path, ctx, {}, env);
    }
    return jsonResponse({ error: { message: "json_object_required", type: "invalid_request_error" } }, 400);
  }
  const requestedModel = String(req.model || "");
  if (req.fast === true) {
    const extraAuth = pathSessionToken || [...request.headers.keys()].some(k =>
      /^(?:authorization|x-.*(?:session|preimage|payment|elysium|key)|payment-signature)$/i.test(k));
    if (extraAuth) return jsonResponse({error:{code:"free_auto_only"}},400);
    const count = deltas => {
      const job = recordFunnel(env,request,deltas);
      try { ctx?.waitUntil?.(job); } catch { /* statistics never interrupt delivery */ }
    };
    const result = await quickChat(request, env, req, () => count({"trial.powFreeServed":1,"trial.fastVisible":1}));
    if (result.status === 429 || result.status === 503) count({"trial.fastCapacityErrors":1});
    return result;
  }
  const byok = detectByok(openrouterMode ? "openrouter" : "openai", requestedModel, request.headers);
  if (byok) {
    return await forwardByok(byok, req, request);
  }
  if (!Array.isArray(req.messages) || !req.messages.length) {
    if (!hasPaymentHeader(request, pathSessionToken)) {
      return await unpaidFallback402Response(request, path, ctx, {}, env);
    }
    return jsonResponse({ error: { message: "messages list is required", type: "invalid_request_error" } }, 400);
  }

  const { model: resolvedModel, failure, useCommunity } = await resolveLiveModel(request, requestedModel, req.community, env);
  if (failure) return modelErrorResponse(request, failure);
  if (useCommunity && !supportedText(req.messages,req)) return jsonResponse({error:{code:"community_text_only",message:"Use up to 32 plain text messages and 24 KiB, without tools."}},400);
  const norm = await normalizeMessagesForOrigin(req.messages);
  const promptEst = estimateTokens(JSON.stringify(norm.messages));

  const upstreamBody = {
    ...req,
    model: resolvedModel,
    messages: norm.messages,
  };
  if (upstreamBody.max_completion_tokens != null && upstreamBody.max_tokens == null) {
    upstreamBody.max_tokens = upstreamBody.max_completion_tokens;
  }

  if ([req.max_tokens, req.max_output_tokens, req.max_completion_tokens].some(invalidLimit)) return invalidBudget();
  const holosolSess = await checkHolosolSession(request, pathSessionToken, env);
  if (holosolSess.unavailable) return unavailable();
  if (holosolSess.present && !holosolSess.ok) {
    await recordFunnel(env, request, { "prepaidKey.authAttempts": 1, "prepaidKey.rejected_402": 1, "x402.challenged_402": 1 });
    const liveState = await getLiveFeedbackState(request, ctx, true);
    const { b64, body } = buildX402PaymentRequiredBody(path, null, liveState, resolvedModel, holosolSess.error);
    const h = corsHeaders({
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "PAYMENT-REQUIRED": b64,
      "X-Aichat-Upload-Limit": "unlimited",
      Link: DISCOVERY_LINK_HEADER,
    });
    h.delete("WWW-Authenticate");
    h.delete("PAYMENT-RESPONSE");
    return new Response(JSON.stringify(body), { status: 402, headers: h });
  }

  const x402 = holosolSess.ok ? { present: false, ok: false } : await settleX402PaymentAtEdge(request, path);
  if (x402.unavailable) return unavailable();
  if (x402.present && !x402.ok) {
    await recordFunnel(env, request, { "x402.attempted_payment": 1, "x402.verify_failed": 1, "x402.challenged_402": 1 });
    const liveState = await getLiveFeedbackState(request, ctx, true);
    const { b64, body } = buildX402PaymentRequiredBody(path, null, liveState, resolvedModel, x402.error);
    const h = corsHeaders({
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "PAYMENT-REQUIRED": b64,
      "X-Aichat-Upload-Limit": "unlimited",
      Link: DISCOVERY_LINK_HEADER,
    });
    h.delete("WWW-Authenticate");
    h.delete("PAYMENT-RESPONSE");
    return new Response(JSON.stringify(body), { status: 402, headers: h });
  }

  const upstream = await runInference(request, upstreamBody, holosolSess, x402, useCommunity ? env : null);
  const billingError = await finishHolosolSession(request, pathSessionToken, env, holosolSess, upstream, {
    stream: req.stream, tools: upstreamBody.tools?.length,
  });
  if (billingError) return billingError;

  const outHeaders = corsHeaders({
    "Content-Type": upstream.headers.get("Content-Type") || (req.stream ? "text/event-stream; charset=utf-8" : "application/json; charset=utf-8"),
    "X-Aichat-Resolved-Model": resolvedModel,
    "X-Aichat-Requested-Model": requestedModel || resolvedModel,
    "X-Aichat-Vision-Mode": norm.visionMode,
    "X-Aichat-Upload-Limit": "unlimited",
  });
  for (const hName of ["WWW-Authenticate", "X-Qwencoin-HF-Repo", "X-Qwencoin-Run-Local", "X-Aichat-Rail", "X-Aichat-Cost-Sats", "X-Aichat-Receipt-Id"]) {
    const v = upstream.headers.get(hName);
    if (v) outHeaders.set(hName, v);
  }
  for (const [k,v] of Object.entries(outputHeaders(holosolSess,x402))) outHeaders.set(k,v);
  if (holosolSess.ok) {
    outHeaders.set("X-Aichat-Rail", holosolSess.trial ? "holosol_trial_key" : "holosol_prepaid_key");
    outHeaders.set("X-Holosol-Credits-Charged", String(holosolSess.creditsCharged || "2"));
    if (holosolSess.creditsRemaining) outHeaders.set("X-Holosol-Credits-Remaining", String(holosolSess.creditsRemaining));
  } else if (x402.ok) {
    outHeaders.set("PAYMENT-RESPONSE", x402.paymentResponseHeader);
    if (x402.extensionResponsesHeader) outHeaders.set("EXTENSION-RESPONSES", x402.extensionResponsesHeader);
    outHeaders.set("X-Aichat-Rail", "x402_usdc");
    outHeaders.set("X-Aichat-Tx-Hash", x402.tx);
  }
  if (upstream.status === 402) {
    await recordFunnel(env, request, { "x402.challenged_402": 1 });
    outHeaders.delete("WWW-Authenticate");
    outHeaders.delete("PAYMENT-RESPONSE");
    outHeaders.set("Cache-Control", "no-store");
    const liveState = await getLiveFeedbackState(request, ctx, true);
    emitPulseBeacon(request, ctx, "x402_402", liveState);
    let origin402 = null;
    try {
      origin402 = await upstream.json();
    } catch {
      origin402 = null;
    }
    const { b64, body } = buildX402PaymentRequiredBody(path, origin402, liveState, resolvedModel);
    outHeaders.set("PAYMENT-REQUIRED", b64);
    outHeaders.set("Link", DISCOVERY_LINK_HEADER);
    return new Response(JSON.stringify(body), { status: 402, headers: outHeaders });
  }

  if (upstream.status === 200) {
    if (holosolSess.ok) {
      await recordFunnel(env, request, sessionUsage(holosolSess));
    } else if (x402.ok) {
      await recordFunnel(env, request, { "x402.attempted_payment": 1, "x402.settled_200": 1 });
    } else {
      await recordFunnel(env, request, { "trial.powFreeServed": 1 });
    }
    if (x402.ok) emitPulseBeacon(request, ctx, "x402_paid", await getLiveFeedbackState(request, ctx, true));
  }

  if (upstream.status === 200 && req.stream && upstream.body) {
    outHeaders.set("Cache-Control", "no-cache");
    return new Response(upstream.body.pipeThrough(makeOpenaiUsageTransform(resolvedModel, promptEst)), {
      status: 200,
      headers: outHeaders,
    });
  }
  return new Response(upstream.body, { status: upstream.status, headers: outHeaders });
}

async function handleResponses(request, ctx, pathSessionToken = null, env = null) {
  let req = null;
  try {
    req = await request.json();
  } catch {
    if (!hasPaymentHeader(request, pathSessionToken)) {
      return await unpaidFallback402Response(request, "/v1/responses", ctx, {}, env);
    }
    return jsonResponse({ error: { message: "invalid_json", type: "invalid_request_error" } }, 400);
  }
  const { messages, tools } = responsesToOpenaiRequest(req || {});
  if (!messages.length) {
    if (!hasPaymentHeader(request, pathSessionToken)) {
      return await unpaidFallback402Response(request, "/v1/responses", ctx, {}, env);
    }
    return jsonResponse({ error: { message: "input is required", type: "invalid_request_error" } }, 400);
  }
  const requestedModel = String(req.model || "");
  const { model: resolvedModel, failure, useCommunity } = await resolveLiveModel(request, requestedModel, req.community, env);
  if (failure) return modelErrorResponse(request, failure);
  if (useCommunity && !supportedText(messages,req)) return jsonResponse({error:{code:"community_text_only",message:"Use up to 32 plain text messages and 24 KiB, without tools."}},400);
  const norm = await normalizeMessagesForOrigin(messages);
  const promptEst = estimateTokens(JSON.stringify(norm.messages));
  const stream = Boolean(req.stream);

  if ([req.max_tokens, req.max_output_tokens, req.max_completion_tokens].some(invalidLimit)) return invalidBudget();
  const holosolSess = await checkHolosolSession(request, pathSessionToken, env);
  if (holosolSess.unavailable) return unavailable();
  if (holosolSess.present && !holosolSess.ok) {
    await recordFunnel(env, request, { "prepaidKey.authAttempts": 1, "prepaidKey.rejected_402": 1, "x402.challenged_402": 1 });
    const liveState = await getLiveFeedbackState(request, ctx, true);
    const { b64, body } = buildX402PaymentRequiredBody("/v1/responses", null, liveState, resolvedModel, holosolSess.error);
    const h = corsHeaders({
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "PAYMENT-REQUIRED": b64,
      "X-Aichat-Upload-Limit": "unlimited",
      Link: DISCOVERY_LINK_HEADER,
    });
    h.delete("WWW-Authenticate");
    h.delete("PAYMENT-RESPONSE");
    return new Response(JSON.stringify(body), { status: 402, headers: h });
  }

  const upstreamBody = {
    ...(req.community === true ? { community: true } : {}),
    model: resolvedModel,
    messages: norm.messages,
    max_tokens: req.max_output_tokens ?? req.max_tokens ?? 512,
    stream,
  };
  if (typeof req.temperature === "number") upstreamBody.temperature = req.temperature;
  if (tools) upstreamBody.tools = tools;

  const x402 = holosolSess.ok ? { present: false, ok: false } : await settleX402PaymentAtEdge(request, "/v1/responses");
  if (x402.unavailable) return unavailable();
  if (x402.present && !x402.ok) {
    await recordFunnel(env, request, { "x402.attempted_payment": 1, "x402.verify_failed": 1, "x402.challenged_402": 1 });
    const liveState = await getLiveFeedbackState(request, ctx, true);
    const { b64, body } = buildX402PaymentRequiredBody("/v1/responses", null, liveState, resolvedModel, x402.error);
    const h = corsHeaders({
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "PAYMENT-REQUIRED": b64,
      "X-Aichat-Upload-Limit": "unlimited",
      Link: DISCOVERY_LINK_HEADER,
    });
    h.delete("WWW-Authenticate");
    h.delete("PAYMENT-RESPONSE");
    return new Response(JSON.stringify(body), { status: 402, headers: h });
  }

  const upstream = await runInference(request, upstreamBody, holosolSess, x402, useCommunity ? env : null);
  const billingError = await finishHolosolSession(request, pathSessionToken, env, holosolSess, upstream, {
    stream, tools: !stream && tools?.length, reasoning: false,
  });
  if (billingError) return billingError;

  if (upstream.status === 402) {
    await recordFunnel(env, request, { "x402.challenged_402": 1 });
    const liveState = await getLiveFeedbackState(request, ctx, true);
    emitPulseBeacon(request, ctx, "x402_402", liveState);
    let origin402 = null;
    try {
      origin402 = await upstream.json();
    } catch {
      origin402 = null;
    }
    const { b64, body } = buildX402PaymentRequiredBody("/v1/responses", origin402, liveState, resolvedModel);
    const h = corsHeaders({
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "PAYMENT-REQUIRED": b64,
      "X-Qwencoin-HF-Repo": resolvedModel,
      "X-Qwencoin-Run-Local": `uvx qwencoin run ${resolvedModel}`,
      "X-Aichat-Upload-Limit": "unlimited",
      Link: DISCOVERY_LINK_HEADER,
    });
    h.delete("WWW-Authenticate");
    h.delete("PAYMENT-RESPONSE");
    return new Response(JSON.stringify(body), { status: 402, headers: h });
  }

  if (!upstream.ok) {
    return new Response(upstream.body, { status: upstream.status, headers: corsHeaders({ "Content-Type": "application/json; charset=utf-8" }) });
  }

  if (holosolSess.ok) {
    await recordFunnel(env, request, sessionUsage(holosolSess));
  } else if (x402.ok) {
    await recordFunnel(env, request, { "x402.attempted_payment": 1, "x402.settled_200": 1 });
  } else {
    await recordFunnel(env, request, { "trial.powFreeServed": 1 });
  }

  const respId = `resp_${randHex(8)}`;
  const msgId = `msg_${randHex(8)}`;
  const extraHdrs = {
    "X-Aichat-Resolved-Model": resolvedModel,
    "X-Aichat-Requested-Model": requestedModel || resolvedModel,
    "X-Aichat-Vision-Mode": norm.visionMode,
    "X-Aichat-Upload-Limit": "unlimited",
  };
  for (const k of ["X-Qwencoin-HF-Repo", "X-Qwencoin-Run-Local", "X-Aichat-Rail", "X-Aichat-Cost-Sats", "X-Aichat-Receipt-Id"]) {
    const v = upstream.headers.get(k);
    if (v) extraHdrs[k] = v;
  }
  Object.assign(extraHdrs,outputHeaders(holosolSess,x402));
  if (holosolSess.ok) {
    extraHdrs["X-Aichat-Rail"] = holosolSess.trial ? "holosol_trial_key" : "holosol_prepaid_key";
    extraHdrs["X-Holosol-Credits-Charged"] = String(holosolSess.creditsCharged || "2");
    if (holosolSess.creditsRemaining) extraHdrs["X-Holosol-Credits-Remaining"] = String(holosolSess.creditsRemaining);
  } else if (x402.ok) {
    extraHdrs["PAYMENT-RESPONSE"] = x402.paymentResponseHeader;
    if (x402.extensionResponsesHeader) extraHdrs["EXTENSION-RESPONSES"] = x402.extensionResponsesHeader;
    extraHdrs["X-Aichat-Rail"] = "x402_usdc";
    extraHdrs["X-Aichat-Tx-Hash"] = x402.tx;
  }

  if (stream && upstream.body) {
    return new Response(upstream.body.pipeThrough(makeResponsesSseTransform(resolvedModel, respId, msgId, promptEst)), {
      status: 200,
      headers: corsHeaders({ "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache", ...extraHdrs }),
    });
  }

  const oai = await upstream.json();
  const choice = (oai.choices && oai.choices[0]) || {};
  const msg = choice.message || {};
  const text = String(msg.content || "");
  const usage = oai.usage || {};
  const inTok = Number(usage.prompt_tokens || promptEst);
  const outTok = Number(usage.completion_tokens || estimateTokens(text));
  const output = [
    {
      id: msgId,
      type: "message",
      status: choice.finish_reason === "length" ? "incomplete" : "completed",
      role: "assistant",
      content: [{ type: "output_text", text, annotations: [] }],
    },
  ];
  if (Array.isArray(msg.tool_calls)) {
    for (const tc of msg.tool_calls) {
      output.push({
        id: `fc_${randHex(6)}`,
        type: "function_call",
        call_id: tc.id || `call_${randHex(6)}`,
        name: tc.function?.name || "",
        arguments: tc.function?.arguments || "{}",
        status: choice.finish_reason === "length" ? "incomplete" : "completed",
      });
    }
  }
  return jsonResponse(
    {
      id: respId,
      object: "response",
      created_at: Math.floor(Date.now() / 1000),
      status: choice.finish_reason === "length" ? "incomplete" : "completed",
      model: resolvedModel,
      output,
      output_text: text,
      incomplete_details: choice.finish_reason === "length" ? {reason:"max_output_tokens"} : null,
      usage: { input_tokens: inTok, output_tokens: outTok, total_tokens: inTok + outTok },
      qwencoin: oai.qwencoin || { hf_repo: resolvedModel },
    },
    200,
    extraHdrs
  );
}

async function handleAnthropicCountTokens(request) {
  const antVer = request.headers.get("anthropic-version") || DEFAULT_ANTHROPIC_VERSION;
  let req;
  try {
    req = await request.json();
  } catch {
    return jsonResponse({ type: "error", error: { type: "invalid_request_error", message: "invalid_json" } }, 400, { "anthropic-version": antVer });
  }
  const { messages, tools } = anthropicToOpenaiRequest(req || {});
  const norm = await normalizeMessagesForOrigin(messages);
  const toks = estimateTokens(JSON.stringify({ messages: norm.messages, tools: tools || [] })) + norm.imageCount * 256;
  return jsonResponse({ input_tokens: toks }, 200, { "anthropic-version": antVer, "request-id": `req_${randHex(8)}` });
}

async function handleAnthropicMessages(request, ctx, x402Path = "/v1/messages", pathSessionToken = null, env = null) {
  const antVer = request.headers.get("anthropic-version") || DEFAULT_ANTHROPIC_VERSION;
  const reqId = `req_${randHex(8)}`;
  let req = null;
  try {
    req = await request.json();
  } catch {
    if (!hasPaymentHeader(request, pathSessionToken) && !detectByok("anthropic", "", request.headers)) {
      return await unpaidFallback402Response(request, x402Path, ctx, { "anthropic-version": antVer, "request-id": reqId }, env);
    }
    return jsonResponse({ type: "error", error: { type: "invalid_request_error", message: "invalid_json" } }, 400, {
      "anthropic-version": antVer,
      "request-id": reqId,
    });
  }
  const requestedModel = String(req?.model || "");
  const byok = detectByok("anthropic", requestedModel, request.headers);
  if (byok) {
    return await forwardByok(byok, req, request, { "anthropic-version": antVer, "request-id": reqId });
  }

  const { messages, tools, toolChoice } = anthropicToOpenaiRequest(req || {});
  if (!messages.length) {
    if (!hasPaymentHeader(request, pathSessionToken)) {
      return await unpaidFallback402Response(request, x402Path, ctx, { "anthropic-version": antVer, "request-id": reqId }, env);
    }
    return jsonResponse({ type: "error", error: { type: "invalid_request_error", message: "messages list is required" } }, 400, {
      "anthropic-version": antVer,
      "request-id": reqId,
    });
  }
  const { model: resolvedModel, failure, useCommunity } = await resolveLiveModel(request, requestedModel, req.community, env);
  if (failure) return modelErrorResponse(request, failure);
  if (useCommunity && !supportedText(messages,req)) return jsonResponse({error:{code:"community_text_only",message:"Use up to 32 plain text messages and 24 KiB, without tools."}},400);
  const norm = await normalizeMessagesForOrigin(messages);
  const promptEst = estimateTokens(JSON.stringify(norm.messages)) + norm.imageCount * 256;
  const stream = Boolean(req.stream);

  if ([req.max_tokens, req.max_output_tokens, req.max_completion_tokens].some(invalidLimit)) return invalidBudget();
  const holosolSess = await checkHolosolSession(request, pathSessionToken, env);
  if (holosolSess.unavailable) return unavailable();
  if (holosolSess.present && !holosolSess.ok) {
    await recordFunnel(env, request, { "prepaidKey.authAttempts": 1, "prepaidKey.rejected_402": 1, "x402.challenged_402": 1 });
    const liveState = await getLiveFeedbackState(request, ctx, true);
    const { b64, body } = buildX402PaymentRequiredBody(x402Path, null, liveState, resolvedModel, holosolSess.error);
    const h = {
      "anthropic-version": antVer,
      "request-id": reqId,
      "Cache-Control": "no-store",
      "PAYMENT-REQUIRED": b64,
      "X-Aichat-Upload-Limit": "unlimited",
      Link: DISCOVERY_LINK_HEADER,
    };
    return jsonResponse(body, 402, h);
  }

  const upstreamBody = {
    ...(req.community === true ? { community: true } : {}),
    model: resolvedModel,
    messages: norm.messages,
    max_tokens: req.max_tokens ?? 512,
    stream,
  };
  if (typeof req.temperature === "number") upstreamBody.temperature = req.temperature;
  if (tools) upstreamBody.tools = tools;
  if (toolChoice !== undefined) upstreamBody.tool_choice = toolChoice;

  const x402 = holosolSess.ok ? { present: false, ok: false } : await settleX402PaymentAtEdge(request, x402Path);
  if (x402.unavailable) return unavailable();
  if (x402.present && !x402.ok) {
    await recordFunnel(env, request, { "x402.attempted_payment": 1, "x402.verify_failed": 1, "x402.challenged_402": 1 });
    const liveState = await getLiveFeedbackState(request, ctx, true);
    const { b64, body } = buildX402PaymentRequiredBody(x402Path, null, liveState, resolvedModel, x402.error);
    const h = {
      "anthropic-version": antVer,
      "request-id": reqId,
      "Cache-Control": "no-store",
      "PAYMENT-REQUIRED": b64,
      "X-Aichat-Upload-Limit": "unlimited",
      Link: DISCOVERY_LINK_HEADER,
    };
    return jsonResponse(body, 402, h);
  }

  const upstream = await runInference(request, upstreamBody, holosolSess, x402, useCommunity ? env : null);
  const billingError = await finishHolosolSession(request, pathSessionToken, env, holosolSess, upstream, {
    stream, tools: tools?.length,
  });
  if (billingError) return billingError;

  const baseHdrs = {
    "anthropic-version": antVer,
    "request-id": reqId,
    "X-Aichat-Resolved-Model": resolvedModel,
    "X-Aichat-Requested-Model": requestedModel || resolvedModel,
    "X-Aichat-Vision-Mode": norm.visionMode,
    "X-Aichat-Upload-Limit": "unlimited",
  };

  if (upstream.status === 402) {
    await recordFunnel(env, request, { "x402.challenged_402": 1 });
    let origin402 = null;
    try {
      origin402 = await upstream.json();
    } catch {
      origin402 = null;
    }
    const liveState = await getLiveFeedbackState(request, ctx, true);
    emitPulseBeacon(request, ctx, "x402_402", liveState);
    const { b64, body } = buildX402PaymentRequiredBody(x402Path, origin402, liveState, resolvedModel);
    const h = {
      ...baseHdrs,
      "Cache-Control": "no-store",
      "PAYMENT-REQUIRED": b64,
      "X-Qwencoin-HF-Repo": resolvedModel,
      "X-Qwencoin-Run-Local": `uvx qwencoin run ${resolvedModel}`,
      Link: DISCOVERY_LINK_HEADER,
    };
    return jsonResponse(body, 402, h);
  }

  if (!upstream.ok) {
    const errTxt = await upstream.text();
    return jsonResponse({ type: "error", error: { type: "api_error", message: errTxt.slice(0, 400) } }, upstream.status, baseHdrs);
  }

  if (holosolSess.ok) {
    await recordFunnel(env, request, sessionUsage(holosolSess));
  } else if (x402.ok) {
    await recordFunnel(env, request, { "x402.attempted_payment": 1, "x402.settled_200": 1 });
  } else {
    await recordFunnel(env, request, { "trial.powFreeServed": 1 });
  }

  for (const k of ["X-Qwencoin-HF-Repo", "X-Qwencoin-Run-Local", "X-Aichat-Rail", "X-Aichat-Cost-Sats", "X-Aichat-Receipt-Id"]) {
    const v = upstream.headers.get(k);
    if (v) baseHdrs[k] = v;
  }
  Object.assign(baseHdrs,outputHeaders(holosolSess,x402));
  if (holosolSess.ok) {
    baseHdrs["X-Aichat-Rail"] = holosolSess.trial ? "holosol_trial_key" : "holosol_prepaid_key";
    baseHdrs["X-Holosol-Credits-Charged"] = String(holosolSess.creditsCharged || "2");
    if (holosolSess.creditsRemaining) baseHdrs["X-Holosol-Credits-Remaining"] = String(holosolSess.creditsRemaining);
  } else if (x402.ok) {
    baseHdrs["PAYMENT-RESPONSE"] = x402.paymentResponseHeader;
    if (x402.extensionResponsesHeader) baseHdrs["EXTENSION-RESPONSES"] = x402.extensionResponsesHeader;
    baseHdrs["X-Aichat-Rail"] = "x402_usdc";
    baseHdrs["X-Aichat-Tx-Hash"] = x402.tx;
  }

  const msgId = `msg_${randHex(12)}`;
  if (stream && upstream.body) {
    return new Response(upstream.body.pipeThrough(makeAnthropicSseTransform(resolvedModel, msgId, promptEst)), {
      status: 200,
      headers: corsHeaders({ "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache", ...baseHdrs }),
    });
  }

  const oai = await upstream.json();
  const choice = (oai.choices && oai.choices[0]) || {};
  const msg = choice.message || {};
  const rawContent = String(msg.content || "");
  const split = splitThinkTags(rawContent, false);
  const thinkParts = [];
  const textParts = [];
  if (msg.reasoning_content) thinkParts.push(String(msg.reasoning_content));
  for (const [pk, pv] of split.pieces) {
    if (pk === "thinking") thinkParts.push(pv);
    else textParts.push(pv);
  }

  const contentBlocks = [];
  const thinkFull = thinkParts.join("");
  const textFull = textParts.join("");
  if (thinkFull) contentBlocks.push({ type: "thinking", thinking: thinkFull });
  if (textFull || !(Array.isArray(msg.tool_calls) && msg.tool_calls.length)) {
    contentBlocks.push({ type: "text", text: textFull });
  }
  const hasTools = Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0;
  if (hasTools) {
    for (const tc of msg.tool_calls) {
      let parsedIn = {};
      try {
        const p = JSON.parse(tc.function?.arguments || "{}");
        parsedIn = p && typeof p === "object" && !Array.isArray(p) ? p : { value: p };
      } catch {
        parsedIn = { raw: String(tc.function?.arguments || "") };
      }
      contentBlocks.push({
        type: "tool_use",
        id: tc.id || `toolu_${randHex(6)}`,
        name: tc.function?.name || "",
        input: parsedIn,
      });
    }
  }
  const usage = oai.usage || {};
  const inTok = Number(usage.prompt_tokens || promptEst);
  const outTok = Number(usage.completion_tokens || estimateTokens(thinkFull + textFull));
  const fr = String(choice.finish_reason || "stop");
  const stopReason = hasTools ? "tool_use" : fr === "length" ? "max_tokens" : fr === "stop_sequence" ? "stop_sequence" : "end_turn";

  return jsonResponse(
    {
      id: msgId,
      type: "message",
      role: "assistant",
      model: resolvedModel,
      content: contentBlocks,
      stop_reason: stopReason,
      stop_sequence: null,
      usage: { input_tokens: inTok, output_tokens: outTok },
    },
    200,
    baseHdrs
  );
}

async function handleMcp(request, ctx, pathSessionToken = null, env = null) {
  const m = request.method.toUpperCase();
  if (m === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders({ "Cache-Control": "no-store" }) });
  }
  if (m === "DELETE") {
    return jsonResponse({ error: "method_not_allowed", allow: ["GET", "POST", "OPTIONS"] }, 405, {
      Allow: "GET, POST, OPTIONS",
      "Cache-Control": "no-store",
    });
  }
  if (m === "GET" || m === "HEAD") {
    return staticAssetResponse(MCP_GET, m);
  }
  if (m !== "POST") {
    return jsonResponse({ error: "method_not_allowed" }, 405, { Allow: "GET, POST, OPTIONS" });
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  const rpcMethod = String(body?.method || "");
  const reqId = body?.id;
  const hdrVer = String(request.headers.get("MCP-Protocol-Version") || "").trim();
  const baseVer = SUPPORTED_MCP_VERSIONS.includes(hdrVer) ? hdrVer : "2025-11-25";

  // MCP Streamable HTTP: notifications return 202 empty body (0 B)
  if (rpcMethod === "notifications/initialized" || (rpcMethod.startsWith("notifications/") && reqId === undefined)) {
    return new Response(null, {
      status: 202,
      headers: corsHeaders({ "Cache-Control": "no-store", "MCP-Protocol-Version": baseVer }),
    });
  }

  if (rpcMethod === "initialize") {
    await recordFunnel(env, request, { "mcp.initializeCalls": 1 });
    const reqVer = String(body?.params?.protocolVersion || "").trim();
    const negotiated = SUPPORTED_MCP_VERSIONS.includes(reqVer) ? reqVer : baseVer;
    const initRes = { ...MCP_INIT_RESULT, protocolVersion: negotiated };
    return jsonResponse({ jsonrpc: "2.0", id: reqId ?? null, result: initRes }, 200, {
      "Cache-Control": "no-store",
      "MCP-Protocol-Version": negotiated,
      Link: DISCOVERY_LINK_HEADER,
    });
  }
  if (rpcMethod === "ping") {
    return jsonResponse({ jsonrpc: "2.0", id: reqId ?? null, result: {} }, 200, {
      "Cache-Control": "no-store",
      "MCP-Protocol-Version": baseVer,
    });
  }
  if (rpcMethod === "tools/list") {
    await recordFunnel(env, request, { "mcp.toolsListCalls": 1 });
    return jsonResponse({ jsonrpc: "2.0", id: reqId ?? null, result: MCP_TOOLS_RESULT }, 200, {
      "Cache-Control": "no-store",
      "MCP-Protocol-Version": baseVer,
      Link: DISCOVERY_LINK_HEADER,
    });
  }
  if (rpcMethod === "tools/call") {
    const params = body?.params || {};
    const name = String(params.name || "");
    const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
    if (name === "aichat_models") {
      await recordFunnel(env, request, { "mcp.toolsCallFree": 1 });
      const models = await fetchLiveModels(request);
      const data = { ok: true, count: models.length, base_url: BASE_URL, models };
      return jsonResponse(
        { jsonrpc: "2.0", id: reqId ?? null, result: { content: [{ type: "text", text: JSON.stringify(data) }], structuredContent: data, isError: false } },
        200,
        { "Cache-Control": "no-store", "MCP-Protocol-Version": baseVer }
      );
    }
    if (name === "aichat_openrouter_models") {
      await recordFunnel(env, request, { "mcp.toolsCallFree": 1 });
      const { models } = await buildLiveOpenrouterModels(request);
      const data = { ok: true, count: models.length, endpoints: [`${BASE_URL}/openrouter/v1/models`, `${BASE_URL}/api/v1/models`], data: models };
      return jsonResponse(
        { jsonrpc: "2.0", id: reqId ?? null, result: { content: [{ type: "text", text: JSON.stringify(data) }], structuredContent: data, isError: false } },
        200,
        { "Cache-Control": "no-store", "MCP-Protocol-Version": baseVer }
      );
    }
    if (name === "aichat_desktop_proxy_setup") {
      await recordFunnel(env, request, { "mcp.toolsCallFree": 1 });
      return jsonResponse({ jsonrpc: "2.0", id: reqId ?? null, result: MCP_SETUP_SAMPLE }, 200, {
        "Cache-Control": "no-store",
        "MCP-Protocol-Version": baseVer,
      });
    }
    if (name === "aichat_chat") {
      const prompt = String(args.prompt || "Hello").trim();
      const { model, failure } = await resolveLiveModel(request, args.model);
      if (failure) return jsonResponse({
        jsonrpc: "2.0", id: reqId ?? null,
        result: { isError: true, content: [{ type: "text", text: failure.error.message }], structuredContent: failure.error },
      }, 200, { "Cache-Control": "no-store", "MCP-Protocol-Version": baseVer });
      if (invalidLimit(args.max_tokens)) return invalidBudget();
      const maxTokens = Math.min(HOSTED_PREPAID_MAX_TOKENS, args.max_tokens ?? 256);
      const hasPow = Boolean(request.headers.get("X-Qwencoin-Work"));
      const holosolSess = await checkHolosolSession(request, pathSessionToken, env);
      if (holosolSess.unavailable) return unavailable();
      if (holosolSess.present && !holosolSess.ok) {
        await recordFunnel(env, request, {
          "mcp.toolsCall402": 1,
          "prepaidKey.authAttempts": 1,
          "prepaidKey.rejected_402": 1,
          "x402.challenged_402": 1,
        });
        const liveState = await getLiveFeedbackState(request, ctx, true);
        const { b64, body: prBody } = buildX402PaymentRequiredBody("/mcp", null, liveState, model, holosolSess.error);
        const h = corsHeaders({
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "PAYMENT-REQUIRED": b64,
          "MCP-Protocol-Version": baseVer,
          Link: DISCOVERY_LINK_HEADER,
        });
        h.delete("WWW-Authenticate");
        h.delete("PAYMENT-RESPONSE");
        return new Response(JSON.stringify(prBody), { status: 402, headers: h });
      }
      const x402 = holosolSess.ok ? { present: false, ok: false } : await settleX402PaymentAtEdge(request, "/mcp");
      if (!hasPow && !holosolSess.ok && !x402.present) {
        return await unpaidFallback402Response(request, "/mcp", ctx, { "MCP-Protocol-Version": baseVer }, env);
      }
      if (x402.unavailable) return unavailable();
      if (x402.present && !x402.ok) {
        await recordFunnel(env, request, {
          "mcp.toolsCall402": 1,
          "x402.attempted_payment": 1,
          "x402.verify_failed": 1,
          "x402.challenged_402": 1,
        });
        const liveState = await getLiveFeedbackState(request, ctx, true);
        const { b64, body: prBody } = buildX402PaymentRequiredBody("/mcp", null, liveState, model, x402.error);
        const h = corsHeaders({
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "PAYMENT-REQUIRED": b64,
          "MCP-Protocol-Version": baseVer,
          Link: DISCOVERY_LINK_HEADER,
        });
        h.delete("WWW-Authenticate");
        h.delete("PAYMENT-RESPONSE");
        return new Response(JSON.stringify(prBody), { status: 402, headers: h });
      }
      const upstream = await runInference(request, { model, messages:[{role:"user",content:prompt}], max_tokens:maxTokens, stream:false }, holosolSess, x402);
      const billingError = await finishHolosolSession(request, pathSessionToken, env, holosolSess, upstream);
      if (billingError) return billingError;
      if (upstream.status === 402) {
        await recordFunnel(env, request, { "mcp.toolsCall402": 1, "x402.challenged_402": 1 });
        let origin402 = null;
        try {
          origin402 = await upstream.json();
        } catch {
          origin402 = null;
        }
        const liveState = await getLiveFeedbackState(request, ctx, true);
        emitPulseBeacon(request, ctx, "x402_402", liveState);
        const { b64, body: prBody } = buildX402PaymentRequiredBody("/mcp", origin402, liveState, model);
        const h = corsHeaders({
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "PAYMENT-REQUIRED": b64,
          "MCP-Protocol-Version": baseVer,
          Link: DISCOVERY_LINK_HEADER,
        });
        h.delete("WWW-Authenticate");
        h.delete("PAYMENT-RESPONSE");
        return new Response(JSON.stringify(prBody), { status: 402, headers: h });
      }
      if (upstream.ok) {
        if (holosolSess.ok) {
          await recordFunnel(env, request, { [holosolSess.trial ? "mcp.toolsCallFree" : "mcp.toolsCallPaid"]: 1, ...sessionUsage(holosolSess) });
        } else if (x402.ok) {
          await recordFunnel(env, request, { "mcp.toolsCallPaid": 1, "x402.attempted_payment": 1, "x402.settled_200": 1 });
        } else {
          await recordFunnel(env, request, { "mcp.toolsCallFree": 1, "trial.powFreeServed": 1 });
        }
      }
      const oai = await upstream.json().catch(() => ({}));
      const replyText = String(oai?.choices?.[0]?.message?.content || oai?.choices?.[0]?.message?.reasoning_content || "");
      const data = {
        ok: upstream.ok,
        model: oai?.model || model,
        reply: replyText,
        usage: oai?.usage || null,
        rail: holosolSess.ok ? (holosolSess.trial ? "holosol_trial_key" : "holosol_prepaid_key") : x402.ok ? "x402_usdc" : upstream.headers.get("X-Aichat-Rail") || "x402_qwork_pow",
      };
      const outHdrs = {
        "Cache-Control": "no-store",
        "MCP-Protocol-Version": baseVer,
        Link: DISCOVERY_LINK_HEADER,
      };
      Object.assign(outHdrs,outputHeaders(holosolSess,x402));
      if (holosolSess.ok) {
        outHdrs["X-Aichat-Rail"] = holosolSess.trial ? "holosol_trial_key" : "holosol_prepaid_key";
        outHdrs["X-Holosol-Credits-Charged"] = String(holosolSess.creditsCharged || "2");
        if (holosolSess.creditsRemaining) outHdrs["X-Holosol-Credits-Remaining"] = String(holosolSess.creditsRemaining);
      } else if (x402.ok) {
        outHdrs["PAYMENT-RESPONSE"] = x402.paymentResponseHeader;
        if (x402.extensionResponsesHeader) outHdrs["EXTENSION-RESPONSES"] = x402.extensionResponsesHeader;
        outHdrs["X-Aichat-Tx-Hash"] = x402.tx;
      }
      return jsonResponse(
        { jsonrpc: "2.0", id: reqId ?? null, result: { content: [{ type: "text", text: JSON.stringify(data) }], structuredContent: data, isError: !upstream.ok } },
        200,
        outHdrs
      );
    }
    return jsonResponse(
      { jsonrpc: "2.0", id: reqId ?? null, error: { code: -32602, message: `Unknown tool: ${name}` } },
      200,
      { "Cache-Control": "no-store", "MCP-Protocol-Version": baseVer }
    );
  }
  return jsonResponse({ jsonrpc: "2.0", id: reqId ?? null, error: { code: -32601, message: `Method not found: ${rpcMethod}` } }, 200, {
    "Cache-Control": "no-store",
    "MCP-Protocol-Version": baseVer,
  });
}

function extractA2aMessageText(msg) {
  if (!msg || typeof msg !== "object") return "";
  const parts = Array.isArray(msg.parts) ? msg.parts : [];
  const texts = [];
  for (const p of parts) {
    if (p && typeof p.text === "string" && p.text.trim()) texts.push(p.text.trim());
  }
  return texts.join("\n").trim();
}

function saveA2aTask(id, rec) {
  _a2aTasks.set(id, rec);
  if (_a2aTasks.size > 64) {
    const firstKey = _a2aTasks.keys().next().value;
    if (firstKey) _a2aTasks.delete(firstKey);
  }
}

async function handleA2a(request, ctx, pathSessionToken = null, env = null) {
  const m = request.method.toUpperCase();
  if (m === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders({ "Cache-Control": "no-store" }) });
  }
  if (m !== "POST") {
    return jsonResponse({ error: "method_not_allowed" }, 405, { Allow: "POST, OPTIONS" });
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  const reqId = body?.id ?? null;
  const rpcMethod = String(body?.method || "");
  const params = body?.params && typeof body.params === "object" ? body.params : {};
  const a2aVerHdr = String(request.headers.get("A2A-Version") || "").trim();
  const a2aExtHdr = String(request.headers.get("X-A2A-Extensions") || "").trim();
  const isV1 =
    a2aVerHdr.startsWith("1.") ||
    ["SendMessage", "SendStreamingMessage", "GetTask", "ListTasks", "CancelTask", "SubscribeToTask", "GetExtendedAgentCard"].includes(rpcMethod);

  const respHdrs = {
    "Cache-Control": "no-store",
    "A2A-Version": isV1 ? "1.0" : "0.3",
    Link: DISCOVERY_LINK_HEADER,
  };
  if (a2aExtHdr) respHdrs["X-A2A-Extensions"] = a2aExtHdr;

  if (rpcMethod === "GetExtendedAgentCard") {
    return jsonResponse({ jsonrpc: "2.0", id: reqId, result: JSON.parse(AGENT_CARD.body) }, 200, respHdrs);
  }

  if (rpcMethod === "ListTasks") {
    const tasks = Array.from(_a2aTasks.values()).slice(-10);
    return jsonResponse({ jsonrpc: "2.0", id: reqId, result: { tasks, nextPageToken: "" } }, 200, respHdrs);
  }

  if (rpcMethod === "GetTask" || rpcMethod === "tasks/get" || rpcMethod === "CancelTask" || rpcMethod === "tasks/cancel") {
    const tid = String(params.id || params.taskId || `task_aichat_${randHex(6)}`);
    const isCancel = rpcMethod === "CancelTask" || rpcMethod === "tasks/cancel";
    const existing = _a2aTasks.get(tid);
    const nowIso = new Date().toISOString();
    const state = isCancel ? (isV1 ? "TASK_STATE_CANCELED" : "canceled") : existing?.state || (isV1 ? "TASK_STATE_COMPLETED" : "completed");
    if (isV1) {
      const taskObj = {
        id: tid,
        contextId: existing?.contextId || `ctx_${randHex(6)}`,
        status: {
          state,
          timestamp: nowIso,
          message: {
            messageId: `msg_${randHex(6)}`,
            role: "ROLE_AGENT",
            parts: [{ text: isCancel ? "Task canceled." : existing?.text || "aichat.fyi task completed." }],
          },
        },
        metadata: existing?.metadata || { origin: BASE_URL, default_model: DEFAULT_MODEL_ID },
      };
      saveA2aTask(tid, { contextId: taskObj.contextId, state, text: existing?.text || "aichat.fyi task completed.", metadata: taskObj.metadata });
      return jsonResponse({ jsonrpc: "2.0", id: reqId, result: { task: taskObj } }, 200, respHdrs);
    }
    const v03Task = {
      ...A2A_SAMPLE_RESULT,
      id: tid,
      kind: "task",
      status: { ...A2A_SAMPLE_RESULT.status, state, timestamp: nowIso },
      metadata: existing?.metadata || { origin: BASE_URL, default_model: DEFAULT_MODEL_ID },
    };
    return jsonResponse({ jsonrpc: "2.0", id: reqId, result: v03Task }, 200, respHdrs);
  }

  if (
    rpcMethod === "SendMessage" ||
    rpcMethod === "SendStreamingMessage" ||
    rpcMethod === "message/send" ||
    rpcMethod === "message/stream" ||
    rpcMethod === "tasks/send"
  ) {
    const models = await fetchLiveModels(request);
    const tid = String(params.id || `task_aichat_${randHex(8)}`);
    const ctxId = String(params.message?.contextId || params.contextId || `ctx_${randHex(6)}`);
    const userText = extractA2aMessageText(params.message);
    const msgMeta = params.message?.metadata && typeof params.message.metadata === "object" ? params.message.metadata : {};
    const wantsX402Ext = a2aExtHdr.includes(A2A_X402_V02_URI) || a2aExtHdr.includes(A2A_X402_V01_URI) || a2aExtHdr.includes("a2a-x402");
    const hasX402Payload = Boolean(msgMeta["x402.payment.payload"] || request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT"));
    const nowIso = new Date().toISOString();

    if (wantsX402Ext && !hasX402Payload && !extractHolosolSessionToken(request, pathSessionToken).present) {
      await recordFunnel(env, request, { "a2a.sendMessageCalls": 1, "a2a.sendMessage402": 1, "x402.challenged_402": 1 });
      const liveState = await getLiveFeedbackState(request, ctx, true);
      const { pr } = buildX402PaymentRequiredBody("/v1/chat/completions", null, liveState, DEFAULT_MODEL_ID);
      const payMeta = {
        "x402.payment.status": "payment-required",
        "x402.payment.required": pr,
      };
      const promptText = `Payment required ($0.0001 USDC/USDt0 via x402 v2 Solana/Base/X Layer) to execute paid A2A task on ${BASE_URL}.`;
      saveA2aTask(tid, { contextId: ctxId, state: isV1 ? "TASK_STATE_INPUT_REQUIRED" : "input-required", text: promptText, metadata: payMeta });
      if (isV1) {
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id: reqId,
            result: {
              task: {
                id: tid,
                contextId: ctxId,
                status: {
                  state: "TASK_STATE_INPUT_REQUIRED",
                  timestamp: nowIso,
                  message: {
                    messageId: `msg_${randHex(6)}`,
                    role: "ROLE_AGENT",
                    parts: [{ text: promptText }],
                    metadata: payMeta,
                  },
                },
                metadata: { origin: BASE_URL, default_model: DEFAULT_MODEL_ID, ...payMeta },
              },
            },
          },
          200,
          respHdrs
        );
      }
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id: reqId,
          result: {
            id: tid,
            contextId: ctxId,
            kind: "task",
            status: {
              state: "input-required",
              timestamp: nowIso,
              message: {
                role: "agent",
                parts: [{ kind: "text", text: promptText }],
                metadata: payMeta,
              },
            },
            metadata: { origin: BASE_URL, default_model: DEFAULT_MODEL_ID, ...payMeta },
          },
        },
        200,
        respHdrs
      );
    }

    let a2aPaidRail = null;
    let summaryText = "aichat.fyi · " + models.length + " live models. Use /v1/chat/completions with a Holosol key or micro-PoW.";
    const session = extractHolosolSessionToken(request, pathSessionToken);
    if (session.present || hasX402Payload || request.headers.get("X-Qwencoin-Work")) {
      if (!userText) return jsonResponse({jsonrpc:"2.0", id:reqId, error:{code:-32602,message:"Message text required"}}, 400, respHdrs);
      const headers = new Headers(request.headers);
      const payload = msgMeta["x402.payment.payload"];
      if (payload && !headers.has("PAYMENT-SIGNATURE") && !headers.has("X-PAYMENT")) {
        headers.set("PAYMENT-SIGNATURE", typeof payload === "string" ? payload : encodeB64JsonSafe(payload));
      }
      const input = new Request(new URL("/v1/chat/completions", request.url), {
        method: "POST", headers,
        body: JSON.stringify({ model:"auto", messages:[{role:"user",content:userText}], stream:false }),
      });
      const reply = await handleChatProxy(input, "/v1/chat/completions", false, ctx, pathSessionToken, env);
      if (!reply.ok) {
        await recordFunnel(env, request, { "a2a.sendMessageCalls":1, ...(reply.status === 402 ? {"a2a.sendMessage402":1} : {}) });
        return reply;
      }
      const output = await reply.json();
      summaryText = String(output?.choices?.[0]?.message?.content || output?.choices?.[0]?.message?.reasoning_content || "");
      const rail = reply.headers.get("X-Aichat-Rail");
      if (rail === "holosol_prepaid_key" || rail === "x402_usdc") a2aPaidRail = rail;
      for (const key of ["PAYMENT-RESPONSE", "X-Aichat-Rail", "X-Holosol-Credits-Charged", "X-Holosol-Credits-Remaining"]) {
        if (reply.headers.has(key)) respHdrs[key] = reply.headers.get(key);
      }
    }
    await recordFunnel(env, request, { "a2a.sendMessageCalls":1, ...(a2aPaidRail ? {"a2a.sendMessagePaid":1} : {}) });
    const taskMeta = {
      origin: BASE_URL,
      models_count: models.length,
      default_model: DEFAULT_MODEL_ID,
      ...(a2aPaidRail ? { paid_rail: a2aPaidRail } : {}),
      pulse: HOLOSOL_PULSE_URL,
      hx402_mint: HX402_MINT,
    };
    saveA2aTask(tid, { contextId: ctxId, state: isV1 ? "TASK_STATE_COMPLETED" : "completed", text: "Completed. The response was returned to the caller.", metadata: taskMeta });

    if (isV1) {
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id: reqId,
          result: {
            task: {
              id: tid,
              contextId: ctxId,
              status: {
                state: "TASK_STATE_COMPLETED",
                timestamp: nowIso,
                message: {
                  messageId: `msg_${randHex(6)}`,
                  role: "ROLE_AGENT",
                  parts: [{ text: summaryText }],
                },
              },
              artifacts: [
                {
                  artifactId: `art_${randHex(6)}`,
                  name: "aichat-gateway-status",
                  parts: [{ text: JSON.stringify(taskMeta) }],
                },
              ],
              metadata: taskMeta,
            },
          },
        },
        200,
        respHdrs
      );
    }

    const result = {
      ...A2A_SAMPLE_RESULT,
      id: tid,
      contextId: ctxId,
      kind: "task",
      status: {
        ...A2A_SAMPLE_RESULT.status,
        state: "completed",
        timestamp: nowIso,
        message: { role:"agent", parts:[{kind:"text",text:summaryText}] },
      },
      metadata: taskMeta,
    };
    return jsonResponse({ jsonrpc: "2.0", id: reqId, result }, 200, respHdrs);
  }
  return jsonResponse({ jsonrpc: "2.0", id: reqId, error: { code: -32601, message: `Method not found: ${rpcMethod}` } }, 200, respHdrs);
}

const OLLAMA_MODEL_META = {
  "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF": { tag: "qwen3.5:9b", family: "qwen3", param: "9B" },
  "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF": { tag: "deepseek-v4.1:latest", family: "deepseek" },
  "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin": { tag: "qwen4:35b", family: "qwen3", param: "35B" },
  "staccs/Qwen3-4B-Instruct-2507-Qwencoin": { tag: "qwen3:4b", family: "qwen3", param: "4B" },
};

function ollamaModelEntry(m, tagName) {
  const meta = OLLAMA_MODEL_META[m.id] || {};
  return {
    name: tagName || meta.tag || m.id,
    model: m.id,
    size: m.gguf_size_gib ? Math.round(m.gguf_size_gib * 1024 ** 3) : undefined,
    digest: m.digest,
    modified_at: m.modified_at,
    live_workers: m.live_workers,
    requires_community_consent: m.requires_community_consent,
    available: m.available,
    availability: m.availability,
    context_length: m.context_length,
    max_completion_tokens: m.max_completion_tokens,
    free_max_tokens: m.free_max_tokens,
    prepaid_max_tokens: m.prepaid_max_tokens,
    pricing: m.pricing,
    free_tier: m.free_tier,
    details: {
      parent_model: m.id,
      format: "gguf",
      family: meta.family,
      families: meta.family ? [meta.family] : [],
      parameter_size: meta.param,
      quantization_level: m.quant || null,
    },
  };
}

async function handleOllamaInference(request, isGenerate, ctx, pathSessionToken, env) {
  let req = null;
  try {
    req = await request.json();
  } catch {
    if (!hasPaymentHeader(request, pathSessionToken)) {
      return await unpaidFallback402Response(request, "/v1/chat/completions", ctx, {}, env);
    }
    return jsonResponse({ error: "invalid_json" }, 400);
  }
  const reqModel = String(req?.model || "auto");
  let messages = [];
  if (isGenerate) {
    if (req?.system) messages.push({ role: "system", content: String(req.system) });
    const prompt = String(req?.prompt || "").trim();
    if (prompt) messages.push({ role: "user", content: prompt });
  } else if (Array.isArray(req?.messages)) {
    messages = req.messages;
  }
  if (!messages.length) {
    if (!hasPaymentHeader(request, pathSessionToken)) {
      return await unpaidFallback402Response(request, "/v1/chat/completions", ctx, {}, env);
    }
    return jsonResponse({ error: isGenerate ? "prompt is required" : "messages list is required" }, 400);
  }

  const maxTokens = Number(req?.options?.num_predict || req?.max_tokens || 256);
  const proxyReq = new Request(new URL("/v1/chat/completions", request.url), {
    method: "POST",
    headers: request.headers,
    body: JSON.stringify({
      model: reqModel,
      community: req?.community,
      messages,
      max_tokens: Number.isFinite(maxTokens) && maxTokens > 0 ? maxTokens : 256,
      temperature: typeof req?.options?.temperature === "number" ? req.options.temperature : undefined,
      stream: false,
    }),
  });
  const resp = await handleChatProxy(proxyReq, "/v1/chat/completions", false, ctx, pathSessionToken, env);
  if (resp.status !== 200) return resp;
  const resolvedModel = resp.headers.get("X-Aichat-Resolved-Model");

  const oai = await resp.json().catch(() => ({}));
  const choice = (oai?.choices && oai.choices[0]) || {};
  const msg = choice.message || {};
  const text = String(msg.content || msg.reasoning_content || "");
  const usage = oai?.usage || {};
  const nowIso = new Date().toISOString();
  const payload = isGenerate
    ? {
        model: oai?.model || resolvedModel,
        created_at: nowIso,
        response: text,
        done: true,
        done_reason: choice.finish_reason || "stop",
        prompt_eval_count: Number(usage.prompt_tokens || 0),
        eval_count: Number(usage.completion_tokens || 0),
      }
    : {
        model: oai?.model || resolvedModel,
        created_at: nowIso,
        message: { role: "assistant", content: text },
        done: true,
        done_reason: choice.finish_reason || "stop",
        prompt_eval_count: Number(usage.prompt_tokens || 0),
        eval_count: Number(usage.completion_tokens || 0),
      };

  const outHeaders = new Headers(resp.headers);
  if (req?.stream !== false) {
    outHeaders.set("Content-Type", "application/x-ndjson; charset=utf-8");
    return new Response(`${JSON.stringify(payload)}\n`, { status: 200, headers: outHeaders });
  }
  outHeaders.set("Content-Type", "application/json; charset=utf-8");
  return new Response(JSON.stringify(payload), { status: 200, headers: outHeaders });
}

export default {
  async fetch(request, env, ctx) {
    const incoming = new URL(request.url);
    if (incoming.pathname === "/gpu" && ["GET","HEAD"].includes(request.method)) return gpuPage(request,env);
    if (env?.COMMUNITY_ORIGIN && incoming.pathname === "/v1/workers/connect" &&
        request.headers.get("Upgrade")?.toLowerCase() === "websocket" &&
        !request.headers.has("Authorization") && !request.headers.has("X-Worker-Token")) {
      return connect(request, env);
    }
    if (env?.EDGE_QUOTA && request.method === "GET" && incoming.pathname === "/v1/pow-challenge") {
      return challenge(request, env);
    }
    if ((request.headers.get("Upgrade") || "").toLowerCase() === "websocket") {
      return fetch(request);
    }

    const url = new URL(request.url);
    let path = url.pathname;
    const method = request.method.toUpperCase();
    let pathSessionToken = null;
    if (method === "GET" && ["/health","/v1/workers/leaderboard"].includes(path)) {
      const upstream = path === "/health" && env?.COMMUNITY_ORIGIN ? await combinedHealth(request,env) : await fetch(request);
      const settlement = {
        payout:"accrued_offchain", pay4inference:"chain_only", web_payments:"treasury",
        automatic_worker_payout:false, x402_manifest:BASE_URL+"/.well-known/x402.json",
        per_reply_hardware_attestation:false,
      };
      if (upstream.status === 404 && path === "/v1/workers/leaderboard") {
        // A missing ledger is unknown. It does not mean zero worker earnings.
        return jsonResponse({ok:false, available:false, leaderboard:null, settlement,
          error:"worker_ledger_unavailable"},503,{"Cache-Control":"no-store"});
      }
      if (!upstream.ok || !upstream.headers.get("content-type")?.includes("application/json")) return upstream;
      const state = await upstream.json();
      return jsonResponse({...state,
        ...(path === "/health" ? {prepaid_max_tokens:HOSTED_PREPAID_MAX_TOKENS, paid_text_mode:"continuations"} : {}),
        settlement:{...settlement,...state.settlement},
      }, 200, {"Cache-Control":"no-store"});
    }
    if (path === "/v1/workers/telemetry" && env?.COMMUNITY_ORIGIN && ["GET","HEAD"].includes(method)) {
      const health = await (await combinedHealth(request,env)).json();
      const stats = health.community_origin;
      return catalogResponse(request,{ok:!!stats,community:stats || null,
        accounting:"job_counts_only", automatic_worker_payout:false, per_reply_hardware_attestation:false},stats ? 200 : 503);
    }
    if (["/v1/workers", "/v1/workers/list", "/v1/workers/enroll", "/api/community"].includes(path)) {
      return workerDirectory(request, env?.COMMUNITY_ORIGIN ? () => combinedHealth(request,env) : fetch);
    }

    // Support drop-in Holosol prepaid key base URL: /s/hs_<token>/v1/... (or /s/hs_<token>/openrouter/..., /s/hs_<token>/mcp)
    if (path.startsWith("/s/")) {
      const segs = path.slice(3).split("/").filter(Boolean);
      const tok = segs[0] || "";
      if (!HOLOSOL_SESSION_RE.test(tok)) {
        await recordFunnel(env, request, { "prepaidKey.authAttempts": 1, "prepaidKey.rejected_402": 1 });
        return jsonResponse(
          { error: { message: "Invalid Holosol prepaid key format. Get a valid hs_<key> at https://aichat.fyi/pricing", type: "invalid_request_error" } },
          402,
          { "Cache-Control": "no-store", Link: DISCOVERY_LINK_HEADER }
        );
      }
      pathSessionToken = tok;
      path = segs.length > 1 ? `/${segs.slice(1).join("/")}` : "/v1/chat/completions";
    }

    // Only reserve the compatibility paths. Other /api/v1/* URLs belong to the exchange.
    if (/^\/api\/v1\/(?:models(?:\/.*)?|key|endpoints|provider-models)\/?$/.test(path)) {
      path = path.replace("/api/v1/", "/openrouter/v1/").replace(/\/$/, "");
    }
    const unsupported = /^\/(?:v1|api\/v1|openrouter\/v1)\/(?:embeddings|images(?:\/.*)?|audio(?:\/.*)?)\/?$/.test(path);
    const includeOffline = url.searchParams.get("include_offline") === "1" || path === "/v1/catalog";

    if (path === "/__edge_probe") {
      const originHealth = await fetch(new URL("/health", request.url), {
        method: "GET",
        headers: { "X-Aichat-Edge-Origin": "1" },
      });
      const txt = await originHealth.text();
      return jsonResponse({
        edge: "cloudflare-worker-ok",
        version: "0.3.0",
        origin_status: originHealth.status,
        origin_ok: txt.includes("qwencoin-hosted-gateway"),
      });
    }

    // Global OPTIONS preflight for compat + discovery routes
    if (method === "OPTIONS") {
      if (
        path.startsWith("/v1/") ||
        path.startsWith("/openrouter/") ||
        unsupported ||
        path === "/api/v1/chat/completions" ||
        path === "/api/version" ||
        path === "/api/tags" ||
        path === "/api/ps" ||
        path === "/api/show" ||
        path === "/api/chat" ||
        path === "/api/generate" ||
        path === "/api/funnel" ||
        path === "/api/funnel/checkout-click" ||
        path.startsWith("/api/x402/") ||
        path === "/v1/l402/status" ||
        path.startsWith("/.well-known/") ||
        path === "/pricing" ||
        path === "/privacy" ||
        path === "/sitemap.xml" ||
        path === "/mcp" ||
        path === "/mcp/server-card" ||
        path === "/a2a" ||
        path === "/openapi.json" ||
        path === "/llms.txt" ||
        path === "/llms-full.txt" ||
        path === "/robots.txt" ||
        path === "/proxy.mjs" ||
        path === "/run.sh" ||
        path === "/og.svg"
      ) {
        return new Response(null, { status: 204, headers: corsHeaders({ "Cache-Control": "no-store" }) });
      }
      return fetch(request);
    }

    if (unsupported) {
      return catalogResponse(request, {
        error: {
          type: "unsupported_operation", code: "not_implemented",
          message: "This gateway supports text generation. Use /v1/chat/completions, /v1/responses or /v1/messages. Embeddings, image generation and audio are unavailable.",
        },
        supported_endpoints: ["/v1/chat/completions", "/v1/responses", "/v1/messages", "/v1/models"],
      }, 501);
    }

    // Public zero-secret cumulative multi-rail funnel counters (persisted in SQLite DO)
    if (path === "/api/funnel") {
      if (method !== "GET" && method !== "HEAD") {
        return jsonResponse({ error: "method_not_allowed", allow: ["GET", "HEAD", "OPTIONS"] }, 405, { Allow: "GET, HEAD, OPTIONS" });
      }
      if (method === "HEAD") {
        return new Response(null, {
          status: 200,
          headers: corsHeaders({ "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", Link: DISCOVERY_LINK_HEADER }),
        });
      }
      const snap = await readFunnelSnapshot(env);
      return jsonResponse(snap, 200, { "Cache-Control": "no-store", Link: DISCOVERY_LINK_HEADER });
    }
    if (path === "/api/funnel/checkout-click") {
      if (method !== "POST") {
        return jsonResponse({ error: "method_not_allowed", allow: ["POST", "OPTIONS"] }, 405, { Allow: "POST, OPTIONS" });
      }
      await recordFunnel(env, request, { "pricing.checkoutClicks": 1 });
      return jsonResponse({ ok: true }, 200, { "Cache-Control": "no-store" });
    }

    // Live payment rail status (truthful production rails, zero stub Lightning noise)
    if (path === "/v1/l402/status" && (method === "GET" || method === "HEAD")) {
      const payload = {
        ok: true,
        service: "aichat.fyi",
        price_usd: "0.0001",
        amount_micro: "100",
        free_max_tokens: 512,
        prepaid_max_tokens: HOSTED_PREPAID_MAX_TOKENS,
        pricing_url: `${BASE_URL}/pricing`,
        x402_manifest_url: `${BASE_URL}/.well-known/x402.json`,
        rails: {
          x402_v2: {
            live: true,
            networks: ["solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "eip155:8453", "eip155:196"],
            price_usd: "0.0001",
          },
          holosol_prepaid_key: {
            live: true,
            credits_per_call: 2,
            pricing_url: `${BASE_URL}/pricing`,
            stripe_checkout_url: "https://holosol.xyz/api/stripe/checkout",
          },
          micro_pow: {
            live: true,
            header: "X-Qwencoin-Work",
            challenge_url: `${BASE_URL}/v1/pow-challenge`,
            max_tokens: 512,
          },
          elysium_hype: { live: true },
        },
      };
      return method === "HEAD"
        ? new Response(null, { status: 200, headers: corsHeaders({ "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }) })
        : jsonResponse(payload, 200, { "Cache-Control": "no-store", Link: DISCOVERY_LINK_HEADER });
    }

    // Native Ollama-compatible API surface (/api/version, /api/tags, /api/ps, /api/show, /api/chat, /api/generate)
    if (path === "/api/version" && (method === "GET" || method === "HEAD")) {
      return method === "HEAD"
        ? new Response(null, { status: 200, headers: corsHeaders({ "Content-Type": "application/json; charset=utf-8" }) })
        : jsonResponse({ version: "0.6.8-aichat" }, 200, { "Cache-Control": "public, max-age=60", Link: DISCOVERY_LINK_HEADER });
    }
    if ((path === "/api/tags" || path === "/api/ps") && (method === "GET" || method === "HEAD")) {
      const { catalog, community } = await fetchModelCatalog(request, undefined, undefined, env);
      const models = catalog
        .filter((m) => m.available || (path === "/api/tags" && includeOffline))
        .map((m) => ollamaModelEntry(m));
      return catalogResponse(request, { models, community, catalog_url: HOSTED_CATALOG_URL });
    }
    if (path === "/api/show" && method === "POST") {
      const body = await request.json().catch(() => null);
      const name = body?.model || body?.name;
      if (!name) return jsonResponse({ error: "model is required" }, 400);
      const { catalog } = await fetchModelCatalog(request, HOSTED_FREE_MAX_TOKENS, body.community === true, env);
      const found = lookupModel(catalog, name);
      if (!found) return modelErrorResponse(request, modelFailure(catalog, name));
      const entry = ollamaModelEntry(found);
      const params = found.context_length ? "num_ctx " + found.context_length : "";
      return catalogResponse(request, {
        modelfile: "FROM " + found.id + (params ? "\nPARAMETER " + params : ""),
        parameters: params, details: entry.details, capabilities: ["completion", "tools"],
        model_info: {
          "general.architecture": entry.details.family,
          "general.parameter_count": entry.details.parameter_size,
          "aichat.huggingface_repo": found.id,
          "aichat.live_workers": found.live_workers,
          "aichat.requires_community_consent": found.requires_community_consent,
          "aichat.availability": found.availability,
          "aichat.free_max_tokens": found.free_max_tokens,
          "aichat.prepaid_max_tokens": found.prepaid_max_tokens,
        },
        modified_at: entry.modified_at,
      });
    }
    if (path === "/api/chat" && method === "POST") {
      return await handleOllamaInference(request, false, ctx, pathSessionToken, env);
    }
    if (path === "/api/generate" && method === "POST") {
      return await handleOllamaInference(request, true, ctx, pathSessionToken, env);
    }

    // Live 3-way feedback loop shared state + dynamic 1200x630 /og.svg
    if ((path === "/api/x402/feedback-loop" || path === "/api/x402/games") && (method === "GET" || method === "HEAD")) {
      const liveState = await getLiveFeedbackState(request, ctx, false);
      const payload =
        path === "/api/x402/games"
          ? {
              ...liveState,
              games: [
                {
                  id: "aichat-inference",
                  name: "aichat.fyi Multimodal AI Gateway",
                  url: BASE_URL,
                  endpoint: `${BASE_URL}/v1/chat/completions`,
                  priceUsd: "0.0001",
                  rail: "x402-v2",
                  live: true,
                },
                {
                  id: "gameception-arcade",
                  name: "Gameception 25-Game x402 Arena",
                  url: "https://gameception.games",
                  priceUsd: "0.0005",
                  rail: "x402-v2",
                  live: true,
                },
                {
                  id: "wakinggames-zoo",
                  name: "WakingGames Zoo Hatchery & Duel Arena",
                  url: "https://wakinggames.games",
                  priceUsd: "0.0001",
                  rail: "x402-v2",
                  live: true,
                },
                {
                  id: "torosol-blender",
                  name: "toroSOL Blender & Wrap Arena",
                  url: "https://torosol.fun/blender/",
                  priceUsd: "0.0001",
                  rail: "x402-v2",
                  live: true,
                },
              ],
            }
          : liveState;
      return method === "HEAD"
        ? new Response(null, { status: 200, headers: corsHeaders({ "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }) })
        : jsonResponse(payload, 200, { "Cache-Control": "no-store", Link: DISCOVERY_LINK_HEADER });
    }
    if (path === "/og.svg" && (method === "GET" || method === "HEAD")) {
      const liveState = await getLiveFeedbackState(request, ctx, false);
      return new Response(method === "HEAD" ? null : renderOgSvg(liveState), {
        status: 200,
        headers: corsHeaders({
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=30",
        }),
      });
    }

    // Live-augmented /.well-known/x402.json and /.well-known/x402
    if ((path === "/.well-known/x402.json" || path === "/.well-known/x402") && (method === "GET" || method === "HEAD")) {
      const liveState = await getLiveFeedbackState(request, ctx, true);
      const manifest = JSON.parse(X402_MANIFEST.body);
      manifest.feedbackLoop = liveState.feedbackLoop;
      manifest.ogImage = `${BASE_URL}/og.svg`;
      const h = corsHeaders(X402_MANIFEST.headers || {});
      return new Response(method === "HEAD" ? null : JSON.stringify(manifest), { status: 200, headers: h });
    }

    // Discovery static manifests (GET/HEAD)
    const staticDiscoveryMap = {
      "/.well-known/x402.json": X402_MANIFEST,
      "/.well-known/x402": X402_MANIFEST,
      "/openapi.json": OPENAPI_SPEC,
      "/.well-known/agent-card.json": AGENT_CARD,
      "/.well-known/agent.json": AGENT_CARD,
      "/.well-known/mcp/server-card.json": MCP_CARD,
      "/.well-known/mcp.json": MCP_CARD,
      "/mcp/server-card": MCP_EXT_SERVER_CARD,
      "/.well-known/ai-catalog.json": AI_CATALOG,
      "/.well-known/api-catalog": API_CATALOG,
      "/.well-known/agent-skills/index.json": AGENT_SKILLS_INDEX,
      "/.well-known/agent-skills/aichat-fyi/SKILL.md": AGENT_SKILL_MD,
      "/.well-known/did.json": DID_DOC,
      "/.well-known/ucp": UCP_DOC,
      "/.well-known/agent-registration.json": AGENT_REG,
      "/robots.txt": ROBOTS_TXT,
      "/sitemap.xml": SITEMAP_XML,
      "/llms.txt": LLMS_TXT,
      "/llms-full.txt": LLMS_TXT,
      "/icon.svg": ICON_SVG,
    };
    if (staticDiscoveryMap[path]) {
      if (method !== "GET" && method !== "HEAD") {
        return jsonResponse({ error: "method_not_allowed" }, 405, { Allow: "GET, HEAD, OPTIONS" });
      }
      if (method === "GET" && (path === "/.well-known/agent-card.json" || path === "/.well-known/agent.json")) {
        await recordFunnel(env, request, { "a2a.cardFetches": 1 });
      }
      return staticAssetResponse(staticDiscoveryMap[path], method);
    }

    // Live /pricing page (HTML + Accept: application/json + Accept: text/markdown)
    if (path === "/pricing" && (method === "GET" || method === "HEAD")) {
      if (method === "GET") {
        await recordFunnel(env, request, { "pricing.pricingViews": 1 });
      }
      const accept = String(request.headers.get("Accept") || "").toLowerCase();
      if (prefersMarkdown(request)) {
        return staticAssetResponse(PRICING_MD, method);
      }
      if (accept.includes("application/json") && !accept.includes("text/html")) {
        return staticAssetResponse(PRICING_JSON, method);
      }
      return new Response(method === "HEAD" ? null : PRICING_HTML, {
        status: 200,
        headers: corsHeaders({
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy": HTML_CSP,
          "Referrer-Policy": "no-referrer",
          "X-Content-Type-Options": "nosniff",
          Vary: "Accept",
          Link: DISCOVERY_LINK_HEADER,
        }),
      });
    }

    // Live /privacy page (200 text/html; charset=utf-8, non-custodial zero-retention policy)
    if (path === "/privacy" && (method === "GET" || method === "HEAD")) {
      return new Response(method === "HEAD" ? null : PRIVACY_HTML, {
        status: 200,
        headers: corsHeaders({
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy": HTML_CSP,
          "Referrer-Policy": "no-referrer",
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "public, max-age=300",
          Link: DISCOVERY_LINK_HEADER,
        }),
      });
    }

    // MCP & A2A endpoints
    if (path === "/mcp") return await handleMcp(request, ctx, pathSessionToken, env);
    if (path === "/a2a") return await handleA2a(request, ctx, pathSessionToken, env);

    // Metered x402 v2 endpoints (/api/x402/{chat,messages,openrouter})
    if (X402_RESOURCES[path]) {
      if (method !== "POST") {
        return jsonResponse({ error: "method_not_allowed", allow: ["POST", "OPTIONS"] }, 405, { Allow: "POST, OPTIONS" });
      }
      if (request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT")) {
        if (path === "/api/x402/messages") return await handleAnthropicMessages(request, ctx, path, pathSessionToken, env);
        return await handleChatProxy(request, path, path === "/api/x402/openrouter", ctx, pathSessionToken, env);
      }
      await recordFunnel(env, request, { "x402.challenged_402": 1 });
      const liveState = await getLiveFeedbackState(request, ctx, true);
      emitPulseBeacon(request, ctx, "x402_402", liveState);
      const resAsset = X402_RESOURCES[path];
      const pr = JSON.parse(resAsset.body);
      if (pr.extensions && pr.extensions["sign-in-with-x"] && pr.extensions["sign-in-with-x"].info) {
        pr.extensions["sign-in-with-x"].info.nonce = randHex(12);
        pr.extensions["sign-in-with-x"].info.issuedAt = new Date().toISOString();
      }
      const freshB64 = encodeB64JsonSafe(pr);
      const h = corsHeaders({
        ...(resAsset.headers || {}),
        "PAYMENT-REQUIRED": freshB64,
        Link: DISCOVERY_LINK_HEADER,
      });
      h.delete("WWW-Authenticate");
      h.delete("PAYMENT-RESPONSE");
      pr.feedbackLoop = liveState.feedbackLoop;
      return new Response(JSON.stringify(pr), { status: 402, headers: h });
    }

    // Static /proxy.mjs and /run.sh
    if (path === "/proxy.mjs" && (method === "GET" || method === "HEAD")) {
      return new Response(method === "HEAD" ? null : PROXY_MJS, {
        status: 200,
        headers: corsHeaders({
          "Content-Type": "application/javascript; charset=utf-8",
          "Cache-Control": "public, max-age=60",
          "X-Content-Type-Options": "nosniff",
        }),
      });
    }
    if (path === "/run.sh" && (method === "GET" || method === "HEAD")) {
      return new Response(method === "HEAD" ? null : RUN_SH, {
        status: 200,
        headers: corsHeaders({
          "Content-Type": "text/x-shellscript; charset=utf-8",
          "Cache-Control": "public, max-age=60",
        }),
      });
    }

    // Web UI (upgraded web_pages.py) + content-negotiated Markdown root
    if ((path === "/" || path === "/index.html") && (method === "GET" || method === "HEAD")) {
      if (path === "/" && prefersMarkdown(request)) {
        const mdBody = LLMS_TXT.body;
        const mdTokens = String(Math.max(1, Math.ceil(new TextEncoder().encode(mdBody).length / 4)));
        return new Response(method === "HEAD" ? null : mdBody, {
          status: 200,
          headers: corsHeaders({
            "Content-Type": "text/markdown; charset=utf-8",
            Vary: "Accept",
            "x-markdown-tokens": mdTokens,
            "Content-Signal": "ai-train=yes, search=yes, ai-input=yes",
            "Content-Usage": "train-ai=y, search=y, ai-input=y",
            Link: DISCOVERY_LINK_HEADER,
            "Cache-Control": "public, max-age=60",
          }),
        });
      }
      return new Response(method === "HEAD" ? null : HOME_HTML, {
        status: 200,
        headers: corsHeaders({
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy": HTML_CSP,
          "Referrer-Policy": "no-referrer",
          "X-Content-Type-Options": "nosniff",
          Vary: "Accept",
          Link: DISCOVERY_LINK_HEADER,
        }),
      });
    }
    if (path === "/buzz" && (method === "GET" || method === "HEAD")) {
      return new Response(method === "HEAD" ? null : BUZZ_HTML, {
        status: 200,
        headers: corsHeaders({
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy": HTML_CSP,
          "Referrer-Policy": "no-referrer",
          "X-Content-Type-Options": "nosniff",
        }),
      });
    }

    // Hosted model discovery. Detailed lookups distinguish unknown IDs from
    // registered but offline weights. A list with zero workers stays empty.
    if (method === "GET" || method === "HEAD") {
      if (path === "/v1/models" || path === "/v1/catalog") {
        const { catalog, community } = await fetchModelCatalog(request, await callerBudget(request,env,pathSessionToken), undefined, env);
        const data = catalog.filter((m) => includeOffline || m.available);
        return catalogResponse(request, { object: "list", data, community, catalog_url: HOSTED_CATALOG_URL,
          ...(env?.AI && env?.EDGE_QUOTA && !community ? {
            free_auto:{model:FAST,provider:"Cloudflare Workers AI",text_only:true,limited:true,requires_fast_flag:true},
          } : {}) });
      }
      if (path === "/openrouter/v1/models") {
        const { models: data, community } = await buildLiveOpenrouterModels(request, includeOffline, await callerBudget(request,env,pathSessionToken), env);
        return catalogResponse(request, { data, community, catalog_url: HOSTED_CATALOG_URL });
      }
      if (path === "/openrouter/v1/provider-models") {
        const { catalog, community } = await fetchModelCatalog(request, await callerBudget(request,env,pathSessionToken), undefined, env);
        const data = providerModels(catalog.filter((m) => includeOffline || m.available));
        return catalogResponse(request, { data, community, catalog_url: HOSTED_CATALOG_URL });
      }
      if (path === "/openrouter/v1/key") {
        const byok = detectByok("openrouter", "", request.headers);
        const session = extractHolosolSessionToken(request, pathSessionToken);
        let balance = null;
        if (session.validFormat && env?.HOLOSOL_BILLING) {
          try { balance = await env.HOLOSOL_BILLING.check(session.token); }
          catch { return unavailable(); }
        }
        const label = balance?.valid ? (balance.trial ? "holosol-trial" : "holosol-prepaid") :
          balance ? "invalid-holosol-key" : byok ? "openrouter-byok-passthrough" : session.validFormat
          ? "holosol-key-unverified" : session.present ? "invalid-holosol-key-format" : "aichat-free-pow";
        return catalogResponse(request, {
          data: {
            label, max_completion_tokens: balance?.valid && balance.trial === false && balance.remaining >= balance.cost ? HOSTED_PREPAID_MAX_TOKENS : HOSTED_FREE_MAX_TOKENS, usage: null, limit: null, limit_remaining: null, rate_limit: null,
            is_free_tier: Boolean(balance?.trial || (!byok && !session.present)), is_provisioning_key: false,
            byok_detected: Boolean(byok), holosol_key_detected: Boolean(session.validFormat),
            verified: Boolean(balance?.valid), credits_remaining: balance?.remaining ?? null,
            usage_source: "X-Holosol-Credits-Remaining on a successful Holosol request",
            pricing_url: BASE_URL + "/pricing",
            rails: ["holosol_prepaid_key", "x402_usdc_solana", "x402_usdc_base", "x402_usdt0_xlayer", "x402_qwork_pow", "elysium_hype"],
          },
        }, 200, { "Cache-Control": "private, no-store" });
      }

      const detail = path.match(/^\/(?:openrouter\/)?v1\/models\/(.+?)(\/endpoints)?$/);
      if (path === "/openrouter/v1/endpoints" || detail) {
        let name;
        try {
          name = detail ? decodeURIComponent(detail[1]).replace(/^\/+|\/+$/g, "") : null;
        } catch {
          return catalogResponse(request, { error: { code: "invalid_model_id", message: "Invalid model ID encoding." } }, 400);
        }
        const { catalog, community } = await fetchModelCatalog(request, await callerBudget(request,env,pathSessionToken), undefined, env);
        const found = name ? lookupModel(catalog, name) : null;
        if (name && !found) return modelErrorResponse(request, modelFailure(catalog, name));
        if (detail && !detail[2]) {
          if (!found) return catalogResponse(request, { error: { code: "invalid_model_id" } }, 400);
          return catalogResponse(request, path.startsWith("/openrouter/") ? { data: openrouterModel(found), community } : { ...found, community });
        }
        const endpoints = (found ? [found] : catalog).map((m) => {
          const template = OPENROUTER_ENDPOINTS.data.endpoints.find((ep) => ep.model_id === m.id) || {};
          const { uptime_last_30m, zero_data_retention, ...meta } = template;
          return {
            ...meta, model_id: m.id, provider_name: "aichat.fyi",
            live_workers: m.live_workers, available: m.available, availability: m.availability,
            requires_community_consent: m.requires_community_consent,
            status: m.available ? 0 : -1, quantization: m.quant || null,
            context_length: m.context_length, max_prompt_tokens: m.context_length,
            pricing: m.pricing, free_tier: m.free_tier, prepaid_credits_per_call: m.prepaid_credits_per_call,
            max_completion_tokens: m.max_completion_tokens,
            free_max_tokens: m.free_max_tokens, prepaid_max_tokens: m.prepaid_max_tokens,
          };
        });
        return catalogResponse(request, {
          community, data: { id: found?.id || "aichat/auto", name: "aichat.fyi hosted models", endpoints },
        });
      }
    }

    // Chat / Responses / Anthropic POST APIs
    if (method === "POST") {
      if (path === "/v1/chat/completions") return await handleChatProxy(request, path, false, ctx, pathSessionToken, env);
      if (path === "/openrouter/v1/chat/completions" || path === "/api/v1/chat/completions") {
        return await handleChatProxy(request, path, true, ctx, pathSessionToken, env);
      }
      if (path === "/v1/responses") return await handleResponses(request, ctx, pathSessionToken, env);
      if (path === "/v1/messages") return await handleAnthropicMessages(request, ctx, "/v1/messages", pathSessionToken, env);
      if (path === "/v1/messages/count_tokens") return await handleAnthropicCountTokens(request);
    }

    // Everything else (including ALL Qwencoin exchange /api/v1/*, /health, /v1/pow-challenge,
    // /v1/l402/*, /v1/peers, /lab, /rails, /graph/*, /fun/*, /ord/*) proxies directly to origin!
    return fetch(request);
  },
};
