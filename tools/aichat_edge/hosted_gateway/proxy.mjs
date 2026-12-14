#!/usr/bin/env node
/**
 * aichat.fyi Universal Zero-Dependency Desktop AI API Proxy (Node 18+ ESM)
 *
 * One-line launch (macOS / Linux / Windows):
 *   curl -fsSL https://aichat.fyi/proxy.mjs | node --input-type=module -
 *
 * Speaks 4 protocols simultaneously on http://127.0.0.1:4141 (plus optional --ollama-port 11434):
 *   1. OpenAI     (/v1/models, /v1/chat/completions, /v1/responses, SSE, tools, vision)
 *   2. Anthropic  (/v1/messages, /v1/messages/count_tokens, full SSE, system/tools/vision)
 *   3. OpenRouter (/api/v1/models, /api/v1/chat/completions, /openrouter/v1/*, BYOK fallback)
 *   4. Ollama     (/api/tags, /api/chat, /api/generate, /api/show, /api/version, /api/ps)
 *
 * Smart Backend Waterfall:
 *   1. BYOK frontier key (if caller sets real key for a non-local frontier model; never stored)
 *   2. Local llama-server / Ollama auto-detect (127.0.0.1:8080, 8089, 11434) for $0 local weights
 *   3. Hosted https://aichat.fyi with free PoW (512 output tokens) or an explicit prepaid session.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import { pipeline } from "node:stream/promises";
import { pathToFileURL } from "node:url";

export const PROXY_VERSION = "1.1.0";
export const PROXY_SERVICE = "aichat-desktop-proxy";
export const DEFAULT_HOST = "127.0.0.1";
export const DEFAULT_PORT = 4141;
export const DEFAULT_UPSTREAM = "https://aichat.fyi";
export const DEFAULT_LOCAL_PORTS = [8080, 8089, 11434];
export const MAX_BODY_BYTES = 32 * 1024 * 1024;
export const USER_AGENT = `aichat-desktop-proxy/${PROXY_VERSION}`;

export const DEFAULT_CATALOG = [
  {
    id: "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
    short_alias: "staccs/qwen3.5-9b",
    name: "Qwen3.5 9B Ablit Qwencoin (staccs)",
    context_length: 65536,
    gguf_size_gib: 6.29,
    ram_gb: 16,
    quant: "IQ4_NL",
    parameter_size: "9B",
    family: "qwen",
    live_workers: 0,
    description: "Daily-driver 9B Qwencoin model with weight-resident circuits and multimodal input.",
  },
  {
    id: "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
    short_alias: "staccs/qwen3-4b",
    name: "Qwen3 4B Instruct Qwencoin (staccs)",
    context_length: 32768,
    gguf_size_gib: 2.8,
    ram_gb: 8,
    quant: "Q4_K_M",
    parameter_size: "4B",
    family: "qwen",
    live_workers: 0,
    description: "Fast 4B Qwencoin model tuned for 8 to 16 GB laptops.",
  },
  {
    id: "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
    short_alias: "staccs/qwen4-35b",
    name: "Qwen4 35B A3B Qwencoin (staccs)",
    context_length: 65536,
    gguf_size_gib: 22.8,
    ram_gb: 36,
    quant: "UD-Q4_K_XL",
    parameter_size: "35B-A3B",
    family: "qwen",
    live_workers: 0,
    description: "35B active-3B MoE Qwencoin model for 36+ GB unified RAM or discrete GPUs.",
  },
  {
    id: "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF",
    short_alias: "staccs/deepseek-v4.1",
    name: "DeepSeek V4.1 Flash Qwencoin (staccs)",
    context_length: 65536,
    gguf_size_gib: 92.31,
    ram_gb: 128,
    quant: "Q4_K",
    parameter_size: "671B-MoE",
    family: "deepseek",
    live_workers: 0,
    description: "Workstation-class DeepSeek V4.1 Qwencoin model for 128+ GB hosts.",
  },
];

const PLACEHOLDER_KEYS = new Set([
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
]);

const AUTO_ALIASES = new Set([
  "",
  "auto",
  "default",
  "local",
  "aichat",
  "aichat/auto",
  "openrouter/auto",
  "qwencoin/auto",
]);

const SHORT_MODEL_ALIASES = {
  "qwen3.5:9b": DEFAULT_CATALOG[0].id,
  "qwen3:4b": DEFAULT_CATALOG[1].id,
  "qwen4:35b": DEFAULT_CATALOG[2].id,
  "staccs/qwen3.5-9b": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
  "qwen3.5-9b": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
  "staccs/qwen3-4b": "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
  "qwen3-4b": "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
  "staccs/qwen4-35b": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
  "qwen4-35b": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
  "staccs/deepseek-v4.1": "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF",
  "deepseek-v4.1": "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF",
};

// ===========================================================================
// SHA-256 Micro-PoW Solver (matches hosted_gateway/billing.py bit-for-bit)
// ===========================================================================

export function leadingZeroBits(buf) {
  let bits = 0;
  for (let i = 0; i < buf.length; i += 1) {
    const b = buf[i];
    if (b === 0) {
      bits += 8;
    } else {
      bits += Math.clz32(b) - 24;
      break;
    }
  }
  return bits;
}

export function solvePowStamp(challenge, difficultyBits, maxIters = 2_000_000) {
  const started = Date.now();
  const targetBits = Math.max(1, Number(difficultyBits) || 12);
  const prefix = `${challenge}:`;
  for (let nonce = 0; nonce < maxIters; nonce += 1) {
    const dig = crypto.createHash("sha256").update(prefix + nonce).digest();
    if (leadingZeroBits(dig) >= targetBits) {
      return {
        challenge,
        nonce: String(nonce),
        digest: dig.toString("hex"),
        bits: targetBits,
        header: `${challenge}:${nonce}`,
        elapsed_ms: Date.now() - started,
      };
    }
  }
  throw new Error(`Failed to solve ${targetBits}-bit PoW within ${maxIters} iterations`);
}

// ===========================================================================
// Utility Helpers (IDs, MIME sniff, Token estimation, Key classification)
// ===========================================================================

function randHex(bytes = 8) {
  return crypto.randomBytes(bytes).toString("hex");
}

function nowUnix() {
  return Math.floor(Date.now() / 1000);
}

function nowIso() {
  return new Date().toISOString();
}

function detectBase64ImageMime(b64) {
  const s = String(b64 || "").trim();
  if (s.startsWith("data:")) {
    const semi = s.indexOf(";");
    if (semi > 5) return s.slice(5, semi);
  }
  if (s.startsWith("/9j/")) return "image/jpeg";
  if (s.startsWith("iVBORw0KGgo")) return "image/png";
  if (s.startsWith("R0lGOD")) return "image/gif";
  if (s.startsWith("UklGR")) return "image/webp";
  return "image/png";
}

function toDataUri(b64, explicitMime = "") {
  const s = String(b64 || "").trim();
  if (s.startsWith("data:") || s.startsWith("http://") || s.startsWith("https://")) {
    return s;
  }
  const mime = explicitMime || detectBase64ImageMime(s);
  return `data:${mime};base64,${s}`;
}

function estimateTokensFromText(text) {
  if (!text) return 0;
  const bytes = Buffer.byteLength(String(text), "utf8");
  return Math.max(1, Math.ceil(bytes / 4));
}

function estimateTokensForContent(content) {
  if (typeof content === "string") return estimateTokensFromText(content);
  if (!Array.isArray(content)) return content ? estimateTokensFromText(JSON.stringify(content)) : 0;
  let total = 0;
  for (const part of content) {
    if (!part || typeof part !== "object") continue;
    const t = String(part.type || "");
    if (t === "text" || t === "input_text" || t === "output_text") {
      total += estimateTokensFromText(part.text || "");
    } else if (t === "image" || t === "image_url" || t === "input_image") {
      total += 256;
    } else {
      total += estimateTokensFromText(JSON.stringify(part));
    }
  }
  return total;
}

function estimatePromptTokens(messages, tools) {
  let total = 3;
  for (const m of messages || []) {
    total += 4;
    total += estimateTokensForContent(m?.content);
    if (Array.isArray(m?.tool_calls)) {
      total += estimateTokensFromText(JSON.stringify(m.tool_calls));
    }
  }
  if (Array.isArray(tools) && tools.length > 0) {
    total += estimateTokensFromText(JSON.stringify(tools));
  }
  return total;
}

function cleanKey(val) {
  const s = String(val || "").trim();
  if (PLACEHOLDER_KEYS.has(s.toLowerCase())) return "";
  return s;
}

function extractBearer(authHeader) {
  const h = String(authHeader || "").trim();
  if (h.toLowerCase().startsWith("bearer ")) {
    return h.slice(7).trim();
  }
  return "";
}

function isRealOpenRouterKey(k) {
  const s = cleanKey(k);
  return s.startsWith("sk-or-") && s.length >= 16;
}

function isRealAnthropicKey(k) {
  const s = cleanKey(k);
  return s.startsWith("sk-ant-") && s.length >= 16;
}

function isRealOpenAIKey(k) {
  const s = cleanKey(k);
  return (
    s.startsWith("sk-") &&
    !s.startsWith("sk-or-") &&
    !s.startsWith("sk-ant-") &&
    !s.startsWith("sk-aichat") &&
    s.length >= 20
  );
}

function requestError(statusCode, message) {
  return Object.assign(new Error(message), { statusCode });
}

function modelSlug(raw) {
  return String(raw || "").trim().toLowerCase().replace(/:latest$/, "");
}

function prepaidSession(headers) {
  const direct = String(headers["x-holosol-session"] || "").trim();
  const keys = [direct, extractBearer(headers.authorization), headers["x-api-key"]]
    .filter((s) => typeof s === "string" && s.startsWith("hs_"));
  if ((direct && !direct.startsWith("hs_")) || keys.some((s) => !/^hs_[A-Za-z0-9_-]{8,80}$/.test(s)) || new Set(keys).size > 1) {
    throw requestError(400, "Use one valid Holosol session.");
  }
  if (keys.length && [extractBearer(headers.authorization), headers["x-api-key"], headers["x-openrouter-key"]]
    .some((s) => cleanKey(s) && s !== keys[0])) {
    throw requestError(400, "Use either a prepaid session or a provider key.");
  }
  return keys[0] || "";
}

const MEDIA_ROUTES = new Set(["embeddings", "images/generations", "audio/speech", "audio/transcriptions", "audio/translations"]);

function isFrontierModelName(model, localModels = []) {
  const raw = String(model || "").trim();
  const low = raw.toLowerCase().replace(/:latest$/, "");
  if (AUTO_ALIASES.has(low)) return false;
  if (low.startsWith("staccs/")) return false;
  if (Object.hasOwn(SHORT_MODEL_ALIASES, low)) return false;
  for (const lm of localModels) {
    const lml = String(lm || "").toLowerCase();
    if (lml === low || lml.replace(/:latest$/, "") === low) return false;
  }
  return (
    low.startsWith("claude") ||
    low.startsWith("anthropic/") ||
    low.startsWith("gpt-") ||
    low.startsWith("chatgpt-") ||
    low.startsWith("o1") ||
    low.startsWith("o3") ||
    low.startsWith("o4") ||
    low.startsWith("openai/") ||
    low.startsWith("google/") ||
    low.startsWith("gemini-") ||
    low.startsWith("meta-llama/") ||
    low.startsWith("mistralai/") ||
    low.startsWith("x-ai/") ||
    low.startsWith("deepseek/") ||
    low.startsWith("qwen/") ||
    low.startsWith("cohere/") ||
    low.startsWith("perplexity/") ||
    low.includes("/")
  );
}

// ===========================================================================
// Message / Multimodal / Tools Normalization & Protocol Converters
// ===========================================================================

function normalizeOpenAIContent(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return content == null ? "" : String(content);
  const out = [];
  for (const part of content) {
    if (typeof part === "string") {
      out.push({ type: "text", text: part });
      continue;
    }
    if (!part || typeof part !== "object") continue;
    const t = String(part.type || "");
    if (t === "text" || t === "input_text" || t === "output_text") {
      out.push({ type: "text", text: String(part.text ?? "") });
    } else if (t === "image_url" || t === "input_image") {
      const rawUrl = typeof part.image_url === "string" ? part.image_url : part.image_url?.url || part.url || "";
      if (rawUrl) {
        out.push({ type: "image_url", image_url: { url: toDataUri(rawUrl) } });
      }
    } else if (t === "image" && part.source && typeof part.source === "object") {
      if (part.source.type === "base64" && part.source.data) {
        const mime = part.source.media_type || detectBase64ImageMime(part.source.data);
        out.push({ type: "image_url", image_url: { url: toDataUri(part.source.data, mime) } });
      } else if (part.source.type === "url" && part.source.url) {
        out.push({ type: "image_url", image_url: { url: String(part.source.url) } });
      }
    } else if (t === "document" && part.source && typeof part.source === "object") {
      if (part.source.type === "text" && part.source.data) {
        out.push({ type: "text", text: String(part.source.data) });
      } else if (part.source.type === "base64" && part.source.data) {
        const mime = String(part.source.media_type || "application/octet-stream");
        if (mime.startsWith("text/") || mime === "application/json") {
          const decoded = Buffer.from(String(part.source.data), "base64").toString("utf8");
          out.push({ type: "text", text: decoded });
        } else {
          const kb = Math.max(1, Math.round((String(part.source.data).length * 3) / 4 / 1024));
          out.push({ type: "text", text: `[Attached document: ${mime}, ~${kb} KB]` });
        }
      }
    } else if (part.text !== undefined) {
      out.push({ type: "text", text: String(part.text) });
    }
  }
  if (out.length === 1 && out[0].type === "text") {
    return out[0].text;
  }
  return out;
}

function hasMultimodalImages(messages) {
  for (const m of messages || []) {
    if (Array.isArray(m?.content)) {
      for (const part of m.content) {
        if (part && typeof part === "object" && (part.type === "image_url" || part.type === "image" || part.type === "input_image")) {
          return true;
        }
      }
    }
  }
  return false;
}

function flattenMessagesToText(messages) {
  return (messages || []).map((m) => {
    if (!m || typeof m !== "object") return m;
    if (!Array.isArray(m.content)) return m;
    const chunks = [];
    for (const part of m.content) {
      if (!part || typeof part !== "object") continue;
      if (part.type === "text" || part.type === "input_text" || part.type === "output_text") {
        if (part.text) chunks.push(String(part.text));
      } else if (part.type === "image_url") {
        const url = typeof part.image_url === "string" ? part.image_url : String(part.image_url?.url || "");
        if (url.startsWith("data:")) {
          const comma = url.indexOf(",");
          const meta = url.slice(5, comma > 0 ? comma : 30);
          const mime = meta.split(";")[0] || "image/png";
          const b64Len = comma > 0 ? url.length - comma - 1 : 0;
          const kb = Math.max(0.1, Math.round(((b64Len * 3) / 4 / 1024) * 10) / 10);
          chunks.push(`[Attached image: ${mime}, ~${kb} KB base64]`);
        } else {
          chunks.push(`[Attached image URL: ${url.slice(0, 120)}]`);
        }
      }
    }
    return { ...m, content: chunks.join("\n").trim() || "[Attached media]" };
  });
}

function normalizeOpenAIMessages(rawMessages) {
  const out = [];
  for (const m of rawMessages || []) {
    if (!m || typeof m !== "object") continue;
    const msg = { ...m };
    msg.role = String(msg.role || "user");
    if (msg.role === "developer") msg.role = "system";
    if (Array.isArray(msg.images) && msg.images.length > 0) {
      const parts = [];
      if (typeof msg.content === "string" && msg.content) {
        parts.push({ type: "text", text: msg.content });
      } else if (Array.isArray(msg.content)) {
        const norm = normalizeOpenAIContent(msg.content);
        if (Array.isArray(norm)) parts.push(...norm);
        else if (norm) parts.push({ type: "text", text: norm });
      }
      for (const img of msg.images) {
        parts.push({ type: "image_url", image_url: { url: toDataUri(img) } });
      }
      msg.content = parts;
      delete msg.images;
    } else if (msg.content !== undefined) {
      msg.content = normalizeOpenAIContent(msg.content);
    } else {
      msg.content = "";
    }
    out.push(msg);
  }
  return out;
}

export function anthropicToOpenAI(body) {
  const messages = [];

  if (typeof body.system === "string" && body.system.trim()) {
    messages.push({ role: "system", content: body.system });
  } else if (Array.isArray(body.system)) {
    const sysText = body.system
      .filter((b) => b && typeof b === "object" && b.type === "text")
      .map((b) => String(b.text || ""))
      .join("\n")
      .trim();
    if (sysText) {
      messages.push({ role: "system", content: sysText });
    }
  }

  for (const m of body.messages || []) {
    if (!m || typeof m !== "object") continue;
    const role = m.role === "assistant" ? "assistant" : "user";
    if (typeof m.content === "string") {
      messages.push({ role, content: m.content });
      continue;
    }
    if (!Array.isArray(m.content)) {
      messages.push({ role, content: String(m.content ?? "") });
      continue;
    }

    if (role === "assistant") {
      const textParts = [];
      const toolCalls = [];
      for (const blk of m.content) {
        if (!blk || typeof blk !== "object") continue;
        if (blk.type === "text" && blk.text) {
          textParts.push(String(blk.text));
        } else if (blk.type === "tool_use") {
          toolCalls.push({
            id: String(blk.id || `call_${randHex(6)}`),
            type: "function",
            function: {
              name: String(blk.name || "tool"),
              arguments: typeof blk.input === "string" ? blk.input : JSON.stringify(blk.input ?? {}),
            },
          });
        }
      }
      const msg = { role: "assistant", content: textParts.join("\n") || (toolCalls.length ? null : "") };
      if (toolCalls.length > 0) msg.tool_calls = toolCalls;
      messages.push(msg);
    } else {
      const toolResults = [];
      const userParts = [];
      for (const blk of m.content) {
        if (!blk || typeof blk !== "object") continue;
        if (blk.type === "tool_result") {
          let trText = "";
          if (typeof blk.content === "string") {
            trText = blk.content;
          } else if (Array.isArray(blk.content)) {
            trText = blk.content
              .map((p) => (typeof p === "string" ? p : p?.text || JSON.stringify(p)))
              .join("\n");
          } else if (blk.content != null) {
            trText = JSON.stringify(blk.content);
          }
          toolResults.push({
            role: "tool",
            tool_call_id: String(blk.tool_use_id || `call_${randHex(6)}`),
            content: trText,
          });
        } else {
          userParts.push(blk);
        }
      }
      for (const tr of toolResults) messages.push(tr);
      if (userParts.length > 0) {
        messages.push({ role: "user", content: normalizeOpenAIContent(userParts) });
      }
    }
  }

  let tools;
  if (Array.isArray(body.tools) && body.tools.length > 0) {
    tools = body.tools.map((t) => {
      if (t.type === "function" && t.function) return t;
      return {
        type: "function",
        function: {
          name: String(t.name || "tool"),
          description: String(t.description || ""),
          parameters: t.input_schema || { type: "object", properties: {} },
        },
      };
    });
  }

  let tool_choice;
  if (body.tool_choice && typeof body.tool_choice === "object") {
    const tcType = String(body.tool_choice.type || "");
    if (tcType === "auto") tool_choice = "auto";
    else if (tcType === "any") tool_choice = "required";
    else if (tcType === "none") tool_choice = "none";
    else if (tcType === "tool" && body.tool_choice.name) {
      tool_choice = { type: "function", function: { name: String(body.tool_choice.name) } };
    }
  } else if (typeof body.tool_choice === "string") {
    tool_choice = body.tool_choice;
  }

  const out = {
    model: body.model || "aichat/auto",
    messages,
    stream: Boolean(body.stream),
  };
  if (Number.isFinite(body.max_tokens)) out.max_tokens = Number(body.max_tokens);
  if (Number.isFinite(body.temperature)) out.temperature = Number(body.temperature);
  if (Number.isFinite(body.top_p)) out.top_p = Number(body.top_p);
  if (Array.isArray(body.stop_sequences) && body.stop_sequences.length > 0) out.stop = body.stop_sequences;
  if (tools) out.tools = tools;
  if (tool_choice !== undefined) out.tool_choice = tool_choice;
  return out;
}

export function responsesApiToOpenAI(body) {
  const messages = [];
  if (typeof body.instructions === "string" && body.instructions.trim()) {
    messages.push({ role: "system", content: body.instructions });
  }
  const inp = body.input;
  if (typeof inp === "string") {
    messages.push({ role: "user", content: inp });
  } else if (Array.isArray(inp)) {
    for (const item of inp) {
      if (typeof item === "string") {
        messages.push({ role: "user", content: item });
      } else if (item && typeof item === "object") {
        if (item.type === "function_call_output") {
          messages.push({
            role: "tool",
            tool_call_id: String(item.call_id || `call_${randHex(6)}`),
            content: typeof item.output === "string" ? item.output : JSON.stringify(item.output ?? ""),
          });
        } else if (item.type === "function_call") {
          messages.push({
            role: "assistant",
            content: null,
            tool_calls: [
              {
                id: String(item.call_id || `call_${randHex(6)}`),
                type: "function",
                function: {
                  name: String(item.name || "tool"),
                  arguments: typeof item.arguments === "string" ? item.arguments : JSON.stringify(item.arguments ?? {}),
                },
              },
            ],
          });
        } else {
          const role = item.role === "developer" ? "system" : String(item.role || "user");
          messages.push({ role, content: normalizeOpenAIContent(item.content ?? item.text ?? "") });
        }
      }
    }
  } else if (Array.isArray(body.messages)) {
    messages.push(...normalizeOpenAIMessages(body.messages));
  }

  let tools;
  if (Array.isArray(body.tools) && body.tools.length > 0) {
    tools = body.tools.map((t) => {
      if (t.type === "function" && t.function) return t;
      return {
        type: "function",
        function: {
          name: String(t.name || "tool"),
          description: String(t.description || ""),
          parameters: t.parameters || { type: "object", properties: {} },
        },
      };
    });
  }

  const out = {
    model: body.model || "aichat/auto",
    messages,
    stream: Boolean(body.stream),
  };
  if (Number.isFinite(body.max_output_tokens)) out.max_tokens = Number(body.max_output_tokens);
  else if (Number.isFinite(body.max_tokens)) out.max_tokens = Number(body.max_tokens);
  if (Number.isFinite(body.temperature)) out.temperature = Number(body.temperature);
  if (Number.isFinite(body.top_p)) out.top_p = Number(body.top_p);
  if (tools) out.tools = tools;
  if (body.tool_choice !== undefined) out.tool_choice = body.tool_choice;
  return out;
}

function mapFinishReasonToAnthropic(reason) {
  const r = String(reason || "stop").toLowerCase();
  if (r === "length" || r === "max_tokens") return "max_tokens";
  if (r === "tool_calls" || r === "tool_use" || r === "function_call") return "tool_use";
  if (r === "stop_sequence") return "stop_sequence";
  return "end_turn";
}

function safeJsonParse(str, fallback = {}) {
  try {
    return JSON.parse(str);
  } catch {
    return fallback;
  }
}

// ===========================================================================
// SSE Line Parser for Upstream OpenAI Streams
// ===========================================================================

async function* iterateOpenAIUpstreamEvents(resp) {
  const ct = String(resp.headers.get("content-type") || "").toLowerCase();
  if (!ct.includes("text/event-stream")) {
    const raw = await resp.text();
    const parsed = safeJsonParse(raw, null);
    if (!parsed || typeof parsed !== "object") {
      yield { type: "error", error: `upstream_non_json: ${raw.slice(0, 200)}` };
      return;
    }
    if (parsed.error) {
      const msg = typeof parsed.error === "string" ? parsed.error : parsed.error.message || JSON.stringify(parsed.error);
      yield { type: "error", error: msg };
      return;
    }
    const ch0 = Array.isArray(parsed.choices) ? parsed.choices[0] : null;
    const msg = ch0?.message || {};
    if (msg.reasoning_content) {
      yield { type: "thinking", content: String(msg.reasoning_content) };
    }
    if (typeof msg.content === "string" && msg.content.length > 0) {
      yield { type: "delta", content: msg.content };
    }
    if (Array.isArray(msg.tool_calls)) {
      for (let i = 0; i < msg.tool_calls.length; i += 1) {
        const tc = msg.tool_calls[i];
        yield {
          type: "tool_call",
          index: i,
          id: String(tc.id || `call_${randHex(6)}`),
          name: String(tc.function?.name || ""),
          arguments_delta: String(tc.function?.arguments || ""),
        };
      }
    }
    yield {
      type: "done",
      finish_reason: String(ch0?.finish_reason || (msg.tool_calls?.length ? "tool_calls" : "stop")),
      usage: parsed.usage || null,
      model: parsed.model || null,
    };
    return;
  }

  const decoder = new TextDecoder();
  let buf = "";
  let finishReason = "stop";
  let usage = null;
  let model = null;
  let sawToolCalls = false;

  for await (const rawChunk of resp.body) {
    buf += decoder.decode(rawChunk, { stream: true });
    let nl;
    while ((nl = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, nl).replace(/\r$/, "").trim();
      buf = buf.slice(nl + 1);
      if (!line || !line.startsWith("data:")) continue;
      const payload = line.slice(5).trim();
      if (payload === "[DONE]") {
        yield { type: "done", finish_reason: finishReason, usage, model };
        return;
      }
      const chunk = safeJsonParse(payload, null);
      if (!chunk || typeof chunk !== "object") continue;
      if (chunk.error) {
        const em = typeof chunk.error === "string" ? chunk.error : chunk.error.message || JSON.stringify(chunk.error);
        yield { type: "error", error: em };
        return;
      }
      if (chunk.model) model = String(chunk.model);
      if (chunk.usage && typeof chunk.usage === "object") usage = chunk.usage;
      const ch0 = Array.isArray(chunk.choices) ? chunk.choices[0] : null;
      if (!ch0) continue;
      const delta = ch0.delta || {};
      if (delta.reasoning_content) {
        yield { type: "thinking", content: String(delta.reasoning_content) };
      }
      if (typeof delta.content === "string" && delta.content.length > 0) {
        yield { type: "delta", content: delta.content };
      }
      if (Array.isArray(delta.tool_calls)) {
        sawToolCalls = true;
        for (const tc of delta.tool_calls) {
          yield {
            type: "tool_call",
            index: Number.isFinite(tc.index) ? tc.index : 0,
            id: tc.id ? String(tc.id) : "",
            name: tc.function?.name ? String(tc.function.name) : "",
            arguments_delta: tc.function?.arguments ? String(tc.function.arguments) : "",
          };
        }
      }
      if (ch0.finish_reason) {
        finishReason = String(ch0.finish_reason);
      }
    }
  }
  if (sawToolCalls && finishReason === "stop") finishReason = "tool_calls";
  yield { type: "done", finish_reason: finishReason, usage, model };
}

// ===========================================================================
// Universal Desktop Proxy Engine
// ===========================================================================

export class UniversalDesktopProxy {
  constructor(options = {}) {
    this.host = options.host || DEFAULT_HOST;
    this.port = options.port !== undefined ? Number(options.port) : DEFAULT_PORT;
    this.ollamaPort = options.ollamaPort ? Number(options.ollamaPort) : null;
    this.upstreamUrl = String(options.upstreamUrl || process.env.AICHAT_UPSTREAM_URL || process.env.AICHAT_BASE_URL || DEFAULT_UPSTREAM).replace(/\/+$/, "");
    this.localUrlOverride = options.localUrl ? String(options.localUrl).replace(/\/+$/, "") : "";
    this.localEnabled = options.localEnabled !== false;
    this.localPorts = Array.isArray(options.localPorts) ? options.localPorts.map(Number) : [...DEFAULT_LOCAL_PORTS];
    this.fallbackMode = String(options.fallbackMode || "auto").toLowerCase();
    this.defaultModelOverride = String(options.defaultModel || "").trim();
    this.quiet = Boolean(options.quiet);

    this.boundPort = this.port;
    this.boundOllamaPort = this.ollamaPort;
    this.mainServer = null;
    this.ollamaServer = null;

    this._localState = { checkedAt: 0, found: false, url: null, kind: null, models: [], probedPorts: [] };
    this._upstreamState = { checkedAt: 0, reachable: false, service: null, liveWorkers: 0, models: [], defaultModel: null, freeMax: 512, prepaidMax: 512 };
  }

  _selfPorts() {
    const s = new Set();
    if (this.boundPort > 0) s.add(this.boundPort);
    if (this.boundOllamaPort > 0) s.add(this.boundOllamaPort);
    return s;
  }

  async _fetchJsonWithTimeout(url, timeoutMs = 1500, headers = {}) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const resp = await fetch(url, {
        method: "GET",
        headers: { "User-Agent": USER_AGENT, Accept: "application/json", ...headers },
        signal: ctrl.signal,
      });
      if (!resp.ok) return { ok: false, status: resp.status, json: null };
      const text = await resp.text();
      const json = safeJsonParse(text, null);
      return { ok: true, status: resp.status, json };
    } catch {
      return { ok: false, status: 0, json: null };
    } finally {
      clearTimeout(timer);
    }
  }

  async detectLocalBackend(force = false) {
    const now = Date.now();
    if (!this.localEnabled) {
      this._localState = { checkedAt: now, found: false, url: null, kind: null, models: [], probedPorts: [] };
      return this._localState;
    }
    if (!force && now - this._localState.checkedAt < 15_000) {
      return this._localState;
    }

    const selfPorts = this._selfPorts();
    const candidates = [];
    const probedPorts = [];
    if (this.localUrlOverride) {
      candidates.push({ url: this.localUrlOverride, port: null });
    } else {
      for (const p of this.localPorts) {
        if (!Number.isFinite(p) || p <= 0 || selfPorts.has(p)) continue;
        probedPorts.push(p);
        candidates.push({ url: `http://127.0.0.1:${p}`, port: p });
      }
    }

    const results = await Promise.all(
      candidates.map(async (cand) => {
        // Loop guard: reject any aichat-desktop-proxy instance
        const h = await this._fetchJsonWithTimeout(`${cand.url}/health`, 400);
        if (h.ok && h.json && h.json.service === PROXY_SERVICE) {
          return null;
        }
        // Check OpenAI /v1/models first (llama-server, qwencoin run, modern Ollama)
        const m = await this._fetchJsonWithTimeout(`${cand.url}/v1/models`, 500);
        if (m.ok && m.json && Array.isArray(m.json.data)) {
          const ids = m.json.data.map((x) => String(x?.id || "")).filter(Boolean);
          if (!ids.length) return null;
          // Distinguish Ollama from llama-server on :11434
          const isOllama = cand.port === 11434;
          return {
            url: cand.url,
            kind: isOllama ? "local_ollama" : "local_llama",
            models: ids,
          };
        }
        // Fallback: native Ollama /api/tags
        const tags = await this._fetchJsonWithTimeout(`${cand.url}/api/tags`, 500);
        if (tags.ok && tags.json && Array.isArray(tags.json.models)) {
          const ids = tags.json.models.map((x) => String(x?.model || x?.name || "")).filter(Boolean);
          return ids.length ? { url: cand.url, kind: "local_ollama", models: ids } : null;
        }
        return null;
      })
    );

    const winner = results.find(Boolean) || null;
    this._localState = {
      checkedAt: now,
      found: Boolean(winner),
      url: winner ? winner.url : null,
      kind: winner ? winner.kind : null,
      models: winner ? winner.models : [],
      probedPorts,
    };
    return this._localState;
  }

  async refreshUpstreamState(force = false) {
    const now = Date.now();
    if (!force && now - this._upstreamState.checkedAt < 15_000 && this._upstreamState.checkedAt > 0) {
      return this._upstreamState;
    }

    const [h, m] = await Promise.all([
      this._fetchJsonWithTimeout(`${this.upstreamUrl}/health`, 2500),
      this._fetchJsonWithTimeout(`${this.upstreamUrl}/v1/models`, 2500),
    ]);

    const models = m.ok && m.json && Array.isArray(m.json.data) ? m.json.data : [];
    const liveModels = models.filter((x) => Number(x?.live_workers || 0) > 0);
    const defaultModel = liveModels.find((m) => m.id === this.defaultModelOverride)?.id || liveModels[0]?.id || null;
    const liveWorkers =
      Number(h.json?.pool?.ws_workers || 0) +
      Number(h.json?.pool?.http_upstreams || 0) ||
      liveModels.reduce((acc, x) => acc + Number(x?.live_workers || 0), 0);

    this._upstreamState = {
      checkedAt: now,
      reachable: Boolean(h.ok || m.ok),
      verified: m.ok && Array.isArray(m.json?.data),
      service: h.json?.service || null,
      liveWorkers,
      models,
      defaultModel,
      freeMax: Number(h.json?.free_max_tokens) || 512,
      prepaidMax: Number(h.json?.prepaid_max_tokens) || 512,
    };
    return this._upstreamState;
  }

  _buildCatalog() {
    const catalog = new Map();
    const now = nowUnix();
    const up = this._upstreamState;
    const local = this._localState;
    for (const id of local.models) {
      catalog.set(modelSlug(id), {
        id, name: id + " (local)", created: now, owned_by: "local",
        backend: local.kind, live_workers: 1, available: true, availability: "live",
        context_length: null, max_completion_tokens: null,
        pricing: { request: "0", prompt: "0", completion: "0" },
        description: "Locally served. Limits depend on your local backend.",
      });
    }

    // Bundled metadata describes runnable weights. Only the current upstream
    // inventory can mark a hosted row available.
    const sources = new Map(DEFAULT_CATALOG.map((m) => [modelSlug(m.id), m]));
    for (const m of up.models) {
      if (!m?.id) continue;
      const key = modelSlug(m.id);
      sources.set(key, { ...sources.get(key), ...m });
    }
    for (const [key, m] of sources) {
      if (catalog.has(key)) continue;
      const workers = Math.max(0, Number(m.live_workers) || 0);
      const free = Number(m.free_max_tokens) || up.freeMax;
      catalog.set(key, {
        id: m.id, name: m.name || m.id, created: Number(m.created || now),
        owned_by: m.owned_by || "staccs", backend: "aichat_pow",
        live_workers: workers, available: workers > 0,
        availability: workers > 0 ? "live" : up.verified ? "offline" : "unknown",
        context_length: m.context_length || null, gguf_size_gib: m.gguf_size_gib,
        quant: m.quant, parameter_size: m.parameter_size, family: m.family,
        huggingface_url: m.huggingface_url || "https://huggingface.co/" + m.id,
        free_max_tokens: free, prepaid_max_tokens: Number(m.prepaid_max_tokens) || up.prepaidMax,
        max_completion_tokens: free,
        pricing: { request: "0.0001", prompt: "0", completion: "0" },
        free_tier: { method: "micro_pow", price_usd: "0", max_tokens: free }, prepaid_credits_per_call: 2,
        description: (workers ? "Hosted" : "No live hosted worker") + ". Free PoW up to " + free + " output tokens. Prepaid calls cost 2 shared Holosol credits.",
      });
    }
    const auto = this._resolveTargetModel("auto", local.found ? local.kind : "aichat_pow");
    const destination = auto && catalog.get(modelSlug(auto));
    for (const id of ["aichat/auto", "openrouter/auto"]) {
      catalog.set(id, {
        ...(destination || { live_workers: 0, available: false, backend: null }),
        id, name: "Local first, then aichat.fyi", created: now, owned_by: "aichat",
        is_alias: true, alias_for: destination?.id || null, resolved_model: destination?.id || null,
        availability: destination ? "live" : up.verified ? "offline" : "unknown",
        description: "Local first, then a live hosted open model. No third-party auto routing.",
      });
    }
    return Array.from(catalog.values()).sort((a, b) => Number(b.available) - Number(a.available));
  }

  _findModel(requested) {
    const slug = modelSlug(requested);
    const rows = this._buildCatalog();
    const canonical = Object.hasOwn(SHORT_MODEL_ALIASES, slug) ? SHORT_MODEL_ALIASES[slug] : requested;
    return rows.find((m) => modelSlug(m.id) === slug) || rows.find((m) => modelSlug(m.id) === modelSlug(canonical));
  }

  _toOpenRouterModel(m) {
    return {
      ...m,
      canonical_slug: m.canonical_slug || m.id.toLowerCase(),
      architecture: {
        modality: "text+image->text",
        input_modalities: ["text", "image"],
        output_modalities: ["text"],
        tokenizer: m.family === "deepseek" ? "DeepSeek" : "Qwen",
        instruct_type: "chatml",
      },
      top_provider: {
        context_length: m.context_length || null,
        max_completion_tokens: m.max_completion_tokens || null,
        is_moderated: false,
      },
      supported_parameters: [
        "max_tokens",
        "temperature",
        "top_p",
        "stop",
        "tools",
        "tool_choice",
        "response_format",
        "stream",
      ],
    };
  }

  _toOllamaTag(m) {
    const name = m.id.includes(":") ? m.id : `${m.id}:latest`;
    const sizeBytes = m.gguf_size_gib ? Math.round(Number(m.gguf_size_gib) * 1024 ** 3) : null;
    const digest = crypto.createHash("sha256").update(m.id).digest("hex");
    return {
      name,
      model: m.id,
      modified_at: nowIso(),
      size: sizeBytes,
      available: m.available,
      live_workers: m.live_workers,
      backend: m.backend,
      free_max_tokens: m.free_max_tokens,
      prepaid_max_tokens: m.prepaid_max_tokens,
      pricing: m.pricing,
      digest: `sha256:${digest}`,
      details: {
        parent_model: "",
        format: "gguf",
        family: m.family || null,
        families: m.family ? [m.family] : [],
        parameter_size: m.parameter_size || null,
        quantization_level: m.quant || null,
      },
    };
  }

  _resolveByokRoute(requestedModel, reqHeaders) {
    if (this.fallbackMode === "none" || prepaidSession(reqHeaders)) return null;
    if (!isFrontierModelName(requestedModel, this._localState.models)) return null;
    const bearer = extractBearer(reqHeaders.authorization);
    const apiKey = [reqHeaders["x-openrouter-key"], bearer, reqHeaders["x-api-key"]].find(isRealOpenRouterKey);
    if (apiKey) {
      return { kind: "byok_openrouter", url: "https://openrouter.ai/api/v1/chat/completions", apiKey, model: requestedModel };
    }
    if (this.fallbackMode === "openrouter") return null;
    const antKey = [reqHeaders["x-api-key"], bearer].find(isRealAnthropicKey);
    if (antKey && /^(claude|anthropic\/)/i.test(requestedModel)) {
      return { kind: "byok_anthropic", url: "https://api.anthropic.com/v1/messages", apiKey: antKey, model: requestedModel.replace(/^anthropic\//i, "") };
    }
    if (isRealOpenAIKey(bearer) && /^(gpt-|chatgpt-|o[134]|openai\/)/i.test(requestedModel)) {
      return { kind: "byok_openai", url: "https://api.openai.com/v1/chat/completions", apiKey: bearer, model: requestedModel.replace(/^openai\//i, "") };
    }
    return null;
  }

  _resolveTargetModel(requestedModel, backendKind) {
    const local = backendKind === "local_llama" || backendKind === "local_ollama";
    const candidates = local ? this._localState.models
      : this._upstreamState.models.filter((m) => m?.id && Number(m.live_workers) > 0).map((m) => m.id);
    let slug = modelSlug(requestedModel);
    if (AUTO_ALIASES.has(slug)) {
      if (!this.defaultModelOverride || AUTO_ALIASES.has(modelSlug(this.defaultModelOverride))) {
        return local ? candidates[0] : this._upstreamState.defaultModel;
      }
      slug = modelSlug(this.defaultModelOverride);
    }
    const canonical = Object.hasOwn(SHORT_MODEL_ALIASES, slug) ? modelSlug(SHORT_MODEL_ALIASES[slug]) : slug;
    return candidates.find((id) => modelSlug(id) === slug) || candidates.find((id) => modelSlug(id) === canonical);
  }

  async _fetchPowChallenge() {
    const res = await this._fetchJsonWithTimeout(`${this.upstreamUrl}/v1/pow-challenge`, 5000);
    if (!res.ok || !res.json || !res.json.challenge) {
      throw new Error(`Failed to fetch PoW challenge from ${this.upstreamUrl}/v1/pow-challenge (status ${res.status})`);
    }
    return res.json;
  }

  async _dispatchOpenAIChat(openAIReq, reqHeaders) {
    await this.detectLocalBackend(false);
    const session = prepaidSession(reqHeaders);
    const auto = AUTO_ALIASES.has(modelSlug(openAIReq.model));

    // 1. BYOK frontier fallback (never stores keys)
    const byok = this._resolveByokRoute(openAIReq.model, reqHeaders);
    if (byok?.kind === "byok_anthropic") throw requestError(400, "Use /v1/messages for Anthropic BYOK.");
    if (byok) {
      const fwdHeaders = {
        "Content-Type": "application/json",
        Accept: openAIReq.stream ? "text/event-stream" : "application/json",
        Authorization: `Bearer ${byok.apiKey}`,
        "User-Agent": USER_AGENT,
      };
      if (byok.kind === "byok_openrouter") {
        fwdHeaders["HTTP-Referer"] = String(reqHeaders["http-referer"] || "https://aichat.fyi");
        fwdHeaders["X-Title"] = String(reqHeaders["x-title"] || "aichat.fyi Desktop Proxy");
      }
      const payload = { ...openAIReq, model: byok.model };
      const resp = await fetch(byok.url, {
        method: "POST", redirect: "error",
        headers: fwdHeaders,
        body: JSON.stringify(payload),
      });
      if (!resp.ok) {
        await resp.body?.cancel();
        throw requestError(resp.status, "Provider request failed (" + resp.status + ").");
      }
      return {
        resp,
        backend: byok.kind,
        resolvedModel: byok.model,
        visionFallback: false,
      };
    }

    // 2. Local llama-server / Ollama ($0 local weights)
    const localModel = this._resolveTargetModel(openAIReq.model, this._localState.kind);
    if (this._localState.found && this._localState.url && localModel) {
      const localPayload = { ...openAIReq, model: localModel };
      try {
        const attempt = await this._postChatWithVisionFallback(
          `${this._localState.url}/v1/chat/completions`,
          localPayload,
          { "Content-Type": "application/json", Accept: openAIReq.stream ? "text/event-stream" : "application/json", "User-Agent": USER_AGENT }
        );
        if (attempt.ok) {
          return {
            resp: attempt.resp,
            backend: this._localState.kind || "local_llama",
            resolvedModel: localModel,
            visionFallback: attempt.visionFallback,
          };
        }
        if (!auto || session) throw requestError(attempt.status, "Local model request failed.");
      } catch (error) {
        this._localState.checkedAt = 0;
        if (!auto || session) throw error;
      }
    }

    // Host only a matching live model. Named models never silently become Qwen.
    await this.refreshUpstreamState(false);
    const targetModel = this._resolveTargetModel(openAIReq.model, "aichat_pow");
    if (!targetModel || modelSlug(openAIReq.model) === "local") {
      if (auto || this._findModel(openAIReq.model)) {
        throw requestError(503, "No live worker for that model. Inspect /v1/models?include_offline=1.");
      }
      throw requestError(404, "Unknown model. Choose a live ID from /v1/models or supply an explicit provider key.");
    }
    const hostedPayload = { ...openAIReq, model: targetModel };
    const baseHeaders = {
      "Content-Type": "application/json",
      Accept: openAIReq.stream ? "text/event-stream" : "application/json",
      "User-Agent": USER_AGENT,
    };

    // Preserve explicit L402 / payment / PoW headers if caller supplied them
    const callerAuth = String(reqHeaders["authorization"] || "").trim();
    const callerPow = String(reqHeaders["x-qwencoin-work"] || "").trim();
    const callerPre = String(reqHeaders["x-aichat-preimage"] || "").trim();
    const callerPtok = String(reqHeaders["x-payment-token"] || reqHeaders["x-aichat-payment-token"] || "").trim();

    if (session) {
      if (this.upstreamUrl !== DEFAULT_UPSTREAM) throw requestError(400, "Holosol sessions can only be sent to https://aichat.fyi.");
      if (callerPow || callerPre || callerPtok || /^(l402|lsat) /i.test(callerAuth) || reqHeaders["payment-signature"]) {
        throw requestError(400, "Use one payment method per request.");
      }
      // No redirects, vision replay, challenge retry, or fallback after a possible debit.
      const resp = await fetch(DEFAULT_UPSTREAM + "/v1/chat/completions", {
        method: "POST", redirect: "error",
        headers: { ...baseHeaders, "X-Holosol-Session": session },
        body: JSON.stringify(hostedPayload),
      });
      if (!resp.ok) {
        await resp.body?.cancel();
        throw requestError(resp.status, resp.status === 402 ? "Check the prepaid balance at https://holosol.xyz/pricing." : "Hosted prepaid request failed. No automatic retry.");
      }
      return { resp, backend: "holosol_prepaid", resolvedModel: targetModel, visionFallback: false };
    }
    if (callerAuth.toLowerCase().startsWith("l402 ") || callerAuth.toLowerCase().startsWith("lsat ")) {
      baseHeaders["Authorization"] = callerAuth;
    }
    if (callerPre) baseHeaders["X-Aichat-Preimage"] = callerPre;
    if (callerPtok) baseHeaders["X-Payment-Token"] = callerPtok;

    const hasCallerAuth = Boolean(baseHeaders["Authorization"] || callerPow || callerPre || callerPtok);
    if (callerPow) {
      baseHeaders["X-Qwencoin-Work"] = callerPow;
    } else if (!hasCallerAuth) {
      const ch = await this._fetchPowChallenge();
      const solved = solvePowStamp(ch.challenge, ch.bits);
      baseHeaders["X-Qwencoin-Work"] = solved.header;
    }

    let attempt = await this._postChatWithVisionFallback(`${this.upstreamUrl}/v1/chat/completions`, hostedPayload, baseHeaders);

    // Automatic 402 PoW retry if challenge expired or wasn't pre-fetched
    if (!attempt.ok && attempt.status === 402 && !callerPtok && !callerPre && !baseHeaders.Authorization) {
      const p402 = safeJsonParse(attempt.errText, null);
      const ch402 = p402?.pow_challenge;
      if (ch402 && ch402.challenge) {
        const solved = solvePowStamp(ch402.challenge, ch402.bits || 12);
        const retryHeaders = { ...baseHeaders, "X-Qwencoin-Work": solved.header };
        attempt = await this._postChatWithVisionFallback(`${this.upstreamUrl}/v1/chat/completions`, hostedPayload, retryHeaders);
      }
    }

    if (!attempt.ok) {
      throw new Error(`upstream_http_${attempt.status}: ${attempt.errText.slice(0, 400)}`);
    }

    return {
      resp: attempt.resp,
      backend: "aichat_pow",
      resolvedModel: targetModel,
      visionFallback: attempt.visionFallback,
    };
  }

  async _postChatWithVisionFallback(url, payload, headers) {
    const resp = await fetch(url, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
    });
    if (resp.ok) {
      return { ok: true, status: resp.status, resp, errText: "", visionFallback: false };
    }
    const errText = await resp.text();
    // If payload had multimodal image blocks and a text-only worker rejected it, retry once with clean text summary
    if (!headers.Authorization && !headers["X-Payment-Token"] && !headers["X-Aichat-Preimage"] && hasMultimodalImages(payload.messages) && [400, 422, 500, 502].includes(resp.status)) {
      const flatPayload = { ...payload, messages: flattenMessagesToText(payload.messages) };
      const retryHeaders = { ...headers };
      // If PoW was consumed on the rejected attempt, get a fresh challenge before retrying
      if (retryHeaders["X-Qwencoin-Work"] && url.startsWith(this.upstreamUrl)) {
        try {
          const ch = await this._fetchPowChallenge();
          retryHeaders["X-Qwencoin-Work"] = solvePowStamp(ch.challenge, ch.bits).header;
        } catch {
          // Keep existing header if challenge fetch fails
        }
      }
      const resp2 = await fetch(url, {
        method: "POST",
        headers: retryHeaders,
        body: JSON.stringify(flatPayload),
      });
      if (resp2.ok) {
        return { ok: true, status: resp2.status, resp: resp2, errText: "", visionFallback: true };
      }
      const errText2 = await resp2.text();
      return { ok: false, status: resp2.status, resp: resp2, errText: errText2, visionFallback: true };
    }
    return { ok: false, status: resp.status, resp, errText, visionFallback: false };
  }

  // =========================================================================
  // HTTP Response Helpers
  // =========================================================================

  _corsHeaders(extra = {}) {
    return {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers":
        "Content-Type, Accept, Authorization, x-api-key, anthropic-version, anthropic-beta, HTTP-Referer, X-Title, X-OpenRouter-Key, X-Qwencoin-Work, X-Aichat-Preimage, X-Payment-Token, X-Aichat-Payment-Token, X-Holosol-Session",
      "Access-Control-Expose-Headers":
        "X-Aichat-Proxy, X-Aichat-Backend, X-Aichat-Model, X-Aichat-Vision, anthropic-version, request-id",
      "X-Aichat-Proxy": PROXY_VERSION,
      ...extra,
    };
  }

  _sendJson(res, status, obj, extraHeaders = {}) {
    const body = Buffer.from(JSON.stringify(obj), "utf8");
    res.writeHead(status, {
      ...this._corsHeaders(extraHeaders),
      "Content-Type": "application/json; charset=utf-8",
      "Content-Length": String(body.length),
      Connection: "close",
    });
    res.end(body);
  }

  _sendText(res, status, text, contentType = "text/plain; charset=utf-8", extraHeaders = {}) {
    const body = Buffer.from(text, "utf8");
    res.writeHead(status, {
      ...this._corsHeaders(extraHeaders),
      "Content-Type": contentType,
      "Content-Length": String(body.length),
      Connection: "close",
    });
    res.end(body);
  }

  async _readBody(req) {
    const chunks = [];
    let total = 0;
    for await (const chunk of req) {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        const err = new Error("payload_too_large");
        err.statusCode = 413;
        throw err;
      }
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  }

  async _readJsonBody(req) {
    const raw = (await this._readBody(req)).toString("utf8").trim();
    if (!raw) return {};
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        const err = new Error("json_object_required");
        err.statusCode = 400;
        throw err;
      }
      return parsed;
    } catch (e) {
      if (e.statusCode) throw e;
      const err = new Error("invalid_json");
      err.statusCode = 400;
      throw err;
    }
  }

  // =========================================================================
  // Main HTTP Request Router (All 4 Protocols Simultaneously)
  // =========================================================================

  async _handleMedia(req, res, route) {
    const unavailable = () => requestError(501, "No compatible " + route + " backend. Configure a local OpenAI-compatible server or supply an explicit provider key.");
    if (prepaidSession(req.headers)) {
      throw requestError(400, "Holosol credits cover hosted chat and RPC only. No credits spent.");
    }
    const key = extractBearer(req.headers.authorization) || req.headers["x-api-key"];
    const router = [req.headers["x-openrouter-key"], key].find(isRealOpenRouterKey);
    const openai = isRealOpenAIKey(key) ? key : "";
    if (openai && router) throw requestError(400, "Use one provider key.");
    const headers = { "Content-Type": req.headers["content-type"] || "application/json", "User-Agent": USER_AGENT };
    const body = await this._readBody(req);
    const upload = ["audio/transcriptions", "audio/translations"].includes(route);
    const multipart = /^multipart\/form-data\b/i.test(headers["Content-Type"]);
    if (upload !== multipart || (!upload && !/^application\/json\b/i.test(headers["Content-Type"]))) {
      throw requestError(415, upload ? "Use multipart/form-data for audio uploads." : "Use application/json for this route.");
    }
    let backend, base;
    if (router || openai) {
      if (this.fallbackMode === "none" || (router && route !== "embeddings") || (openai && this.fallbackMode === "openrouter")) {
        throw requestError(501, "The selected provider or fallback mode does not support this route.");
      }
      let model;
      try {
        model = multipart
          ? (await new Response(body, { headers }).formData()).get("model")
          : JSON.parse(body.toString("utf8")).model;
      } catch {
        throw requestError(400, "Invalid media request body.");
      }
      const slug = modelSlug(model);
      if (!slug || AUTO_ALIASES.has(slug) || slug.startsWith("staccs/") || Object.hasOwn(SHORT_MODEL_ALIASES, slug)) {
        throw requestError(400, "Choose a provider model explicitly.");
      }
      backend = router ? "byok_openrouter" : "byok_openai";
      base = router ? "https://openrouter.ai/api/v1" : "https://api.openai.com/v1";
      headers.Authorization = "Bearer " + (router || openai);
    } else {
      // A specialized local speech or image service may have no chat models.
      if (!this.localEnabled) throw unavailable();
      const local = await this.detectLocalBackend(false);
      const target = local.url || this.localUrlOverride;
      if (!target) throw unavailable();
      const { hostname, port } = new URL(target);
      if (!["localhost", "127.0.0.1", "[::1]"].includes(hostname) || this._selfPorts().has(Number(port))) throw unavailable();
      base = target.endsWith("/v1") ? target : target + "/v1";
      backend = local.kind || "local";
    }
    let response;
    try {
      response = await fetch(base + "/" + route, { method: "POST", headers, body, redirect: "error" });
    } catch {
      if (!headers.Authorization) throw unavailable();
      throw requestError(502, "Provider connection failed. No automatic retry.");
    }
    if (!response.ok) {
      await response.body?.cancel();
      if (!headers.Authorization && [404, 405, 501].includes(response.status)) throw unavailable();
      throw requestError(response.status, "Backend rejected " + route + " (" + response.status + ").");
    }
    res.writeHead(response.status, {
      ...this._corsHeaders({ "X-Aichat-Backend": backend }),
      "Content-Type": response.headers.get("content-type") || "application/octet-stream",
      "Cache-Control": "no-store",
    });
    if (response.body) await pipeline(response.body, res);
    else res.end();
  }

  async handleRequest(req, res, { isOllamaListener = false } = {}) {
    if (req.method === "OPTIONS") {
      res.writeHead(204, { ...this._corsHeaders(), "Content-Length": "0" });
      res.end();
      return;
    }

    const urlObj = new URL(req.url || "/", `http://${this.host}:${this.boundPort}`);
    const path = urlObj.pathname.replace(/\/+$/, "").replace(/^\/api\/v1\//, "/openrouter/v1/") || "/";
    const includeOffline = urlObj.searchParams.get("include_offline") === "1";
    const catalog = () => this._buildCatalog().filter((m) => includeOffline || m.available);
    const method = req.method === "HEAD" ? "GET" : String(req.method || "GET").toUpperCase();

    try {
      // GET /
      if (method === "GET" && path === "/") {
        const ua = String(req.headers["user-agent"] || "").toLowerCase();
        const accept = String(req.headers["accept"] || "").toLowerCase();
        if (isOllamaListener || ua.includes("ollama") || (accept.includes("text/plain") && !accept.includes("application/json"))) {
          this._sendText(res, 200, "Ollama is running");
          return;
        }
        const health = await this.buildHealthPayload(false);
        this._sendJson(res, 200, {
          ok: true,
          service: PROXY_SERVICE,
          version: PROXY_VERSION,
          message: "Ollama is running",
          active_backend: health.active_backend,
          protocols: health.protocols,
        });
        return;
      }

      // GET /health
      if (method === "GET" && path === "/health") {
        const forceRefresh = urlObj.searchParams.get("refresh") === "1";
        const health = await this.buildHealthPayload(forceRefresh);
        this._sendJson(res, 200, health);
        return;
      }

      // Protocol 1: OpenAI Models
      if (method === "GET" && (path === "/v1/models" || path === "/models")) {
        await this._ensureDiscoveryFresh();
        const data = catalog().map((m) => ({ ...m, object: "model" }));
        this._sendJson(res, 200, { object: "list", data, catalog_url: "/v1/models?include_offline=1" });
        return;
      }

      if (method === "GET" && path.startsWith("/v1/models/")) {
        await this._ensureDiscoveryFresh();
        const target = decodeURIComponent(path.slice("/v1/models/".length));
        const found = this._findModel(target);
        if (!found) {
          this._sendJson(res, 404, { error: { message: `Model not found: ${target}`, type: "invalid_request_error" } });
          return;
        }
        this._sendJson(res, 200, { ...found, object: "model" });
        return;
      }

      // Both OpenRouter prefixes share one catalog and one set of route handlers.
      if (method === "GET" && path === "/openrouter/v1/models") {
        await this._ensureDiscoveryFresh();
        this._sendJson(res, 200, { data: catalog().map((m) => this._toOpenRouterModel(m)), catalog_url: "/v1/models?include_offline=1" });
        return;
      }

      if (method === "GET" && path === "/openrouter/v1/provider-models") {
        await this._ensureDiscoveryFresh();
        const data = catalog().filter((m) => !m.is_alias).map((m) => ({
          ...m, is_ready: m.available,
          pricing: [{ type: "request", unit: "request", cost_usd: m.pricing.request }],
        }));
        this._sendJson(res, 200, { data });
        return;
      }

      if (method === "GET" && path === "/openrouter/v1/key") {
        const prepaid = Boolean(prepaidSession(req.headers));
        const keys = [req.headers["x-openrouter-key"], req.headers["x-api-key"], extractBearer(req.headers.authorization)];
        const byok = keys.some((s) => isRealOpenRouterKey(s) || isRealAnthropicKey(s) || isRealOpenAIKey(s));
        this._sendJson(res, 200, { data: {
          label: prepaid ? "holosol-prepaid" : byok ? "provider-key" : "local-or-free-pow",
          usage: null, limit: null, rate_limit: null, is_free_tier: !byok && !prepaid,
          byok_detected: byok, prepaid_detected: prepaid, verified: false,
          pricing_url: "https://holosol.xyz/pricing",
        } }, { "Cache-Control": "no-store" });
        return;
      }

      const scoped = path.match(/^\/openrouter\/v1\/models\/(.+)\/endpoints$/);
      if (method === "GET" && (path === "/openrouter/v1/endpoints" || scoped)) {
        const health = await this.buildHealthPayload(false);
        const rows = scoped ? [this._findModel(decodeURIComponent(scoped[1]))].filter(Boolean) : catalog().filter((m) => !m.is_alias);
        if (scoped && !rows.length) throw requestError(404, "Unknown model.");
        this._sendJson(res, 200, {
          data: {
            active_backend: health.active_backend,
            upstream: health.upstream.url,
            models: rows.map((m) => m.id),
            endpoints: rows.map((m) => ({
              ...m, model_id: m.alias_for || m.id, provider_name: m.owned_by,
              status: m.available ? 0 : -1, quantization: m.quant || null,
            })),
          },
        });
        return;
      }

      // Protocol 4: Ollama GET endpoints
      if (method === "GET" && path === "/api/version") {
        this._sendJson(res, 200, { version: "0.6.8-aichat-proxy" });
        return;
      }

      if (method === "GET" && path === "/api/tags") {
        await this._ensureDiscoveryFresh();
        const models = catalog().filter((m) => !m.is_alias).map((m) => this._toOllamaTag(m));
        this._sendJson(res, 200, { models });
        return;
      }

      if (method === "GET" && path === "/api/ps") {
        await this._ensureDiscoveryFresh();
        const models = this._buildCatalog().filter((m) => !m.is_alias && m.available).map((m) => this._toOllamaTag(m));
        this._sendJson(res, 200, { models });
        return;
      }

      if (method === "POST") {
        const route = path.match(/^\/(?:openrouter\/)?v1\/(.+)$/)?.[1];
        if (MEDIA_ROUTES.has(route)) {
          await this._handleMedia(req, res, route);
          return;
        }
        const body = await this._readJsonBody(req);

        // OpenAI & OpenRouter Chat Completions
        if (
          path === "/v1/chat/completions" ||
          path === "/chat/completions" ||
          path === "/openrouter/v1/chat/completions"
        ) {
          await this._handleOpenAIChatCompletions(body, req.headers, res);
          return;
        }

        // OpenAI Responses API
        if (path === "/v1/responses") {
          await this._handleOpenAIResponses(body, req.headers, res);
          return;
        }

        // Anthropic Messages API + Count Tokens
        if (path === "/v1/messages" || path === "/messages") {
          await this._handleAnthropicMessages(body, req.headers, res);
          return;
        }

        if (path === "/v1/messages/count_tokens" || path === "/messages/count_tokens") {
          await this._handleAnthropicCountTokens(body, req.headers, res);
          return;
        }

        // Ollama POST endpoints
        if (path === "/api/show") {
          await this._handleOllamaShow(body, res);
          return;
        }

        if (path === "/api/chat") {
          await this._handleOllamaChat(body, req.headers, res);
          return;
        }

        if (path === "/api/generate") {
          await this._handleOllamaGenerate(body, req.headers, res);
          return;
        }
      }

      this._sendJson(res, 404, { error: { message: `Unknown route: ${method} ${path}`, type: "not_found" } });
    } catch (err) {
      const code = Number(err?.statusCode) || 502;
      const errMsg = String(err?.message || err || "proxy_error");
      if (!res.headersSent) {
        if (path === "/v1/messages" || path === "/messages") {
          this._sendJson(
            res,
            code,
            { type: "error", error: { type: code >= 500 ? "api_error" : "invalid_request_error", message: errMsg } },
            { "anthropic-version": String(req.headers["anthropic-version"] || "2023-06-01") }
          );
        } else if (path === "/api/chat" || path === "/api/generate" || path === "/api/show") {
          this._sendJson(res, code, { error: errMsg });
        } else {
          this._sendJson(res, code, {
            error: {
              message: errMsg,
              type: code >= 500 ? "upstream_error" : "invalid_request_error",
            },
          });
        }
      } else {
        try {
          res.end();
        } catch {
          // ignore
        }
      }
    }
  }

  async _ensureDiscoveryFresh() {
    await Promise.all([this.detectLocalBackend(false), this.refreshUpstreamState(false)]);
  }

  async buildHealthPayload(forceRefresh = false) {
    const [local, up] = await Promise.all([
      this.detectLocalBackend(forceRefresh),
      this.refreshUpstreamState(forceRefresh),
    ]);
    const baseUrl = `http://${this.host}:${this.boundPort}`;
    const localTarget = local.found && this._resolveTargetModel("auto", local.kind);
    const activeModel = localTarget || this._resolveTargetModel("auto", "aichat_pow") || null;
    const activeMode = localTarget ? local.kind : activeModel ? "aichat_pow" : "unavailable";
    const activeUrl = localTarget ? local.url : activeModel ? this.upstreamUrl : null;

    return {
      ok: true,
      service: PROXY_SERVICE,
      version: PROXY_VERSION,
      listen: {
        host: this.host,
        port: this.boundPort,
        ollama_port: this.boundOllamaPort,
        base_url: baseUrl,
      },
      active_backend: {
        mode: activeMode,
        url: activeUrl,
        cost: localTarget ? "$0 local" : activeModel ? "$0 PoW or 2 prepaid credits per hosted request" : null,
        model: activeModel,
      },
      local_detection: {
        enabled: this.localEnabled,
        found: local.found,
        url: local.url,
        kind: local.kind,
        models: local.models,
        probed_ports: local.probedPorts,
      },
      upstream: {
        url: this.upstreamUrl,
        reachable: up.reachable,
        service: up.service,
        live_workers: up.liveWorkers,
        models_count: up.models.filter((m) => Number(m.live_workers) > 0).length,
        catalog_url: "/v1/models?include_offline=1",
        free_max_tokens: up.freeMax,
        prepaid_max_tokens: up.prepaidMax,
        default_model: up.defaultModel,
      },
      byok_fallback: {
        mode: this.fallbackMode,
        requires_explicit_provider_key: true,
      },
      additional_routes: {
        paths: Array.from(MEDIA_ROUTES, (route) => "/v1/" + route),
        availability: "Requires a compatible local backend or explicit supported provider key. No Holosol debit.",
      },
      protocols: {
        openai: `${baseUrl}/v1`,
        anthropic: baseUrl,
        openrouter: `${baseUrl}/openrouter/v1`,
        openrouter_api: `${baseUrl}/api/v1`,
        ollama: this.boundOllamaPort ? `http://${this.host}:${this.boundOllamaPort}` : baseUrl,
      },
    };
  }

  // =========================================================================
  // Protocol 1 & 3 Handler: OpenAI / OpenRouter /chat/completions
  // =========================================================================

  async _handleOpenAIChatCompletions(body, reqHeaders, res) {
    if (!Array.isArray(body.messages) || body.messages.length === 0) {
      this._sendJson(res, 400, { error: { message: "messages array is required", type: "invalid_request_error" } });
      return;
    }

    const stream = Boolean(body.stream);
    const messages = normalizeOpenAIMessages(body.messages);
    const openAIReq = {
      model: String(body.model || "aichat/auto"),
      messages,
      stream,
    };
    if (Number.isFinite(body.max_tokens)) openAIReq.max_tokens = Number(body.max_tokens);
    else if (Number.isFinite(body.max_completion_tokens)) openAIReq.max_tokens = Number(body.max_completion_tokens);
    if (Number.isFinite(body.temperature)) openAIReq.temperature = Number(body.temperature);
    if (Number.isFinite(body.top_p)) openAIReq.top_p = Number(body.top_p);
    if (body.stop !== undefined) openAIReq.stop = body.stop;
    if (Array.isArray(body.tools) && body.tools.length > 0) openAIReq.tools = body.tools;
    if (body.tool_choice !== undefined) openAIReq.tool_choice = body.tool_choice;
    if (body.response_format !== undefined) openAIReq.response_format = body.response_format;
    if (stream && body.stream_options) openAIReq.stream_options = body.stream_options;

    const dispatched = await this._dispatchOpenAIChat(openAIReq, reqHeaders);
    const cid = `chatcmpl-aichat-${randHex(8)}`;
    const created = nowUnix();
    const extraHeaders = {
      "X-Aichat-Backend": dispatched.backend,
      "X-Aichat-Model": dispatched.resolvedModel,
      "X-Aichat-Vision": dispatched.visionFallback ? "text-summary" : "passthrough",
    };

    const promptEst = estimatePromptTokens(messages, openAIReq.tools);

    if (stream) {
      res.writeHead(200, {
        ...this._corsHeaders(extraHeaders),
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache",
        Connection: "close",
      });
      const includeUsage = Boolean(body.stream_options?.include_usage);
      let completionChars = 0;
      let sentRole = false;
      let finalUsage = null;
      let finalFinish = "stop";

      for await (const ev of iterateOpenAIUpstreamEvents(dispatched.resp)) {
        if (ev.type === "error") {
          res.write(`data: ${JSON.stringify({ error: { message: ev.error, type: "upstream_error" } })}\n\n`);
          res.write("data: [DONE]\n\n");
          res.end();
          return;
        }
        if (ev.type === "thinking") {
          const delta = sentRole ? { reasoning_content: ev.content } : { role: "assistant", reasoning_content: ev.content };
          sentRole = true;
          res.write(
            `data: ${JSON.stringify({
              id: cid,
              object: "chat.completion.chunk",
              created,
              model: dispatched.resolvedModel,
              choices: [{ index: 0, delta, finish_reason: null }],
            })}\n\n`
          );
        } else if (ev.type === "delta") {
          completionChars += ev.content.length;
          const delta = sentRole ? { content: ev.content } : { role: "assistant", content: ev.content };
          sentRole = true;
          res.write(
            `data: ${JSON.stringify({
              id: cid,
              object: "chat.completion.chunk",
              created,
              model: dispatched.resolvedModel,
              choices: [{ index: 0, delta, finish_reason: null }],
            })}\n\n`
          );
        } else if (ev.type === "tool_call") {
          const tcDelta = {
            index: ev.index,
            ...(ev.id ? { id: ev.id, type: "function" } : {}),
            function: {
              ...(ev.name ? { name: ev.name } : {}),
              ...(ev.arguments_delta ? { arguments: ev.arguments_delta } : {}),
            },
          };
          const delta = sentRole ? { tool_calls: [tcDelta] } : { role: "assistant", tool_calls: [tcDelta] };
          sentRole = true;
          res.write(
            `data: ${JSON.stringify({
              id: cid,
              object: "chat.completion.chunk",
              created,
              model: dispatched.resolvedModel,
              choices: [{ index: 0, delta, finish_reason: null }],
            })}\n\n`
          );
        } else if (ev.type === "done") {
          finalFinish = ev.finish_reason || "stop";
          finalUsage = ev.usage;
        }
      }

      const compEst = Math.max(1, Math.ceil(completionChars / 4));
      const hasRealUsage = finalUsage && (Number(finalUsage.prompt_tokens || 0) > 0 || Number(finalUsage.completion_tokens || 0) > 0);
      const usage = hasRealUsage
        ? finalUsage
        : { prompt_tokens: promptEst, completion_tokens: compEst, total_tokens: promptEst + compEst };

      res.write(
        `data: ${JSON.stringify({
          id: cid,
          object: "chat.completion.chunk",
          created,
          model: dispatched.resolvedModel,
          choices: [{ index: 0, delta: {}, finish_reason: finalFinish }],
        })}\n\n`
      );
      if (includeUsage) {
        res.write(
          `data: ${JSON.stringify({
            id: cid,
            object: "chat.completion.chunk",
            created,
            model: dispatched.resolvedModel,
            choices: [],
            usage,
          })}\n\n`
        );
      }
      res.write("data: [DONE]\n\n");
      res.end();
      return;
    }

    // Non-streaming aggregation
    const agg = await this._collectStream(dispatched.resp, promptEst);
    if (agg.error) {
      this._sendJson(res, 502, { error: { message: agg.error, type: "upstream_error" } }, extraHeaders);
      return;
    }
    const message = { role: "assistant", content: agg.text };
    if (agg.thinking) message.reasoning_content = agg.thinking;
    if (agg.toolCalls.length > 0) {
      message.tool_calls = agg.toolCalls;
      if (!message.content) message.content = null;
    }
    this._sendJson(
      res,
      200,
      {
        id: cid,
        object: "chat.completion",
        created,
        model: dispatched.resolvedModel,
        choices: [{ index: 0, message, finish_reason: agg.finishReason }],
        usage: agg.usage,
      },
      extraHeaders
    );
  }

  // =========================================================================
  // Protocol 1B Handler: OpenAI /v1/responses
  // =========================================================================

  async _handleOpenAIResponses(body, reqHeaders, res) {
    const openAIReq = responsesApiToOpenAI(body);
    if (!openAIReq.messages.length) {
      this._sendJson(res, 400, { error: { message: "input is required", type: "invalid_request_error" } });
      return;
    }

    const stream = Boolean(openAIReq.stream);
    const dispatched = await this._dispatchOpenAIChat(openAIReq, reqHeaders);
    const respId = `resp_${randHex(8)}`;
    const msgId = `msg_${randHex(8)}`;
    const createdAt = nowUnix();
    const promptEst = estimatePromptTokens(openAIReq.messages, openAIReq.tools);
    const extraHeaders = {
      "X-Aichat-Backend": dispatched.backend,
      "X-Aichat-Model": dispatched.resolvedModel,
    };

    if (stream) {
      res.writeHead(200, {
        ...this._corsHeaders(extraHeaders),
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache",
        Connection: "close",
      });
      const writeEv = (name, data) => {
        res.write(`event: ${name}\ndata: ${JSON.stringify(data)}\n\n`);
      };

      const baseResp = {
        id: respId,
        object: "response",
        created_at: createdAt,
        status: "in_progress",
        model: dispatched.resolvedModel,
        output: [],
      };
      writeEv("response.created", { type: "response.created", response: baseResp });
      writeEv("response.in_progress", { type: "response.in_progress", response: baseResp });
      writeEv("response.output_item.added", {
        type: "response.output_item.added",
        output_index: 0,
        item: { id: msgId, type: "message", status: "in_progress", role: "assistant", content: [] },
      });
      writeEv("response.content_part.added", {
        type: "response.content_part.added",
        item_id: msgId,
        output_index: 0,
        content_index: 0,
        part: { type: "output_text", text: "", annotations: [] },
      });

      let fullText = "";
      let finalUsage = null;
      for await (const ev of iterateOpenAIUpstreamEvents(dispatched.resp)) {
        if (ev.type === "delta") {
          fullText += ev.content;
          writeEv("response.output_text.delta", {
            type: "response.output_text.delta",
            item_id: msgId,
            output_index: 0,
            content_index: 0,
            delta: ev.content,
          });
        } else if (ev.type === "done") {
          finalUsage = ev.usage;
        } else if (ev.type === "error") {
          writeEv("error", { type: "error", message: ev.error });
          res.end();
          return;
        }
      }

      const outEst = estimateTokensFromText(fullText);
      const usage = {
        input_tokens: Number(finalUsage?.prompt_tokens || promptEst),
        output_tokens: Number(finalUsage?.completion_tokens || outEst),
        total_tokens: Number(finalUsage?.total_tokens || promptEst + outEst),
      };
      const doneItem = {
        id: msgId,
        type: "message",
        status: "completed",
        role: "assistant",
        content: [{ type: "output_text", text: fullText, annotations: [] }],
      };
      writeEv("response.output_text.done", {
        type: "response.output_text.done",
        item_id: msgId,
        output_index: 0,
        content_index: 0,
        text: fullText,
      });
      writeEv("response.content_part.done", {
        type: "response.content_part.done",
        item_id: msgId,
        output_index: 0,
        content_index: 0,
        part: { type: "output_text", text: fullText, annotations: [] },
      });
      writeEv("response.output_item.done", {
        type: "response.output_item.done",
        output_index: 0,
        item: doneItem,
      });
      writeEv("response.completed", {
        type: "response.completed",
        response: {
          id: respId,
          object: "response",
          created_at: createdAt,
          status: "completed",
          model: dispatched.resolvedModel,
          output: [doneItem],
          output_text: fullText,
          usage,
        },
      });
      res.end();
      return;
    }

    const agg = await this._collectStream(dispatched.resp, promptEst);
    if (agg.error) {
      this._sendJson(res, 502, { error: { message: agg.error, type: "upstream_error" } }, extraHeaders);
      return;
    }

    const output = [];
    if (agg.text || agg.toolCalls.length === 0) {
      output.push({
        id: msgId,
        type: "message",
        status: "completed",
        role: "assistant",
        content: [{ type: "output_text", text: agg.text, annotations: [] }],
      });
    }
    for (const tc of agg.toolCalls) {
      output.push({
        id: `fc_${randHex(6)}`,
        type: "function_call",
        status: "completed",
        call_id: tc.id,
        name: tc.function.name,
        arguments: tc.function.arguments,
      });
    }

    this._sendJson(
      res,
      200,
      {
        id: respId,
        object: "response",
        created_at: createdAt,
        status: "completed",
        model: dispatched.resolvedModel,
        output,
        output_text: agg.text,
        usage: {
          input_tokens: agg.usage.prompt_tokens,
          output_tokens: agg.usage.completion_tokens,
          total_tokens: agg.usage.total_tokens,
        },
      },
      extraHeaders
    );
  }

  // =========================================================================
  // Protocol 2 Handler: Anthropic /v1/messages & /v1/messages/count_tokens
  // =========================================================================

  async _handleAnthropicCountTokens(body, reqHeaders, res) {
    const version = String(reqHeaders["anthropic-version"] || "2023-06-01");
    const openAIReq = anthropicToOpenAI(body);
    const inputTokens = estimatePromptTokens(openAIReq.messages, openAIReq.tools);
    this._sendJson(
      res,
      200,
      { input_tokens: inputTokens },
      { "anthropic-version": version, "request-id": `req_${randHex(8)}` }
    );
  }

  async _handleAnthropicMessages(body, reqHeaders, res) {
    const version = String(reqHeaders["anthropic-version"] || "2023-06-01");
    const reqId = `req_${randHex(8)}`;
    const antHeaders = { "anthropic-version": version, "request-id": reqId };

    if (!Array.isArray(body.messages) || body.messages.length === 0) {
      this._sendJson(
        res,
        400,
        { type: "error", error: { type: "invalid_request_error", message: "messages is required" } },
        antHeaders
      );
      return;
    }

    // Native Anthropic BYOK passthrough if caller supplied a real sk-ant-* key + frontier claude model
    await this.detectLocalBackend(false);
    const byok = this._resolveByokRoute(body.model, reqHeaders);
    if (byok && byok.kind === "byok_anthropic") {
      const upstreamResp = await fetch(byok.url, {
        method: "POST", redirect: "error",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": byok.apiKey,
          "anthropic-version": version,
          ...(reqHeaders["anthropic-beta"] ? { "anthropic-beta": String(reqHeaders["anthropic-beta"]) } : {}),
        },
        body: JSON.stringify({ ...body, model: byok.model }),
      });
      const ct = upstreamResp.headers.get("content-type") || "application/json; charset=utf-8";
      res.writeHead(upstreamResp.status, {
        ...this._corsHeaders({ ...antHeaders, "X-Aichat-Backend": "byok_anthropic", "X-Aichat-Model": byok.model }),
        "Content-Type": ct,
        Connection: "close",
      });
      for await (const chunk of upstreamResp.body) {
        res.write(chunk);
      }
      res.end();
      return;
    }

    const openAIReq = anthropicToOpenAI(body);
    const stream = Boolean(body.stream);
    const promptEst = estimatePromptTokens(openAIReq.messages, openAIReq.tools);

    const dispatched = await this._dispatchOpenAIChat(openAIReq, reqHeaders);
    const msgId = `msg_${randHex(10)}`;
    const outHeaders = {
      ...antHeaders,
      "X-Aichat-Backend": dispatched.backend,
      "X-Aichat-Model": dispatched.resolvedModel,
      "X-Aichat-Vision": dispatched.visionFallback ? "text-summary" : "passthrough",
    };

    if (stream) {
      res.writeHead(200, {
        ...this._corsHeaders(outHeaders),
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache",
        Connection: "close",
      });
      const emit = (eventType, data) => {
        res.write(`event: ${eventType}\ndata: ${JSON.stringify(data)}\n\n`);
      };

      emit("message_start", {
        type: "message_start",
        message: {
          id: msgId,
          type: "message",
          role: "assistant",
          model: dispatched.resolvedModel,
          content: [],
          stop_reason: null,
          stop_sequence: null,
          usage: {
            input_tokens: promptEst,
            output_tokens: 0,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
          },
        },
      });
      emit("ping", { type: "ping" });

      let nextBlockIndex = 0;
      let openTextIndex = -1;
      let openThinkingIndex = -1;
      const toolBlocks = new Map();
      let outputChars = 0;
      let finalFinish = "stop";
      let finalUsage = null;

      const closeTextIfOpen = () => {
        if (openTextIndex !== -1) {
          emit("content_block_stop", { type: "content_block_stop", index: openTextIndex });
          openTextIndex = -1;
        }
      };

      const closeThinkingIfOpen = () => {
        if (openThinkingIndex !== -1) {
          emit("content_block_stop", { type: "content_block_stop", index: openThinkingIndex });
          openThinkingIndex = -1;
        }
      };

      for await (const ev of iterateOpenAIUpstreamEvents(dispatched.resp)) {
        if (ev.type === "error") {
          emit("error", { type: "error", error: { type: "api_error", message: ev.error } });
          res.end();
          return;
        }
        if (ev.type === "thinking") {
          if (openThinkingIndex === -1) {
            closeTextIfOpen();
            openThinkingIndex = nextBlockIndex;
            nextBlockIndex += 1;
            emit("content_block_start", {
              type: "content_block_start",
              index: openThinkingIndex,
              content_block: { type: "thinking", thinking: "" },
            });
          }
          outputChars += ev.content.length;
          emit("content_block_delta", {
            type: "content_block_delta",
            index: openThinkingIndex,
            delta: { type: "thinking_delta", thinking: ev.content },
          });
        } else if (ev.type === "delta") {
          closeThinkingIfOpen();
          if (openTextIndex === -1) {
            openTextIndex = nextBlockIndex;
            nextBlockIndex += 1;
            emit("content_block_start", {
              type: "content_block_start",
              index: openTextIndex,
              content_block: { type: "text", text: "" },
            });
          }
          outputChars += ev.content.length;
          emit("content_block_delta", {
            type: "content_block_delta",
            index: openTextIndex,
            delta: { type: "text_delta", text: ev.content },
          });
        } else if (ev.type === "tool_call") {
          closeThinkingIfOpen();
          closeTextIfOpen();
          let tb = toolBlocks.get(ev.index);
          if (!tb) {
            const idx = nextBlockIndex;
            nextBlockIndex += 1;
            tb = {
              blockIndex: idx,
              id: ev.id || `toolu_${randHex(8)}`,
              name: ev.name || "tool",
            };
            toolBlocks.set(ev.index, tb);
            emit("content_block_start", {
              type: "content_block_start",
              index: tb.blockIndex,
              content_block: { type: "tool_use", id: tb.id, name: tb.name, input: {} },
            });
          }
          if (ev.arguments_delta) {
            outputChars += ev.arguments_delta.length;
            emit("content_block_delta", {
              type: "content_block_delta",
              index: tb.blockIndex,
              delta: { type: "input_json_delta", partial_json: ev.arguments_delta },
            });
          }
        } else if (ev.type === "done") {
          finalFinish = ev.finish_reason || "stop";
          finalUsage = ev.usage;
        }
      }

      closeThinkingIfOpen();
      closeTextIfOpen();
      for (const tb of toolBlocks.values()) {
        emit("content_block_stop", { type: "content_block_stop", index: tb.blockIndex });
      }
      if (nextBlockIndex === 0) {
        emit("content_block_start", {
          type: "content_block_start",
          index: 0,
          content_block: { type: "text", text: "" },
        });
        emit("content_block_stop", { type: "content_block_stop", index: 0 });
      }

      const stopReason = toolBlocks.size > 0 ? "tool_use" : mapFinishReasonToAnthropic(finalFinish);
      const outputTokens = Number(finalUsage?.completion_tokens || Math.max(1, Math.ceil(outputChars / 4)));

      emit("message_delta", {
        type: "message_delta",
        delta: { stop_reason: stopReason, stop_sequence: null },
        usage: { output_tokens: outputTokens },
      });
      emit("message_stop", { type: "message_stop" });
      res.end();
      return;
    }

    // Non-streaming Anthropic response
    const agg = await this._collectStream(dispatched.resp, promptEst);
    if (agg.error) {
      this._sendJson(
        res,
        502,
        { type: "error", error: { type: "api_error", message: agg.error } },
        outHeaders
      );
      return;
    }

    const content = [];
    if (agg.thinking && body.thinking) {
      content.push({ type: "thinking", thinking: agg.thinking });
    }
    if (agg.text || agg.toolCalls.length === 0) {
      content.push({ type: "text", text: agg.text });
    }
    for (const tc of agg.toolCalls) {
      content.push({
        type: "tool_use",
        id: tc.id || `toolu_${randHex(8)}`,
        name: tc.function.name,
        input: safeJsonParse(tc.function.arguments || "{}", {}),
      });
    }

    this._sendJson(
      res,
      200,
      {
        id: msgId,
        type: "message",
        role: "assistant",
        model: dispatched.resolvedModel,
        content,
        stop_reason: agg.toolCalls.length > 0 ? "tool_use" : mapFinishReasonToAnthropic(agg.finishReason),
        stop_sequence: null,
        usage: {
          input_tokens: agg.usage.prompt_tokens,
          output_tokens: agg.usage.completion_tokens,
          cache_creation_input_tokens: 0,
          cache_read_input_tokens: 0,
        },
      },
      outHeaders
    );
  }

  // =========================================================================
  // Protocol 4 Handlers: Ollama (/api/show, /api/chat, /api/generate)
  // =========================================================================

  async _handleOllamaShow(body, res) {
    await this._ensureDiscoveryFresh();
    const found = this._findModel(body.model || body.name || "aichat/auto");
    if (!found) throw requestError(404, "Unknown model.");
    const tag = this._toOllamaTag(found);
    this._sendJson(res, 200, {
      modelfile: `FROM ${found.id}\n` + (found.context_length ? `PARAMETER num_ctx ${found.context_length}\n` : ""),
      parameters: found.context_length ? `num_ctx ${found.context_length}` : "",
      available: found.available, live_workers: found.live_workers,
      free_max_tokens: found.free_max_tokens, prepaid_max_tokens: found.prepaid_max_tokens,
      template: "{{ .Prompt }}",
      details: tag.details,
      model_info: {
        "general.architecture": found.family || null,
        ...(found.family && found.context_length ? { [found.family + ".context_length"]: found.context_length } : {}),
      },
      capabilities: ["completion", "tools", "vision"],
      modified_at: tag.modified_at,
    });
  }

  async _handleOllamaChat(body, reqHeaders, res) {
    if (!Array.isArray(body.messages) || body.messages.length === 0) {
      this._sendJson(res, 400, { error: "messages array is required" });
      return;
    }
    const stream = body.stream !== false;
    const opts = body.options && typeof body.options === "object" ? body.options : {};
    const messages = normalizeOpenAIMessages(body.messages);
    const openAIReq = {
      model: String(body.model || "aichat/auto"),
      messages,
      stream,
    };
    if (Number.isFinite(opts.num_predict)) openAIReq.max_tokens = Number(opts.num_predict);
    if (Number.isFinite(opts.temperature)) openAIReq.temperature = Number(opts.temperature);
    if (Number.isFinite(opts.top_p)) openAIReq.top_p = Number(opts.top_p);
    if (opts.stop) openAIReq.stop = opts.stop;
    if (Array.isArray(body.tools) && body.tools.length > 0) openAIReq.tools = body.tools;

    const startedNs = process.hrtime.bigint();
    const dispatched = await this._dispatchOpenAIChat(openAIReq, reqHeaders);
    const modelOut = dispatched.resolvedModel;
    const promptEst = estimatePromptTokens(messages, openAIReq.tools);
    const extraHeaders = {
      "X-Aichat-Backend": dispatched.backend,
      "X-Aichat-Model": dispatched.resolvedModel,
    };

    if (stream) {
      res.writeHead(200, {
        ...this._corsHeaders(extraHeaders),
        "Content-Type": "application/x-ndjson; charset=utf-8",
        "Cache-Control": "no-cache",
        Connection: "close",
      });
      let outputChars = 0;
      let finalUsage = null;
      let finalFinish = "stop";
      const toolAcc = new Map();

      for await (const ev of iterateOpenAIUpstreamEvents(dispatched.resp)) {
        if (ev.type === "error") {
          res.write(`${JSON.stringify({ error: ev.error, done: true })}\n`);
          res.end();
          return;
        }
        if (ev.type === "delta") {
          outputChars += ev.content.length;
          res.write(
            `${JSON.stringify({
              model: modelOut,
              created_at: nowIso(),
              message: { role: "assistant", content: ev.content },
              done: false,
            })}\n`
          );
        } else if (ev.type === "tool_call") {
          const cur = toolAcc.get(ev.index) || { name: "", args: "" };
          if (ev.name) cur.name = ev.name;
          if (ev.arguments_delta) cur.args += ev.arguments_delta;
          toolAcc.set(ev.index, cur);
        } else if (ev.type === "done") {
          finalFinish = ev.finish_reason || "stop";
          finalUsage = ev.usage;
        }
      }

      const elapsedNs = Number(process.hrtime.bigint() - startedNs);
      const finalMsg = { role: "assistant", content: "" };
      if (toolAcc.size > 0) {
        finalMsg.tool_calls = Array.from(toolAcc.values()).map((tc) => ({
          function: { name: tc.name, arguments: safeJsonParse(tc.args || "{}", {}) },
        }));
      }
      res.write(
        `${JSON.stringify({
          model: modelOut,
          created_at: nowIso(),
          message: finalMsg,
          done: true,
          done_reason: finalFinish,
          total_duration: elapsedNs,
          prompt_eval_count: Number(finalUsage?.prompt_tokens || promptEst),
          eval_count: Number(finalUsage?.completion_tokens || Math.max(1, Math.ceil(outputChars / 4))),
        })}\n`
      );
      res.end();
      return;
    }

    const agg = await this._collectStream(dispatched.resp, promptEst);
    if (agg.error) {
      this._sendJson(res, 502, { error: agg.error }, extraHeaders);
      return;
    }
    const elapsedNs = Number(process.hrtime.bigint() - startedNs);
    const msg = { role: "assistant", content: agg.text };
    if (agg.toolCalls.length > 0) {
      msg.tool_calls = agg.toolCalls.map((tc) => ({
        function: { name: tc.function.name, arguments: safeJsonParse(tc.function.arguments || "{}", {}) },
      }));
    }
    this._sendJson(
      res,
      200,
      {
        model: modelOut,
        created_at: nowIso(),
        message: msg,
        done: true,
        done_reason: agg.finishReason,
        total_duration: elapsedNs,
        prompt_eval_count: agg.usage.prompt_tokens,
        eval_count: agg.usage.completion_tokens,
      },
      extraHeaders
    );
  }

  async _handleOllamaGenerate(body, reqHeaders, res) {
    const prompt = String(body.prompt ?? "");
    const messages = [];
    if (body.system) messages.push({ role: "system", content: String(body.system) });
    const userMsg = { role: "user", content: prompt };
    if (Array.isArray(body.images) && body.images.length > 0) userMsg.images = body.images;
    messages.push(userMsg);

    const stream = body.stream !== false;
    const opts = body.options && typeof body.options === "object" ? body.options : {};
    const normMsgs = normalizeOpenAIMessages(messages);
    const openAIReq = {
      model: String(body.model || "aichat/auto"),
      messages: normMsgs,
      stream,
    };
    if (Number.isFinite(opts.num_predict)) openAIReq.max_tokens = Number(opts.num_predict);
    if (Number.isFinite(opts.temperature)) openAIReq.temperature = Number(opts.temperature);
    if (Number.isFinite(opts.top_p)) openAIReq.top_p = Number(opts.top_p);
    if (opts.stop) openAIReq.stop = opts.stop;

    const startedNs = process.hrtime.bigint();
    const dispatched = await this._dispatchOpenAIChat(openAIReq, reqHeaders);
    const modelOut = dispatched.resolvedModel;
    const promptEst = estimatePromptTokens(normMsgs, null);
    const extraHeaders = {
      "X-Aichat-Backend": dispatched.backend,
      "X-Aichat-Model": dispatched.resolvedModel,
    };

    if (stream) {
      res.writeHead(200, {
        ...this._corsHeaders(extraHeaders),
        "Content-Type": "application/x-ndjson; charset=utf-8",
        "Cache-Control": "no-cache",
        Connection: "close",
      });
      let outputChars = 0;
      let finalUsage = null;
      let finalFinish = "stop";
      for await (const ev of iterateOpenAIUpstreamEvents(dispatched.resp)) {
        if (ev.type === "error") {
          res.write(`${JSON.stringify({ error: ev.error, done: true })}\n`);
          res.end();
          return;
        }
        if (ev.type === "delta") {
          outputChars += ev.content.length;
          res.write(
            `${JSON.stringify({
              model: modelOut,
              created_at: nowIso(),
              response: ev.content,
              done: false,
            })}\n`
          );
        } else if (ev.type === "done") {
          finalFinish = ev.finish_reason || "stop";
          finalUsage = ev.usage;
        }
      }
      const elapsedNs = Number(process.hrtime.bigint() - startedNs);
      res.write(
        `${JSON.stringify({
          model: modelOut,
          created_at: nowIso(),
          response: "",
          done: true,
          done_reason: finalFinish,
          total_duration: elapsedNs,
          prompt_eval_count: Number(finalUsage?.prompt_tokens || promptEst),
          eval_count: Number(finalUsage?.completion_tokens || Math.max(1, Math.ceil(outputChars / 4))),
        })}\n`
      );
      res.end();
      return;
    }

    const agg = await this._collectStream(dispatched.resp, promptEst);
    if (agg.error) {
      this._sendJson(res, 502, { error: agg.error }, extraHeaders);
      return;
    }
    const elapsedNs = Number(process.hrtime.bigint() - startedNs);
    this._sendJson(
      res,
      200,
      {
        model: modelOut,
        created_at: nowIso(),
        response: agg.text,
        done: true,
        done_reason: agg.finishReason,
        total_duration: elapsedNs,
        prompt_eval_count: agg.usage.prompt_tokens,
        eval_count: agg.usage.completion_tokens,
      },
      extraHeaders
    );
  }

  async _collectStream(resp, promptEst) {
    let text = "";
    let thinking = "";
    let finishReason = "stop";
    let usage = null;
    const toolMap = new Map();

    for await (const ev of iterateOpenAIUpstreamEvents(resp)) {
      if (ev.type === "error") {
        return { error: ev.error, text: "", thinking: "", toolCalls: [], finishReason: "error", usage: null };
      }
      if (ev.type === "thinking") {
        thinking += ev.content;
      } else if (ev.type === "delta") {
        text += ev.content;
      } else if (ev.type === "tool_call") {
        const cur = toolMap.get(ev.index) || {
          id: ev.id || `call_${randHex(6)}`,
          type: "function",
          function: { name: "", arguments: "" },
        };
        if (ev.id) cur.id = ev.id;
        if (ev.name) cur.function.name = ev.name;
        if (ev.arguments_delta) cur.function.arguments += ev.arguments_delta;
        toolMap.set(ev.index, cur);
      } else if (ev.type === "done") {
        finishReason = ev.finish_reason || "stop";
        usage = ev.usage;
      }
    }

    const toolCalls = Array.from(toolMap.entries())
      .sort((a, b) => a[0] - b[0])
      .map(([, v]) => v);
    if (toolCalls.length > 0 && finishReason === "stop") finishReason = "tool_calls";
    const compEst = estimateTokensFromText(text + thinking + JSON.stringify(toolCalls));
    const hasRealUsage = usage && (Number(usage.prompt_tokens || 0) > 0 || Number(usage.completion_tokens || 0) > 0);
    const normUsage = hasRealUsage
      ? usage
      : {
          prompt_tokens: promptEst,
          completion_tokens: compEst,
          total_tokens: promptEst + compEst,
        };
    return { error: null, text, thinking, toolCalls, finishReason, usage: normUsage };
  }

  // =========================================================================
  // Lifecycle: start() / stop()
  // =========================================================================

  async start() {
    this.mainServer = http.createServer((req, res) => {
      this.handleRequest(req, res, { isOllamaListener: false });
    });

    await new Promise((resolve, reject) => {
      this.mainServer.once("error", reject);
      this.mainServer.listen(this.port, this.host, () => {
        const addr = this.mainServer.address();
        this.boundPort = typeof addr === "object" && addr ? addr.port : this.port;
        resolve();
      });
    });

    if (this.ollamaPort && this.ollamaPort !== this.boundPort) {
      this.ollamaServer = http.createServer((req, res) => {
        this.handleRequest(req, res, { isOllamaListener: true });
      });
      await new Promise((resolve, reject) => {
        this.ollamaServer.once("error", reject);
        this.ollamaServer.listen(this.ollamaPort, this.host, () => {
          const addr = this.ollamaServer.address();
          this.boundOllamaPort = typeof addr === "object" && addr ? addr.port : this.ollamaPort;
          resolve();
        });
      });
    }

    const health = await this.buildHealthPayload(true);
    return health;
  }

  async stop() {
    const closeOne = (srv) =>
      new Promise((resolve) => {
        if (!srv) return resolve();
        srv.close(() => resolve());
      });
    await Promise.all([closeOne(this.mainServer), closeOne(this.ollamaServer)]);
    this.mainServer = null;
    this.ollamaServer = null;
  }
}

// ===========================================================================
// Copy-Paste Env Var Formatter & CLI Entrypoint
// ===========================================================================

export function formatEnvSnippet(target, { host = DEFAULT_HOST, port = DEFAULT_PORT, ollamaPort = null } = {}) {
  const base = `http://${host}:${port}`;
  const ollamaBase = ollamaPort ? `http://${host}:${ollamaPort}` : base;
  const t = String(target || "all").toLowerCase();

  const snippets = {
    "claude-code": `export ANTHROPIC_BASE_URL=${base}\nexport ANTHROPIC_API_KEY=aichat\nexport ANTHROPIC_MODEL=aichat/auto\n# Launch: claude --model aichat/auto`,
    cursor: `OpenAI Base URL: ${base}/v1\nAPI Key: aichat\nModel: aichat/auto`,
    cline: `API Provider: OpenAI Compatible\nBase URL: ${base}/v1\nAPI Key: aichat\nModel ID: aichat/auto`,
    "open-webui": `export OPENAI_API_BASE_URL=${base}/v1\nexport OPENAI_API_KEY=aichat\nexport OLLAMA_BASE_URL=${ollamaBase}`,
    codex: `export OPENAI_BASE_URL=${base}/v1\nexport OPENAI_API_KEY=aichat\n# Launch: OPENAI_BASE_URL=${base}/v1 OPENAI_API_KEY=aichat codex -m aichat/auto`,
    aider: `export OPENAI_API_BASE=${base}/v1\nexport OPENAI_API_KEY=aichat\n# Launch: aider --model openai/aichat/auto`,
    ollama: `export OLLAMA_HOST=${ollamaBase}`,
    openrouter: `export OPENROUTER_BASE_URL=${base}/openrouter/v1\nexport OPENROUTER_API_KEY=aichat`,
  };

  if (t !== "all" && snippets[t]) {
    return snippets[t];
  }
  return [
    `# Claude Code`,
    `export ANTHROPIC_BASE_URL=${base}`,
    `export ANTHROPIC_API_KEY=aichat`,
    `export ANTHROPIC_MODEL=aichat/auto`,
    ``,
    `# OpenAI / Cursor / Cline / Continue / Zed / Open WebUI / Codex CLI`,
    `export OPENAI_BASE_URL=${base}/v1`,
    `export OPENAI_API_KEY=aichat`,
    ``,
    `# Aider`,
    `export OPENAI_API_BASE=${base}/v1`,
    ``,
    `# OpenRouter`,
    `export OPENROUTER_BASE_URL=${base}/openrouter/v1`,
    `export OPENROUTER_API_KEY=aichat`,
    ``,
    `# Ollama`,
    `export OLLAMA_HOST=${ollamaBase}`,
  ].join("\n");
}

function printBanner(health) {
  const base = health.listen.base_url;
  const ollamaBase = health.listen.ollama_port ? `http://${health.listen.host}:${health.listen.ollama_port}` : base;
  const backendSummary =
    health.active_backend.mode === "aichat_pow"
      ? `${health.upstream.url} (free PoW up to ${health.upstream.free_max_tokens} output tokens, ${health.upstream.live_workers} live workers, default ${health.active_backend.model})`
      : !health.active_backend.model ? "No live backend. See /v1/models?include_offline=1."
      : `${health.active_backend.url} (${health.active_backend.mode}, $0 local, model ${health.active_backend.model})`;

  const lines = [
    ``,
    `aichat.fyi universal desktop proxy v${PROXY_VERSION}`,
    `Listen:    ${base}${health.listen.ollama_port ? ` (+ Ollama port ${ollamaBase})` : ""}`,
    `Backend:   ${backendSummary}`,
    `Protocols: OpenAI (/v1) | Anthropic (/v1/messages) | OpenRouter (/openrouter/v1, /api/v1) | Ollama (/api/*)`,
    ``,
    `Copy-paste setup:`,
    `  Claude Code:  ANTHROPIC_BASE_URL=${base} ANTHROPIC_API_KEY=aichat claude --model aichat/auto`,
    `  OpenAI apps:  OPENAI_BASE_URL=${base}/v1 OPENAI_API_KEY=aichat`,
    `  Codex CLI:    OPENAI_BASE_URL=${base}/v1 OPENAI_API_KEY=aichat codex -m aichat/auto`,
    `  Aider:        OPENAI_API_BASE=${base}/v1 OPENAI_API_KEY=aichat aider --model openai/aichat/auto`,
    `  OpenRouter:   OPENROUTER_BASE_URL=${base}/openrouter/v1`,
    `  Ollama:       OLLAMA_HOST=${ollamaBase}`,
    `  Health check: curl -s ${base}/health`,
    ``,
  ];
  process.stdout.write(lines.join("\n"));
}

function parseCliArgs(argv) {
  const opts = {
    host: DEFAULT_HOST,
    port: DEFAULT_PORT,
    ollamaPort: null,
    upstreamUrl: process.env.AICHAT_UPSTREAM_URL || process.env.AICHAT_BASE_URL || DEFAULT_UPSTREAM,
    localUrl: "",
    localEnabled: true,
    localPorts: [...DEFAULT_LOCAL_PORTS],
    fallbackMode: "auto",
    defaultModel: "",
    printEnv: "",
    quiet: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${a}`);
      i += 1;
      return argv[i];
    };
    if (a === "--help" || a === "-h") opts.help = true;
    else if (a === "--host") opts.host = next();
    else if (a === "--port" || a === "-p") opts.port = Number(next());
    else if (a === "--ollama-port") opts.ollamaPort = Number(next());
    else if (a === "--upstream") opts.upstreamUrl = next();
    else if (a === "--local-url") opts.localUrl = next();
    else if (a === "--local-ports") opts.localPorts = next().split(",").map((x) => Number(x.trim())).filter(Boolean);
    else if (a === "--no-local") opts.localEnabled = false;
    else if (a === "--fallback") opts.fallbackMode = next();
    else if (a === "--default-model") opts.defaultModel = next();
    else if (a === "--quiet" || a === "-q") opts.quiet = true;
    else if (a === "--print-env") {
      const maybe = argv[i + 1];
      if (maybe && !maybe.startsWith("-")) {
        i += 1;
        opts.printEnv = maybe;
      } else {
        opts.printEnv = "all";
      }
    }
  }
  return opts;
}

function printHelp() {
  const txt = [
    `aichat.fyi universal localhost desktop AI API proxy v${PROXY_VERSION}`,
    ``,
    `Usage:`,
    `  curl -fsSL https://aichat.fyi/proxy.mjs | node --input-type=module -`,
    `  node proxy.mjs [options]`,
    ``,
    "aichat/auto and openrouter/auto choose your local model first, then a live hosted model.",
    "GET /v1/models lists live models. Add ?include_offline=1 for all catalog rows.",
    "Hosted free PoW supports up to 512 output tokens. Check /v1/models for current limits.",
    "Send X-Holosol-Session with an hs_ key per hosted chat request to use 2 shared RPC/chat credits.",
    "At https://holosol.xyz/pricing, $1 by card buys 20,000 credits or 10,000 standard calls total.",
    "Third-party provider credits are separate. Pass provider keys only on explicit provider requests.",
    "Embeddings, image generation and audio require a compatible local backend or explicit provider key.",
    "",
    `Options:`,
    `  --host <addr>           Bind address (default: 127.0.0.1)`,
    `  --port <num>            Main proxy port (default: 4141)`,
    `  --ollama-port <num>     Optional second listener for apps expecting Ollama on 11434`,
    `  --upstream <url>        Hosted gateway URL (default: https://aichat.fyi)`,
    `  --local-url <url>       Explicit local llama-server / Ollama URL to prefer`,
    `  --local-ports <csv>     Local ports to auto-probe (default: 8080,8089,11434)`,
    `  --no-local              Skip local auto-detection and route straight to aichat.fyi`,
    `  --fallback <mode>       Per-request BYOK: auto | openrouter | none (default: auto)`,
    `  --default-model <id>    Override default model ID`,
    `  --print-env [target]    Print env setup (all|claude-code|cursor|cline|open-webui|codex|aider|ollama|openrouter)`,
    `  --quiet                 Suppress startup banner`,
    `  --help                  Show this help message`,
    ``,
  ].join("\n");
  process.stdout.write(txt);
}

async function runCli() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    return;
  }
  if (opts.printEnv) {
    process.stdout.write(formatEnvSnippet(opts.printEnv, opts) + "\n");
    return;
  }

  const proxy = new UniversalDesktopProxy(opts);
  const health = await proxy.start();
  if (!opts.quiet) {
    printBanner(health);
  }

  const shutdown = async () => {
    await proxy.stop();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

function isDirectCliRun() {
  if (import.meta.url.includes("[eval")) return true;
  const arg1 = process.argv[1];
  if (!arg1 || arg1 === "-") return false;
  try {
    return import.meta.url === pathToFileURL(fs.realpathSync(arg1)).href;
  } catch {
    return false;
  }
}

if (isDirectCliRun()) {
  runCli().catch((err) => {
    process.stderr.write(`[aichat-proxy] fatal: ${err?.message || err}\n`);
    process.exit(1);
  });
}
