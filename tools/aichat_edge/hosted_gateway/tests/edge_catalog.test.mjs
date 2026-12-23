import assert from "node:assert/strict";
import { after, beforeEach, test } from "node:test";
import worker from "../edge_worker/src/worker.js";
import { DEFAULT_MODELS } from "../edge_worker/src/generated_assets.js";

const primary = DEFAULT_MODELS.find((m) => m.id.includes("Qwen3.5-9B"));
const small = DEFAULT_MODELS.find((m) => m.id.includes("Qwen3-4B"));
const messages = [{ role: "user", content: "test" }];
const originalFetch = globalThis.fetch;
let pool, calls;
beforeEach(() => {
  pool = [{ ...primary, live_workers: 1 }];
  calls = [];
  globalThis.fetch = async (url, init = {}) => {
    const { pathname, hostname } = new URL(url instanceof Request ? url.url : url);
    calls.push({ pathname, hostname, body: init.body });
    if (pathname === "/v1/models") {
      if (!pool) throw new Error("pool unavailable");
      return Response.json({ data: pool });
    }
    if (pathname === "/v1/chat/completions") {
      return Response.json({ model: JSON.parse(init.body).model, choices: [{ message: { content: "ok" } }] });
    }
    if (pathname === "/api/v1/orderbook") return Response.json({ origin: true });
    if (pathname === "/health") return Response.json({ pool: { ws_workers: 1 } });
    if (pathname.startsWith("/pulse")) return Response.json({ slot: 100 });
    return Response.json({}, { status: 503 });
  };
});
after(() => { globalThis.fetch = originalFetch; });

function run(path, body, headers = {}, method = body ? "POST" : "GET") {
  return worker.fetch(new Request("https://aichat.fyi" + path, {
    method, headers: { "content-type": "application/json", ...headers },
    body: body ? JSON.stringify(body) : undefined,
  }), {}, { waitUntil() {} });
}
async function get(path) {
  const response = await run(path);
  assert.equal(response.status, 200);
  return response.json();
}

test("pricing keeps the token budget explanation without the retired fee sentence", async () => {
  const response = await run("/pricing", null, { accept: "text/html" });
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type"), /^text\/html/);
  const html = await response.text();
  assert.match(html, /Longer text uses 512-token continuations\. Tool calls end the reply\./);
  const text = html.replace(/<[^>]+>/g, "").replace(/&nbsp;/gi, " ");
  assert.doesNotMatch(text, /external\s+model\s+fees\s+are\s+separate/i);
  assert.equal(calls.some(({ body }) => body), false);
});

test("only live weights are served by default, with the full registered set explicitly discoverable", async () => {
  const { data, catalog_url } = await get("/v1/models");
  assert.deepEqual(data.map((m) => m.id), [primary.id]);
  assert.equal(data[0].availability, "live");
  assert.equal(data[0].pricing.request, "0.0001");
  assert.equal(data[0].free_tier.price_usd, "0");
  assert.equal(data[0].free_max_tokens, 512);
  assert.equal(data[0].prepaid_max_tokens, 4096);
  assert.equal(data[0].max_completion_tokens, 512);
  assert.match(catalog_url, /include_offline=1/);
  const full = await get("/v1/models?include_offline=1");
  assert.equal(full.data.length, DEFAULT_MODELS.length);
  for (const offline of full.data.slice(1)) {
    assert.equal(offline.live_workers, 0);
    assert.equal(offline.available, false);
    assert.equal(offline.availability, "offline");
    assert.equal(offline.routed_fallback_model, undefined);
  }
  assert.equal((await get("/v1/models/qwen3:4b")).id, small.id);
  assert.equal((await run("/v1/models/fake")).status, 404);
  assert.equal((await run("/v1/models/%zz")).status, 400);
});

test("OpenRouter aliases agree on availability, quantization, prices, limits and provider data", async () => {
  for (const base of ["/openrouter/v1", "/api/v1"]) {
    const { data } = await get(base + "/models");
    assert.deepEqual(data.map((m) => m.id), [primary.id, "aichat/auto", "openrouter/auto"]);
    assert.equal(data[1].resolved_model, primary.id);
    assert.equal(data[0].top_provider.max_completion_tokens, data[0].free_max_tokens);
    const { endpoints } = (await get(base + "/endpoints")).data;
    assert.equal(endpoints.length, DEFAULT_MODELS.length);
    assert.equal(endpoints.filter((ep) => ep.status === 0).length, 1);
    assert.equal(endpoints[0].quantization, primary.quant);
    assert.equal(endpoints[0].pricing.request, "0.0001");
    assert.equal(endpoints[0].uptime_last_30m, undefined);
    assert.equal((await get(base + "/models/qwen3:4b/endpoints")).data.endpoints[0].status, -1);
    const { data: providers } = await get(base + "/provider-models");
    assert.equal(providers.length, 1);
    assert.equal(providers[0].id, primary.id);
    assert.equal(providers[0].pricing[0].cost_usd, "0.0001");
    assert.equal(providers[0].output_modalities[0].pricing[0].cost_usd, "0");
    assert.equal((await run(base + "/endpoints", null, {}, "OPTIONS")).status, 204);
  }
  for (const path of ["/api/tags", "/api/ps"]) {
    const { models } = await get(path);
    assert.equal(models.length, 1);
    assert.equal(models[0].details.quantization_level, primary.quant);
    assert.equal(models[0].size, Math.round(primary.gguf_size_gib * 1024 ** 3));
    assert.equal(models[0].model, primary.id);
  }
});

test("auto selects an idle live model and never overrides an explicit hosted choice", async () => {
  pool.push({ ...small, live_workers: 1, idle_workers: 1 });
  for (const model of ["auto", "openrouter/auto", "aichat/auto", undefined, "qwen3.5:9b"]) {
    const res = await run("/api/v1/chat/completions", { model, messages }, { "x-qwencoin-work": "offline-fixture" });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).model, model === "qwen3.5:9b" ? primary.id : small.id);
  }
});

test("offline and unknown requests stop before key debit or downstream inference", async () => {
  for (const [path, args] of [
    ["/api/v1/chat/completions", { messages }],
    ["/v1/chat/completions", { messages }],
    ["/v1/responses", { input: "test" }],
    ["/v1/messages", { messages }],
    ["/api/chat", { messages }],
    ["/api/generate", { prompt: "test" }],
  ]) {
    for (const [model, status] of [["qwen3:4b", 503], ["unsupported/vendor", 404]]) {
      const res = await run(path, { ...args, model }, { "X-Holosol-Session": "hs_unit_test_demo" });
      assert.equal(res.status, status, path);
      assert.deepEqual((await res.json()).error.available_models, [primary.id]);
    }
  }
  assert.ok(calls.every((c) => c.pathname === "/v1/models"));
});

test("a missing or empty origin never revives a bundled worker", async () => {
  for (pool of [null, []]) {
    assert.deepEqual((await get("/v1/models")).data, []);
    assert.deepEqual((await get("/api/v1/models")).data, []);
    assert.deepEqual((await get("/api/ps")).models, []);
    assert.equal((await run("/v1/chat/completions", { messages })).status, 503);
  }
});

test("key inspection never charges, aliases preserve the exchange, unsupported shapes return useful errors", async () => {
  for (const path of ["/api/v1/key", "/openrouter/v1/key"]) {
    const session = "hs_unit_test_demo";
    const response = await run(path, null, { Authorization: "Bearer " + session });
    const { data } = await response.json();
    assert.equal(data.holosol_key_detected, true);
    assert.equal(data.verified, false);
    assert.equal(data.usage, null);
    assert.equal(data.rate_limit, null);
    assert.equal(JSON.stringify(data).includes(session), false);
    assert.equal((await run(path, null, {}, "OPTIONS")).status, 204);
    assert.equal(await (await run(path, null, {}, "HEAD")).text(), "");
  }
  for (const path of ["/v1/embeddings", "/api/v1/audio/transcriptions", "/openrouter/v1/images/generations"]) {
    const res = await run(path, {});
    assert.equal(res.status, 501);
    assert.ok((await res.json()).supported_endpoints.includes("/v1/chat/completions"));
  }
  assert.equal(calls.length, 0);
  assert.deepEqual(await get("/api/v1/orderbook"), { origin: true });
});
