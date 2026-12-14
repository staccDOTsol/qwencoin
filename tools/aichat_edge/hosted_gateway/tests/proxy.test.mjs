import test from "node:test";
import assert from "node:assert/strict";
import { UniversalDesktopProxy, DEFAULT_CATALOG } from "../proxy.mjs";

const id = DEFAULT_CATALOG[0].id;
const mockKey = "hs_local_fixture_only";
const providerKey = "sk-proj-fixture-only-unusable";
const chat = (model) => ({ model, messages: [{ role: "user", content: "test" }] });

async function fixture(t, { local = false, live = true, fail = 0, ...options } = {}) {
  const network = globalThis.fetch;
  const calls = [];
  // Only the loopback proxy uses real HTTP. Every backend is simulated.
  globalThis.fetch = async (url, opts) => {
    const u = new URL(url);
    const localBackend = u.hostname === "127.0.0.1";
    const headers = new Headers(opts.headers);
    calls.push({ url, opts, headers });
    if (u.pathname === "/health") return Response.json({ service: "fake", pool: { ws_workers: live ? 1 : 0 } });
    if (u.pathname === "/v1/models") {
      return Response.json({ data: localBackend ? [{ id: "local-model:latest" }] : [{ id, live_workers: live ? 1 : 0, quant: "IQ4_NL", gguf_size_gib: 6.29, free_max_tokens: 512, prepaid_max_tokens: 512 }] });
    }
    if (u.pathname === "/v1/pow-challenge") return Response.json({ challenge: "test", bits: 1 });
    if (fail) return Response.json({ error: mockKey, pow_challenge: { challenge: "replay", bits: 1 } }, { status: fail });
    if (u.pathname.endsWith("/chat/completions")) return Response.json({ choices: [{ message: { content: "hello" }, finish_reason: "stop" }] });
    if (u.pathname.endsWith("/audio/speech")) return new Response(Uint8Array.of(0, 255, 13), { headers: { "content-type": "audio/mpeg" } });
    return Response.json({ ok: true });
  };
  const proxy = new UniversalDesktopProxy({ upstreamUrl: "https://aichat.fyi", localEnabled: local, localPorts: [8080], port: 0, ...options });
  t.after(async () => { globalThis.fetch = network; await proxy.stop(); });
  const { listen } = await proxy.start();
  const call = (path, headers = {}, body) => {
    assert.ok(path.startsWith("/"));
    const opts = body === undefined ? { headers } : body instanceof FormData
      ? { method: "POST", body, headers }
      : { method: "POST", body: JSON.stringify(body), headers: { "Content-Type": "application/json", ...headers } };
    return network(listen.base_url + path, opts);
  };
  return { calls, call, posts: () => calls.filter((c) => c.opts.method === "POST") };
}

test("aliases expose the same live model, honest metadata, catalog, and key status", async (t) => {
  const { call } = await fixture(t);
  for (const base of ["/api/v1", "/openrouter/v1"]) {
    const { data } = await (await call(base + "/models")).json();
    assert.ok(data.every((m) => m.available));
    assert.equal(data[0].pricing.request, "0.0001");
    assert.equal(data[0].free_max_tokens, 512);
    assert.equal(data[0].prepaid_credits_per_call, 2);
    assert.equal(data.find((m) => m.id === "openrouter/auto").resolved_model, id);
    const endpoints = await (await call(base + "/endpoints")).json();
    assert.equal(endpoints.data.endpoints.length, 1);
    assert.equal(endpoints.data.endpoints[0].quantization, "IQ4_NL");
    assert.equal((await call(base + "/models/" + encodeURIComponent(id) + "/endpoints")).status, 200);
    const key = await (await call(base + "/key", { "x-holosol-session": mockKey })).json();
    assert.equal(key.data.prepaid_detected, true);
    assert.equal(key.data.verified, false);
    assert.ok(!JSON.stringify(key).includes(mockKey));
    const provider = await (await call(base + "/provider-models")).json();
    assert.equal(provider.data[0].pricing[0].cost_usd, "0.0001");
  }
  const all = await (await call("/v1/models?include_offline=1")).json();
  assert.equal(all.data.filter((m) => !m.is_alias && !m.available).length, 3);
  const tags = await (await call("/api/tags")).json();
  assert.equal(tags.models.length, 1);
  assert.equal(tags.models[0].details.quantization_level, "IQ4_NL");
  assert.equal(tags.models[0].size, Math.round(6.29 * 1024 ** 3));
});

test("unknown and offline models never become another model", async (t) => {
  const { call, posts } = await fixture(t, { live: false });
  for (const [model, status] of [["qwen3:4b", 503], ["gpt-4o", 404], ["openrouter/auto", 503], ["staccs/unknown", 404]]) {
    assert.equal((await call("/api/v1/chat/completions", {}, chat(model))).status, status);
  }
  assert.equal(posts().length, 0);
  assert.deepEqual((await (await call("/v1/models")).json()).data, []);
  assert.deepEqual((await (await call("/api/ps")).json()).models, []);
});

test("auto uses local first without any secret, exact hosted alias honors prepaid selection", async (t) => {
  const { call, calls, posts } = await fixture(t, { local: true });
  const headers = { authorization: "Bearer " + mockKey };
  const local = await call("/openrouter/v1/chat/completions", headers, chat("openrouter/auto"));
  assert.equal(local.status, 200);
  assert.equal((await local.json()).model, "local-model:latest");
  assert.ok(calls.every((c) => !c.headers.has("authorization") && !c.headers.has("x-holosol-session")));
  const paid = await call("/v1/chat/completions", headers, chat("qwen3.5:9b"));
  assert.equal(paid.status, 200);
  assert.equal((await paid.json()).model, id);
  const { url, opts, headers: sent } = posts().at(-1);
  assert.equal(url, "https://aichat.fyi/v1/chat/completions");
  assert.equal(opts.redirect, "error");
  assert.equal(sent.get("x-holosol-session"), mockKey);
  assert.equal(sent.has("authorization"), false);
  assert.equal(sent.has("x-qwencoin-work"), false);
  assert.equal(posts().length, 2);
});

for (const fail of [402, 422]) test("no paid replays or key exposure after HTTP " + fail, async (t) => {
  const { call, posts } = await fixture(t, { fail });
  const body = { model: id, messages: [{ role: "user", content: [{ type: "image_url", image_url: { url: "data:image/png;base64,AA==" } }] }] };
  const response = await call("/v1/chat/completions", { "x-holosol-session": mockKey }, body);
  assert.equal(response.status, fail);
  assert.ok(!(await response.text()).includes(mockKey));
  assert.equal(posts().length, 1);
});

test("a custom upstream cannot receive prepaid credentials", async (t) => {
  const { call, posts } = await fixture(t, { upstreamUrl: "https://proxy.invalid" });
  assert.equal((await call("/v1/chat/completions", { "x-api-key": mockKey }, chat(id))).status, 400);
  assert.equal(posts().length, 0);
});

test("local media forwards raw binary and multipart bodies and strips inbound auth", async (t) => {
  const { call, posts } = await fixture(t, { local: true });
  const headers = { Authorization: "Bearer aichat" };
  for (const endpoint of ["/api/v1/embeddings", "/openrouter/v1/images/generations"]) {
    assert.equal((await call(endpoint, headers, { model: "local-model", input: "a" })).status, 200);
  }
  const sound = await call("/v1/audio/speech", headers, { model: "local-model", input: "a" });
  assert.equal(sound.headers.get("content-type"), "audio/mpeg");
  assert.deepEqual(new Uint8Array(await sound.arrayBuffer()), Uint8Array.of(0, 255, 13));
  for (const endpoint of ["transcriptions", "translations"]) {
    const form = new FormData();
    form.append("file", new Blob([Uint8Array.of(0, 127, 255)]), "fixture.wav");
    form.append("model", "local");
    assert.equal((await call("/v1/audio/" + endpoint, headers, form)).status, 200);
    assert.ok(posts().at(-1).opts.body.includes(Buffer.from([0, 127, 255])));
  }
  assert.equal(posts().length, 5);
  assert.ok(posts().every(({ url, headers }) => url.startsWith("http://127.0.0.1:8080/") && !headers.has("authorization")));
});

test("media requires support or explicit BYOK, never a prepaid debit or third-party fallback", async (t) => {
  const { call, posts } = await fixture(t);
  const payload = { model: "text-embedding-3-small", input: "test" };
  assert.equal((await call("/v1/embeddings", {}, payload)).status, 501);
  assert.equal((await call("/v1/embeddings", { "x-holosol-session": mockKey }, payload)).status, 400);
  const headers = { authorization: "Bearer " + providerKey };
  assert.equal((await call("/v1/embeddings", headers, { ...payload, model: id })).status, 400);
  assert.equal((await call("/v1/embeddings", headers, payload)).status, 200);
  assert.equal(posts().length, 1);
  assert.equal(posts()[0].url, "https://api.openai.com/v1/embeddings");
  assert.equal(posts()[0].headers.get("authorization"), headers.authorization);
  assert.equal(posts()[0].opts.redirect, "error");
});

test("fallback none never routes to labs, even with an explicit key", async (t) => {
  const { call, posts } = await fixture(t, { fallbackMode: "none" });
  const headers = { authorization: "Bearer " + providerKey };
  assert.equal((await call("/v1/audio/speech", headers, { model: "tts-1" })).status, 501);
  assert.equal((await call("/v1/chat/completions", headers, chat("gpt-4o"))).status, 404);
  assert.equal(posts().length, 0);
});

test("auto and staccs aliases never consume provider keys, explicit GPT passthrough does", async (t) => {
  const { call, posts } = await fixture(t);
  const headers = { authorization: "Bearer sk-or-fixture-only-unusable" };
  for (const model of ["openrouter/auto", "aichat/auto", "staccs/qwen3.5-9b"]) {
    const response = await call("/api/v1/chat/completions", headers, chat(model));
    assert.equal(response.status, 200);
    assert.equal((await response.json()).model, id);
    assert.equal(posts().at(-1).url, "https://aichat.fyi/v1/chat/completions");
    assert.equal(posts().at(-1).headers.has("authorization"), false);
    assert.ok(posts().at(-1).headers.has("x-qwencoin-work"));
  }
  const lab = await call("/v1/chat/completions", { authorization: "Bearer " + providerKey }, chat("gpt-4o"));
  assert.equal(lab.status, 200);
  assert.equal(posts().at(-1).url, "https://api.openai.com/v1/chat/completions");
  assert.equal(posts().at(-1).opts.redirect, "error");
});

test("an unsupported local media endpoint never sends user data to a remote fallback", async (t) => {
  const { call, posts } = await fixture(t, { local: true, fail: 404 });
  const res = await call("/v1/audio/speech", {}, { input: "test", model: "voice" });
  assert.equal(res.status, 501);
  assert.equal(posts().length, 1);
  assert.ok(posts()[0].url.startsWith("http://127.0.0.1:8080/"));
});
