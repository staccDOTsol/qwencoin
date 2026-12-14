import assert from "node:assert/strict";
import { afterEach, beforeEach, test } from "node:test";
import worker from "../edge_worker/src/worker.js";
import { DEFAULT_MODELS } from "../edge_worker/src/generated_assets.js";

const trusted = DEFAULT_MODELS.find(m => m.id.includes("Qwen3.5-9B")).id;
const independent = DEFAULT_MODELS.find(m => m.id.includes("Qwen3-4B")).id;
const messages = [{ role: "user", content: "fixture" }];
const originalFetch = globalThis.fetch;
const path = "/v1/chat/completions";
let state;
beforeEach(() => {
  state = {
    health: {
      ok: true, service: "qwencoin-hosted-gateway",
      worker_auth: { fail_closed: true, community_lane: {
        enabled: true, auth: "bip340_signed_self_enroll", routing: "explicit_opt_in",
        signed_hello_required: true, max_workers: 2,
      } },
      pool: { http_upstreams: 0, workers: [{
        lane: "community", state: "verified", models: [independent], worker_id: "private-fixture-id",
      }] },
    },
    community: true, trusted: 1, independent: 1,
    reads: [], attempts: [], jobs: [], billing: [], background: [],
  };
  globalThis.fetch = async (input, init = {}) => {
    const u = new URL(input instanceof Request ? input.url : input);
    state.attempts.push(u.hostname + u.pathname);
    if (u.pathname === "/v1/models") {
      const optedIn = u.searchParams.get("community") === "1";
      state.reads.push({ query: u.search, headers: new Headers(init.headers) });
      const community = optedIn && state.community;
      const data = [
        { id: trusted, live_workers: state.trusted, trusted_workers: state.trusted, community_workers: 0 },
        { id: independent, trusted_workers: 0, community_workers: state.independent,
          live_workers: community || state.badScope ? 1 : 0, idle_workers: 1,
          fastest_worker_id: "private-fixture-id" },
      ];
      return Response.json({ community, data });
    }
    if (u.pathname === "/health") return Response.json(state.health);
    if (u.pathname === path) {
      const body = JSON.parse(init.body);
      state.jobs.push(body);
      return Response.json({ model: body.model, choices: [{ message: { role: "assistant", content: "ok" }, finish_reason: "stop" }] });
    }
    return Response.json({}, { status: 503 });
  };
});
afterEach(async () => {
  try { await Promise.allSettled(state.background); }
  finally { globalThis.fetch = originalFetch; }
});

function call(route, body, headers = {}) {
  const request = new Request("https://aichat.fyi" + route, {
    method: body ? "POST" : "GET",
    headers: { "content-type": "application/json", "X-Qwencoin-Work": "offline-fixture:0", ...headers },
    body: body && JSON.stringify(body),
  });
  return worker.fetch(request, { HOLOSOL_BILLING: {
    check() { state.billing.push("check"); return { valid: true, remaining: 20, cost: 2 }; },
    consume() { state.billing.push("consume"); return { valid: true }; },
  } }, { waitUntil(promise) { state.background.push(promise); } });
}

test("private catalogs exclude community-only weights, even on malformed or duplicate opt-ins", async () => {
  state.badScope = true;
  for (const query of ["", "?community=0", "?community=yes", "?community=1&community=true"]) {
    const result = await (await call("/v1/models" + query)).json();
    assert.equal(result.community, false);
    assert.deepEqual(result.data.map(m => m.id), [trusted]);
    assert.equal(state.reads.at(-1).query, "");
  }
  const full = await (await call("/v1/catalog")).json();
  const model = full.data.find(m => m.id === independent);
  assert.equal(model.requires_community_consent, true);
  assert.equal(model.live_workers, 0);
  assert.equal(model.available, false);
  assert.equal(JSON.stringify(full).includes("private-fixture-id"), false);
});

test("explicit discovery scopes all list, detail, OpenRouter and Ollama views to verified capacity", async () => {
  for (const route of ["/v1/models", "/v1/catalog", "/api/v1/models", "/openrouter/v1/models", "/api/v1/provider-models", "/api/tags"]) {
    const response = await call(route + "?community=true&ignored=secret");
    assert.match(response.headers.get("cache-control"), /no-store/);
    const result = await response.json();
    assert.equal(result.community, true, route);
    const row = (result.data || result.models).find(m => (m.id || m.model) === independent);
    assert.equal(row.live_workers, 1);
    assert.equal(row.requires_community_consent, true);
    assert.equal(state.reads.at(-1).query, "?community=1");
    assert.equal(state.reads.at(-1).headers.has("X-Qwencoin-Work"), false);
    assert.equal(JSON.stringify(result).includes("private-fixture-id"), false);
  }
  const detail = await (await call("/v1/models/qwen3:4b?community=1")).json();
  assert.equal(detail.trusted_workers, 0);
  assert.equal(detail.community_workers, 1);
  assert.equal(detail.available, true);
  const endpoint = await (await call("/api/v1/models/qwen3:4b/endpoints?community=1")).json();
  assert.equal(endpoint.data.endpoints[0].status, 0);
});

test("consent belongs to each request body, never the query, headers or a past discovery call", async () => {
  await call("/v1/models?community=1");
  for (const value of [undefined, false, "true", 1, null, {}, ["true"]]) {
    const r = await call(path + "?community=true", { model: independent, messages, community: value },
      { "X-Holosol-Session": "hs_fixture_local123", "X-Community": "true" });
    assert.equal(r.status, value === false || value === undefined ? 503 : 400);
  }
  assert.deepEqual(state.billing, []);
  assert.deepEqual(state.jobs, []);
  assert.equal((await call(path + "?community=true", { model: "auto", messages })).status, 200);
  assert.equal(state.jobs[0].model, trusted);
  assert.equal(state.jobs[0].community, undefined);
});

test("community-only workers are selectable explicitly, or by auto, only with literal per-call opt-in", async () => {
  state.trusted = 0;
  for (const [route, input] of [
    [path, { messages }], ["/api/v1/chat/completions", { messages }],
    ["/openrouter/v1/chat/completions", { messages }], ["/v1/messages", { messages }],
    ["/v1/responses", { input: "fixture" }], ["/api/chat", { messages }], ["/api/generate", { prompt: "fixture" }],
  ]) {
    for (const model of ["auto", independent]) {
      const r = await call(route, { model, ...input, community: true, stream: false });
      assert.equal(r.status, 200, route);
      assert.equal(state.jobs.at(-1).model, independent);
      assert.equal(state.jobs.at(-1).community, true);
      assert.equal((await call(route, { model, ...input, stream: false })).status, 503);
    }
  }
  assert.equal(state.jobs.length, 14);
});

test("unsupported isolation, unsigned workers, stale scope and unverified capacity stop before billing", async () => {
  for (const change of [
    () => state.health.worker_auth.community_lane.enabled = false,
    () => state.health.worker_auth.community_lane.signed_hello_required = false,
    () => state.health.worker_auth.community_lane.routing = "unknown",
    () => state.health.worker_auth.fail_closed = false,
    () => state.health = null,
    () => state.community = false,
    () => state.independent = 0,
  ]) {
    const saved = structuredClone(state.health);
    change();
    const r = await call(path, { model: independent, messages, community: true }, { "X-Holosol-Session": "hs_fixture_local123" });
    assert.equal(r.status, 503);
    state.health = saved;
    state.community = true;
    state.independent = 1;
  }
  assert.deepEqual(state.jobs, []);
  assert.deepEqual(state.billing, []);
});

test("community consent never authorizes a BYOK provider", async () => {
  const r = await call(path, { messages, model: "vendor/test", community: true }, { "X-OpenRouter-Key": "fixture" });
  assert.equal(r.status, 400);
  assert.deepEqual(state.attempts, []);
});

test("directory discloses per-request consent only on eligible origins and never exposes private worker IDs", async () => {
  const result = await (await call("/v1/workers/enroll")).json();
  assert.equal(result.community_lane.accepting, true);
  assert.match(result.enrollment.models, /community=1/);
  assert.match(result.enrollment.consent, /messages and tools/);
  assert.equal(JSON.stringify(result).includes("private-fixture-id"), false);
  state.health.worker_auth.community_lane.routing = "unknown";
  const stale = await (await call("/v1/workers")).json();
  assert.equal(stale.community_lane.accepting, false);
  assert.equal(stale.enrollment.models, undefined);
  assert.equal(stale.enrollment.command, null);
});
