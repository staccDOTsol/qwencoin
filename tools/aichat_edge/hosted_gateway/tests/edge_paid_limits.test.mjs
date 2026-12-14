import assert from "node:assert/strict";
import { afterEach, beforeEach, test } from "node:test";
import worker from "../edge_worker/src/worker.js";
import { PAYMENT_REQUIRED_OBJECTS } from "../edge_worker/src/generated_assets.js";

const originalFetch = globalThis.fetch;
const path = "/v1/chat/completions";
const model = "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF";
const prompt = "Explain how waves form.";
const first = "Wind transfers energy ";
const second = "to the water.";
const tool = { type: "function", function: { name: "lookup", arguments: "{}" } };
const paidKey = "hs_paid_fixture123";
const trialKey = "hs_trial_fixture456";
const accepted = PAYMENT_REQUIRED_OBJECTS[path].accepts.find(item => item.scheme === "exact");
const headers = {
  paid: { authorization: "Bearer " + paidKey },
  trial: { authorization: "Bearer " + trialKey },
  free: { "x-qwencoin-work": "local-fixture:0" },
  x402: { "payment-signature": btoa(JSON.stringify({ x402Version: 2, accepted, payload: { fixture: true } })) },
};
let state, env;

// Model the origin's 512-token hard limit and a fresh prompt count on every
// request. The public result must retain just the original prompt's usage.
function completion(body) {
  const part = state.calls.length;
  const finish_reason = part === 1 || state.alwaysLength ? state.finish : "stop";
  const tokens = Math.min(512, Math.max(1, body.max_tokens || 512));
  const prompt_tokens = part === 1 ? 11 : 537;
  const usage = { prompt_tokens, completion_tokens: tokens, total_tokens: prompt_tokens + tokens };
  const message = state.message || { content: part === 1 ? first : state.alwaysLength ? second + part : second };
  const base = { id: "chatcmpl-" + part, model: body.model, created: 1 };
  if (!body.stream) return Response.json({
    ...base, object: "chat.completion", usage,
    choices: [{ index: 0, message: { role: "assistant", ...message }, finish_reason }],
  });
  const frame = data => "data: " + JSON.stringify({ ...base, object: "chat.completion.chunk", ...data }) + "\n\n";
  const delta = (delta, reason = null) => frame({ choices: [{ index: 0, delta, finish_reason: reason }] });
  return new Response(
    delta({ role: "assistant" }) + delta(message) + delta({}, finish_reason)
      + frame({ choices: [], usage }) + "data: [DONE]\n\n",
    { headers: { "content-type": "text/event-stream" } },
  );
}

beforeEach(() => {
  state = {
    calls: [], credentials: [], consumes: [], verifies: 0, settles: 0,
    challenges: 0, finish: "length", background: [],
  };
  env = {
    HOLOSOL_BILLING: {
      async check(token) {
        return { valid: true, cost: 2, remaining: 8, trial: token === trialKey };
      },
      async consume(token) {
        state.consumes.push(token);
        return { valid: true, charged: 2, remaining: 6, trial: token === trialKey };
      },
    },
  };
  globalThis.fetch = async (url, init = {}) => {
    const { pathname } = new URL(url instanceof Request ? url.url : url);
    if (pathname === "/v1/models") return Response.json({ data: [{ id: model, live_workers: 1 }] });
    if (pathname === "/v1/pow-challenge") {
      return Response.json({ challenge: "offline-" + (++state.challenges), bits: 1 });
    }
    if (pathname.endsWith("/verify")) {
      state.verifies++;
      return Response.json({ isValid: true });
    }
    if (pathname.endsWith("/settle")) {
      state.settles++;
      return Response.json({ success: true, transaction: "fixture-settled" });
    }
    if (pathname === path) {
      const body = JSON.parse(init.body);
      state.calls.push(body);
      state.credentials.push(Object.fromEntries(new Headers(init.headers)));
      if (state.calls.length > 8) throw new Error("unbounded continuation");
      return state.origin?.(body) ?? completion(body);
    }
    if (pathname === "/health") return Response.json({ pool: { ws_workers: 1 } });
    if (pathname.startsWith("/pulse")) return Response.json({ slot: 10 });
    return Response.json({ result: 10 });
  };
});

afterEach(async () => {
  try {
    await Promise.allSettled(state.background);
    for (const origin of state.credentials) {
      assert.equal(origin.authorization, undefined);
      assert.equal(origin["payment-signature"], undefined);
      assert.equal(origin["x-holosol-session"], undefined);
      assert.ok(origin["x-qwencoin-work"]);
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

async function ask(rail, options = {}) {
  const body = { model: "auto", messages: [{ role: "user", content: prompt }], max_tokens: 700, ...options };
  const request = new Request("https://aichat.fyi" + path, {
    method: "POST", headers: { "content-type": "application/json", ...headers[rail] }, body: JSON.stringify(body),
  });
  return worker.fetch(request, env, { waitUntil(p) { state.background.push(p); } });
}

function assertPaid(response, rail) {
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("x-aichat-token-cap"), "4096");
  assert.deepEqual(state.consumes, rail === "paid" ? [paidKey] : []);
  assert.equal(state.verifies, rail === "x402" ? 1 : 0);
  assert.equal(state.settles, rail === "x402" ? 1 : 0);
  if (rail === "paid") {
    assert.equal(response.headers.get("x-holosol-credits-charged"), "2");
    assert.equal(response.headers.get("x-holosol-credits-remaining"), "6");
  } else {
    assert.equal(response.headers.get("x-aichat-tx-hash"), "fixture-settled");
    assert.ok(response.headers.has("payment-response"));
  }
}

function assertParts() {
  assert.deepEqual(state.calls.map(body => body.max_tokens), [512, 188]);
  assert.deepEqual(state.calls.map(body => body.model), [model, model]);
  assert.equal(state.calls[1].messages[0].content, prompt);
  assert.ok(state.calls[1].messages.some(msg => msg.role === "assistant" && msg.content === first));
  assert.notEqual(state.credentials[0]["x-qwencoin-work"], state.credentials[1]["x-qwencoin-work"]);
}

function assertUsage(usage) {
  assert.equal(usage.prompt_tokens, 11);
  assert.equal(usage.completion_tokens, 700);
  assert.equal(usage.total_tokens, 711);
}

for (const rail of ["paid", "x402"]) {
  test(rail + " joins two same-model calls into one billable JSON reply", async () => {
    const response = await ask(rail);
    const data = await response.json();
    assertParts();
    assertPaid(response, rail);
    assert.equal(data.model, model);
    assert.equal(data.choices[0].message.content, first + second);
    assert.equal(data.choices[0].finish_reason, "stop");
    assertUsage(data.usage);
  });

  test(rail + " streams one finish, usage report and DONE across both calls", async () => {
    const response = await ask(rail, { stream: true, stream_options: { include_usage: true } });
    const lines = (await response.text()).split(/\r?\n/).filter(line => line.startsWith("data:")).map(line => line.slice(5).trim());
    assertParts();
    assertPaid(response, rail);
    assert.equal(lines.pop(), "[DONE]");
    const frames = lines.map(line => JSON.parse(line));
    const choices = frames.flatMap(frame => frame.choices);
    assert.equal(choices.map(choice => choice.delta?.content || "").join(""), first + second);
    assert.deepEqual(choices.map(choice => choice.finish_reason).filter(Boolean), ["stop"]);
    const usage = frames.filter(frame => frame.usage);
    assert.equal(usage.length, 1);
    assertUsage(usage[0].usage);
  });
}

for (const rail of ["trial", "free"]) {
  test(rail + " never goes beyond one 512-token request", async () => {
    const response = await ask(rail);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("x-aichat-token-cap"), "512");
    assert.deepEqual(state.calls.map(body => body.max_tokens), [512]);
    assert.deepEqual(state.consumes, rail === "trial" ? [trialKey] : []);
    assert.equal(state.settles, 0);
    const data = await response.json();
    assert.equal(data.choices[0].message.content, first);
    assert.equal(data.choices[0].finish_reason, "length");
  });
}

for (const stream of [false, true]) {
  test("paid stop stays final even with budget left, stream=" + stream, async () => {
    state.finish = "stop";
    const response = await ask("paid", { stream });
    await response.text();
    assertPaid(response, "paid");
    assert.deepEqual(state.calls.map(body => body.max_tokens), [512]);
  });

  test("tool output never triggers a text continuation, stream=" + stream, async () => {
    state.message = { tool_calls: [tool] };
    const response = await ask("paid", { tools: [tool], stream });
    assert.match(await response.text(), /lookup/);
    assertPaid(response, "paid");
    assert.deepEqual(state.calls.map(body => body.max_tokens), [512]);
  });
}

test("streamed reasoning alone does not cause another request", async () => {
  state.message = { reasoning_content: "thinking" };
  const response = await ask("paid", { stream: true });
  assert.match(await response.text(), /thinking/);
  assertPaid(response, "paid");
  assert.deepEqual(state.calls.map(body => body.max_tokens), [512]);
});

test("an explicit budget of 512 stops even on length", async () => {
  const response = await ask("paid", { max_tokens: 512 });
  assert.equal((await response.json()).choices[0].finish_reason, "length");
  assertPaid(response, "paid");
  assert.deepEqual(state.calls.map(body => body.max_tokens), [512]);
});

test("zero and negative budgets are rejected before inference or payment", async () => {
  for (const rail of ["paid", "x402"]) {
    for (const max_tokens of [0, -1]) {
      assert.equal((await ask(rail, { max_tokens })).status, 400);
    }
  }
  assert.deepEqual(state.calls, []);
  assert.deepEqual(state.consumes, []);
  assert.equal(state.settles, 0);
});

test("the 4096-token paid cap bounds repeated length stops to eight calls", async () => {
  state.alwaysLength = true;
  const response = await ask("paid", { max_tokens: 8192 });
  const data = await response.json();
  assertPaid(response, "paid");
  assert.deepEqual(state.calls.map(body => body.max_tokens), Array(8).fill(512));
  assert.equal(data.usage.completion_tokens, 4096);
  assert.equal(data.choices[0].finish_reason, "length");
});

test("incomplete events, role-only output and failed streams cannot trigger a debit", async () => {
  const content = 'data: {"choices":[{"delta":{"content":"truncated"}}]}';
  const role = 'data: {"choices":[{"delta":{"role":"assistant"}}]}\r\n\r\n';
  for (const body of [
    role + "data: [DONE]\n\n", role + content + "\n", content + "\r\n",
    role + "data: {invalid}\n\n", "event: error\n" + content + "\n\n",
    new ReadableStream({ start(controller) { controller.error(new Error("disconnect")); } }),
  ]) {
    state.origin = () => new Response(body, { headers: { "content-type": "text/event-stream" } });
    const response = await ask("paid", { stream: true });
    assert.equal(response.status, 502);
    assert.equal(response.headers.has("x-holosol-credits-charged"), false);
  }
  assert.deepEqual(state.consumes, []);
});

test("stalled JSON and streaming bodies are cancelled without spending", { timeout: 2000 }, async t => {
  const timeout = globalThis.setTimeout;
  t.mock.method(globalThis, "setTimeout", (fn, ms, ...args) => timeout(fn, ms === 30_000 ? 5 : ms, ...args));
  for (const stream of [false, true]) {
    let cancelled = false;
    state.origin = () => new Response(new ReadableStream({
      cancel() { cancelled = true; return new Promise(() => {}); },
    }), { headers: { "content-type": stream ? "text/event-stream" : "application/json" } });
    assert.equal((await ask("paid", { stream })).status, 502);
    assert.equal(cancelled, true);
  }
  assert.deepEqual(state.consumes, []);
});

test("a stalled follow-up keeps the first valid reply and its length indicator", { timeout: 2000 }, async t => {
  const timeout = globalThis.setTimeout;
  t.mock.method(globalThis, "setTimeout", (fn, ms, ...args) => timeout(fn, ms === 30_000 ? 5 : ms, ...args));
  let cancelled = false;
  state.origin = () => state.calls.length === 1 ? null : new Response(new ReadableStream({
    cancel() { cancelled = true; },
  }));
  const response = await ask("paid");
  const data = await response.json();
  assertPaid(response, "paid");
  assert.equal(cancelled, true);
  assert.equal(data.choices[0].message.content, first);
  assert.equal(data.choices[0].finish_reason, "length");
  assert.equal(data.usage.completion_tokens, 512);
});
