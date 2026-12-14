import assert from "node:assert/strict";
import { afterEach, beforeEach, test } from "node:test";
import worker from "../edge_worker/src/worker.js";

const originalFetch = globalThis.fetch;
const trialKey = "hs_trial_fixture001";
const paidKey = "hs_fixture002";
const messages = [{ role: "user", content: "What is two plus three?" }];
const chat = { model: "auto", messages };
const answer = "The answer is five.";
const model = "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF";
let state, env;

beforeEach(() => {
  state = {
    balance: 8, trial: false, events: [], metrics: {}, origins: [], outbound: [], background: [],
    completion: () => Response.json({ model, choices: [{ message: { role: "assistant", content: answer } }] }),
  };
  env = {
    HOLOSOL_BILLING: {
      async check(token) {
        state.events.push(["check", token]);
        return { valid: true, remaining: state.balance, cost: 2, trial: state.trial };
      },
      async consume(token, internal) {
        state.events.push(["consume", token, internal]);
        state.balance -= 2;
        return { valid: true, remaining: state.balance, charged: 2, trial: state.trial };
      },
    },
    FUNNEL_DO: {
      idFromName: () => "test",
      get: () => ({
        async fetch(_url, init) {
          const { deltas } = JSON.parse(init.body);
          for (const [k, v] of Object.entries(deltas)) state.metrics[k] = (state.metrics[k] || 0) + v;
          return Response.json({ ok: true });
        },
      }),
    },
  };
  globalThis.fetch = async (target, init = {}) => {
    const url = new URL(target instanceof Request ? target.url : target);
    const headers = Object.fromEntries(new Headers(init.headers));
    state.outbound.push(JSON.stringify({ url, headers, body: init.body }));
    if (url.pathname === "/v1/models") return Response.json({ data: [{ id: model, live_workers: 1 }] });
    if (url.pathname === "/v1/pow-challenge") return Response.json({ challenge: "offline-test", bits: 1 });
    if (url.pathname === "/v1/chat/completions") {
      state.events.push(["inference"]);
      state.origins.push({ headers, body: JSON.parse(init.body) });
      return state.completion();
    }
    if (url.pathname === "/health") return Response.json({ pool: { ws_workers: 1 } });
    if (url.pathname.startsWith("/pulse/")) return Response.json({ slot: 10 });
    return Response.json({ result: 10 });
  };
});
afterEach(async () => {
  try {
    await Promise.allSettled(state.background);
    for (const call of state.outbound) {
      assert.equal(call.includes(paidKey), false, "billing token leaked to an outbound HTTP call");
      assert.equal(call.includes(trialKey), false, "trial token leaked to an outbound HTTP call");
      assert.doesNotMatch(call, /\/s\/hs_/, "billing must use the service binding");
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

async function send(path, body, auth = { authorization: "Bearer " + paidKey }) {
  const req = new Request("https://aichat.fyi" + path, {
    method: body ? "POST" : "GET", headers: { "content-type": "application/json", ...auth },
    body: body ? JSON.stringify(body) : undefined,
  });
  return worker.fetch(req, env, { waitUntil(p) { state.background.push(p); } });
}

test("key inspection verifies balance without inference, PoW or a debit", async () => {
  for (const trial of [true, false]) {
    state.trial = trial;
    const token = trial ? trialKey : paidKey;
    const response = await send(trial ? "/api/v1/key" : "/openrouter/v1/key", null, { "x-api-key": token });
    assert.equal(response.status, 200);
    assert.match(response.headers.get("cache-control"), /no-store/);
    const { data } = await response.json();
    assert.equal(data.verified, true);
    assert.equal(data.is_free_tier, trial);
    assert.equal(data.credits_remaining, 8);
    assert.equal(JSON.stringify(data).includes(token), false);
  }
  assert.deepEqual(state.events, [["check", trialKey], ["check", paidKey]]);
  assert.equal(state.outbound.length, 0);
  assert.deepEqual(state.metrics, {});
});

test("verified paid key debits once after inference and reports a final zero balance", async () => {
  state.balance = 2;
  const response = await send("/api/v1/chat/completions", chat);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("x-holosol-credits-charged"), "2");
  assert.equal(response.headers.get("x-holosol-credits-remaining"), "0");
  assert.equal(response.headers.get("x-aichat-rail"), "holosol_prepaid_key");
  assert.deepEqual(state.events, [["check", paidKey], ["inference"], ["consume", paidKey, false]]);
  assert.equal(state.origins[0].headers.authorization, undefined);
  assert.match(state.origins[0].headers["x-qwencoin-work"], /^offline-test:/);
  assert.equal(state.metrics["prepaidKey.served_200"], 1);
  assert.equal(state.metrics["trial.keyServed"], undefined);
  assert.equal((await response.json()).choices[0].message.content, answer);
});

test("trial accounting follows the billing ledger, including for an upgraded key", async () => {
  state.trial = true;
  const response = await send("/s/" + trialKey + "/v1/chat/completions", chat, {});
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("x-aichat-rail"), "holosol_trial_key");
  assert.equal(response.headers.get("x-holosol-credits-charged"), "2");
  assert.equal(response.headers.get("x-holosol-credits-remaining"), "6");
  assert.deepEqual(state.metrics, { "trial.keyServed": 1 });
  state.trial = false;
  const upgraded = await send("/v1/chat/completions", chat, { "X-Holosol-Session": trialKey });
  assert.equal(upgraded.headers.get("x-aichat-rail"), "holosol_prepaid_key");
  assert.equal(state.metrics["prepaidKey.served_200"], 1);
  assert.equal(state.metrics["trial.keyServed"], 1);
});

test("failed origins and invalid 200 bodies never spend, including MCP and A2A", async () => {
  for (const completion of [
    () => Response.json({ error: "failed" }, { status: 502 }),
    () => Response.json({ choices: [] }),
    () => Response.json({ choices: [{ message: {} }] }),
    () => Response.json({ choices: [{ message: { role: "assistant", content: "  " } }] }),
    () => Response.json({ choices: [{ message: { content: [], tool_calls: [{}] } }] }),
    () => Response.json({ choices: [{ message: { content: null, reasoning_content: " " } }] }),
    () => Response.json({ choices: [{ message: { content: "a".repeat(1024 * 1024) } }] }),
    () => new Response("not json"),
  ]) {
    state.completion = completion;
    for (const [path, body] of [
      ["/v1/chat/completions", chat], ["/v1/responses", { input: "ping" }],
      ["/v1/messages", chat], ["/api/chat", chat],
      ["/mcp", { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "aichat_chat", arguments: { prompt: "ping" } } }],
      ["/a2a", a2aInput("SendMessage")],
    ]) {
      const response = await send(path, body);
      assert.equal(response.status, 502, path);
      assert.equal(response.headers.has("x-holosol-credits-charged"), false);
    }
  }
  assert.equal(state.balance, 8);
  assert.equal(state.events.filter(([name]) => name === "consume").length, 0);
  assert.equal(state.metrics["prepaidKey.served_200"], undefined);
});

test("an unavailable billing service or insufficient balance never prompts another debit", async () => {
  state.balance = 1;
  const short = await send("/v1/chat/completions", chat);
  assert.equal(short.status, 402);
  assert.equal(state.metrics["prepaidKey.rejected_402"], 1);
  env.HOLOSOL_BILLING.check = async () => { throw new Error("check unavailable"); };
  const unavailable = await send("/v1/chat/completions", chat);
  assert.equal(unavailable.status, 503);
  assert.equal(state.origins.length, 0);
  assert.equal(state.metrics["prepaidKey.rejected_402"], 1);
});

function a2aInput(method) {
  return { jsonrpc: "2.0", id: 9, method, params: {
    message: { role: "user", parts: [{ kind: "text", text: messages[0].content }] },
  } };
}

test("both A2A versions return model output and count only paid work as paid", async () => {
  for (const method of ["SendMessage", "message/send"]) {
    state.trial = method === "message/send";
    const result = await send("/a2a", a2aInput(method), { "x-api-key": state.trial ? trialKey : paidKey });
    assert.equal(result.status, 200);
    assert.equal(result.headers.get("x-holosol-credits-charged"), "2");
    const { result: payload } = await result.json();
    const task = payload.task || payload;
    assert.equal(task.status.message.parts[0].text, answer);
    assert.deepEqual(state.origins.at(-1).body.messages, messages);
  }
  assert.equal(state.metrics["a2a.sendMessageCalls"], 2);
  assert.equal(state.metrics["a2a.sendMessagePaid"], 1);
  assert.equal(state.metrics["prepaidKey.served_200"], 1);
  assert.equal(state.metrics["trial.keyServed"], 1);
  assert.equal(state.balance, 4);
});

test("a concurrent balance change or debit failure withholds the reply and does not mark success", async () => {
  for (const status of [402, 503]) {
    env.HOLOSOL_BILLING.consume = async () => {
      if (status === 503) throw new Error("billing unreachable");
      return { valid: false, charged: 0, remaining: 0 };
    };
    const response = await send("/v1/chat/completions", chat);
    assert.equal(response.status, status);
    assert.equal((await response.text()).includes(answer), false);
    assert.equal(state.metrics["prepaidKey.served_200"], undefined);
    assert.equal(response.headers.has("x-holosol-credits-charged"), false);
  }
});

test("internal probes remain isolated from customer revenue counters", async () => {
  const result = await send("/v1/chat/completions", chat, {
    "X-Holosol-Session": paidKey, "X-Holosol-Probe": "1",
  });
  assert.equal(result.status, 200);
  assert.deepEqual(state.events.at(-1), ["consume", paidKey, true]);
  assert.equal(state.metrics["staccInternal.prepaidKey"], 1);
  assert.equal(state.metrics["prepaidKey.served_200"], undefined);
});

const sse = body => new Response(body, { headers: { "content-type": "text/event-stream; charset=utf-8" } });
const event = delta => "data: " + JSON.stringify({ choices: [{ delta }] }) + "\r\n\r\n";
const done = "data: [DONE]\n\n";
const tool = { type: "function", function: { name: "lookup", arguments: "{}" } };

test("JSON reasoning and requested tool results count only on routes that deliver them", async () => {
  state.completion = () => Response.json({ choices: [{ message: { reasoning_content: "Analysis" } }] });
  const response = await send("/v1/chat/completions", chat);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).choices[0].message.reasoning_content, "Analysis");
  assert.equal((await send("/v1/responses", { input: "ping" })).status, 502);
  state.completion = () => Response.json({ choices: [{ message: { content: null, tool_calls: [tool] } }] });
  assert.equal((await send("/v1/chat/completions", { ...chat, tools: [tool] })).status, 200);
  assert.equal((await send("/a2a", a2aInput("SendMessage"))).status, 502);
  assert.equal(state.balance, 4);
});

test("a completed, failed or malformed stream without output is never charged", async () => {
  for (const body of [
    "", done, ":keepalive\n\n" + event({ role: "assistant" }) + event({ content: " " }) + done,
    'data: {"choices":[],"usage":{"total_tokens":3}}\n\n' + done,
    'data: {"error":{"message":"worker failed"}}\n\n' + done,
    "data: invalid\n\n", "data: " + "a".repeat(65536),
    event({ content: "unterminated" }).trim(),
  ]) {
    state.completion = () => sse(body);
    const result = await send("/v1/chat/completions", { ...chat, stream: true });
    assert.equal(result.status, 502);
    assert.equal(result.headers.has("x-holosol-credits-charged"), false);
  }
  assert.equal(state.balance, 8);
  assert.equal(state.metrics["prepaidKey.served_200"], undefined);
});

test("SSE waits for real output, then returns the entire stream without waiting for EOF", { timeout: 2000 }, async () => {
  const encoder = new TextEncoder();
  const prefix = ":keepalive\n\n" + event({ role: "assistant" });
  const first = encoder.encode(event({ content: "✓" }));
  let source;
  let notify;
  const started = new Promise(resolve => { notify = resolve; });
  state.completion = () => sse(new ReadableStream({
    start(controller) {
      source = controller;
      controller.enqueue(encoder.encode(prefix));
      controller.enqueue(first.slice(0, first.indexOf(0xe2) + 1));
      notify();
    },
  }));
  const pending = send("/v1/chat/completions", { ...chat, stream: true });
  await started;
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(state.balance, 8);
  source.enqueue(first.slice(first.indexOf(0xe2) + 1));
  const result = await pending;
  assert.equal(result.status, 200);
  assert.equal(result.headers.get("x-holosol-credits-charged"), "2");
  assert.equal(result.headers.get("x-holosol-credits-remaining"), "6");
  source.enqueue(encoder.encode(event({ content: answer }) + done));
  source.close();
  const output = await result.text();
  assert.ok(output.startsWith(prefix + event({ content: "✓" }) + event({ content: answer })));
  assert.ok(output.trimEnd().endsWith(done.trimEnd()));
  assert.equal(state.balance, 6);
});

test("streaming adapters charge only for output their transforms actually forward", async () => {
  const stream = true;
  for (const [path, body] of [
    ["/v1/responses", { input: "ping", stream }],
    ["/v1/messages", { ...chat, stream }],
  ]) {
    state.completion = () => sse(event({ content: answer }) + done);
    const response = await send(path, body);
    assert.equal(response.status, 200);
    assert.ok((await response.text()).includes(answer));
    state.completion = () => sse(event({ role: "assistant" }) + done);
    assert.equal((await send(path, body)).status, 502);
  }
  state.completion = () => sse(event({ reasoning_content: "thinking" }) + done);
  assert.equal((await send("/v1/responses", { stream, input: "ping" })).status, 502);
  state.completion = () => sse(event({ tool_calls: [tool] }) + done);
  const toolResult = await send("/v1/chat/completions", { ...chat, tools: [tool], stream });
  assert.equal(toolResult.status, 200);
  assert.ok((await toolResult.text()).includes("lookup"));
  assert.equal(state.balance, 2);
});

test("a stalled upstream is cancelled without a debit, even if its cancellation never settles", { timeout: 2000 }, async t => {
  const timeout = globalThis.setTimeout;
  t.mock.method(globalThis, "setTimeout", (fn, ms, ...args) => timeout(fn, ms === 30_000 ? 5 : ms, ...args));
  let cancelled = false;
  state.completion = () => sse(new ReadableStream({
    cancel() {
      cancelled = true;
      return new Promise(() => {});
    },
  }));
  const response = await send("/v1/chat/completions", { ...chat, stream: true });
  assert.equal(response.status, 502);
  assert.equal(cancelled, true);
  assert.equal(state.balance, 8);
});
