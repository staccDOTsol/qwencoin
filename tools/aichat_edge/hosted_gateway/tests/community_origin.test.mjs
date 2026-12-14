import assert from "node:assert/strict";
import { afterEach, beforeEach, test } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { CommunityOrigin } from "../edge_worker/src/community-origin.js";

// Public test vectors generated with the maintained Python bridge's
// build_bip340_worker_headers and sign_worker_hello using a throwaway key.
const upgrade = {
  "X-Worker-Pubkey": "47d857755c7e809d3dd14431e216d3988631dbb070cd9232b29f719c8cbfd61d",
  "X-Worker-Ts": "1912345678",
  "X-Worker-Nonce": "256c41103d7fbcc955e38a456e9ee037",
  "X-Worker-Sig": "4ef9727678f1920e1fe344e1048e1ad82e83b0ce70d4524853e666f549142d24984b5f4c237d63fd23d230367cf905ad8b3d9d6cbc279a1a8d9af51d05b8b16f"
};
const another = {
  "X-Worker-Pubkey": "47d857755c7e809d3dd14431e216d3988631dbb070cd9232b29f719c8cbfd61d",
  "X-Worker-Ts": "1912345678",
  "X-Worker-Nonce": "b0bd3560372ad1fdef480779ab0642cc",
  "X-Worker-Sig": "3caf64583e571e4e727d953deb623a2c22d028a74b0b3894d71999652f1bb0e67f998058832e77fd103cfe24e6c3c7c9616299065132ff698ac4244418549151"
};
const hello = {
  "pubkey": "47d857755c7e809d3dd14431e216d3988631dbb070cd9232b29f719c8cbfd61d",
  "payout_address": "",
  "payout_rail": "none",
  "hello_ts": 1912345678,
  "hello_sig": "8a40b8b18f1a7d8014924d4c8f42572f199a0467bf0acae4c68e51fad24fe6e45fb9a7e447dcf2e9dd5bf7035c6a123b70025fa0c0baaa2be26ad6277b1e8717"
};
const model = "staccs/Qwen3-4B-Instruct-2507-Qwencoin";
const second = "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF";
const register = { type: "register", worker_id: "fixture", models: [model], max_concurrent: 2,
  meta: { community: true, ...hello }, ...hello };
const query = { model, messages: [{ role: "user", content: "hello" }], community: true, max_tokens: 32 };
const nativeResponse = globalThis.Response;
const originalPair = globalThis.WebSocketPair;
let db, ctx, origin, now, sockets;
class Socket {
  sent = [];
  send(raw) { this.sent.push(JSON.parse(raw)); }
  serializeAttachment(data) { this.attachment = structuredClone(data); }
  deserializeAttachment() { return structuredClone(this.attachment); }
  close(code) { this.code = code; }
  emit(msg) { origin.webSocketMessage(this, JSON.stringify(msg)); }
  answer(answer, finish = {}) {
    const job_id = this.sent.at(-1).job_id;
    this.emit({ type: "delta", content: answer, job_id });
    this.emit({ type: "done", job_id, ...finish });
  }
  pass() {
    const msg = this.sent.at(-1);
    assert.equal(msg.type, "infer");
    const [, a, b] = msg.messages[0].content.match(/(\d+) \+ (\d+)/);
    this.answer(String(Number(a) + Number(b)));
  }
}
beforeEach(t => {
  sockets = [];
  now = hello.hello_ts * 1000;
  t.mock.method(Date, "now", () => now);
  globalThis.WebSocketPair = class { constructor() { return [{}, new Socket()]; } };
  globalThis.Response = class extends nativeResponse {
    constructor(body, init) {
      if (init?.status === 101) return init;
      super(body, init);
    }
  };
  db = new DatabaseSync(":memory:");
  ctx = {
    acceptWebSocket(ws) { sockets.push(ws); },
    getWebSockets() { return sockets.filter(ws => !ws.code); },
    waitUntil() {},
    storage: { sql: { exec(query, ...params) {
      const values = db.prepare(query).all(...params);
      return { toArray: () => values };
    } }, async setAlarm(at) { ctx.alarmAt = at; } },
  };
  origin = new CommunityOrigin(ctx);
});
afterEach(() => {
  for (const ws of sockets) origin.webSocketClose(ws);
  db.close();
  globalThis.WebSocketPair = originalPair;
  globalThis.Response = nativeResponse;
});
const req = (path, init) => origin.fetch(new Request("https://internal" + path, init));
const connect = (headers = {}) => req("/v1/workers/connect", {
  headers: { upgrade: "websocket", ...upgrade, ...headers },
});
async function enroll(msg = register, headers = {}) {
  assert.equal((await connect(headers)).status, 101);
  const ws = sockets.at(-1);
  ws.emit(msg);
  return ws;
}
async function ready() {
  const ws = await enroll();
  ws.pass();
  ws.pass();
  return ws;
}
const getModel = async (q = "?community=1") => (await (await req("/v1/models" + q)).json()).data.find(m => m.id === model);
const chat = (fields = {}, signal) => req("/v1/chat/completions", {
  method: "POST", headers: { authorization: "synthetic", "content-type": "application/json" },
  body: JSON.stringify({ ...query, ...fields }), signal,
});
const tick = () => new Promise(resolve => setImmediate(resolve));

test("Python BIP-340 vectors, both signatures and durable replay checks survive eviction", async () => {
  assert.equal((await connect({ "X-Worker-Sig": "0".repeat(128) })).status, 401);
  assert.equal((await connect({ "X-Worker-Ts": String(hello.hello_ts - 1) })).status, 401);
  assert.equal((await connect({ "X-Worker-Nonce": "a" })).status, 401);
  const ws = await enroll();
  assert.equal(ws.sent[0].type, "registered");
  origin.webSocketClose(ws);
  origin = new CommunityOrigin(ctx);
  assert.equal((await connect()).status, 409);
  assert.equal((await enroll(register, another)).code, 1008);
  now += 91000;
  assert.equal((await connect()).status, 401);
});

for (const override of [
  { worker_id: "other" }, { pubkey: "0".repeat(64) }, { hello_sig: "0".repeat(128) },
  { meta: { community: "true" } }, { models: ["*"] }, { models: [model, "unknown"] },
]) {
  test("reject unauthenticated or unscoped hello: " + Object.keys(override)[0] + JSON.stringify(override).length, async () => {
    const ws = await enroll({ ...register, ...override });
    assert.equal(ws.code, 1008);
    assert.equal(ws.sent.length, 0);
    assert.equal((await getModel()).available, false);
  });
}

test("two random probes per declared model, heartbeat, restored sessions, periodic recheck and stale cleanup", async () => {
  const ws = await enroll({ ...register, models: [model, second] });
  for (const expected of [model, model, second, second]) {
    assert.equal(ws.sent.at(-1).model, expected);
    assert.equal((await getModel()).available, false);
    ws.pass();
    origin = new CommunityOrigin(ctx);
  }
  assert.equal((await getModel()).community_workers, 1);
  assert.equal((await getModel("")).live_workers, 0);
  assert.equal((await getModel("?community=1&community=0")).available, false);
  const report = await (await req("/health")).text();
  assert(!report.includes(hello.pubkey) && !report.includes("fixture"));
  assert.equal(JSON.parse(report).totals.canaries_passed, 4);
  now += 30000;
  await origin.alarm();
  assert.equal(ws.sent.at(-1).type, "ping");
  ws.emit({ type: "pong" });
  now += 31000;
  await origin.alarm();
  assert.equal(ws.sent.at(-1).type, "infer");
  ws.pass();
  now += 70001;
  assert.equal((await getModel()).live_workers, 0);
  await origin.alarm();
  assert.equal(ws.code, 1008);
});

test("wrong answer, missed registration and probe deadlines drop inactive workers", async () => {
  const ws = await enroll();
  ws.answer("wrong");
  assert.equal(ws.code, 1008);
  assert.equal((await connect(another)).status, 101);
  now += 11000;
  await origin.alarm();
  assert.equal(sockets.at(-1).code, 1008);
});

test("IP throttling limits repeated unsuccessful registrations and expired gates are collected", async () => {
  for (let i = 0; i < 10; i++) assert.equal((await connect({ "X-Worker-Sig": "" })).status, 401);
  assert.equal((await connect()).status, 429);
  now += 61000;
  await origin.alarm();
  assert.equal((await connect()).status, 101);
  now += 26000;
  await origin.alarm();
  assert.equal(sockets.at(-1).code, 1008);
});

test("bounded text only and no private metadata forwarded, with numeric totals persisted", async () => {
  assert.equal((await chat()).status, 503);
  const ws = await ready();
  for (const fields of [
    { community: undefined }, { community: true, max_tokens: 513 }, { community: "true" },
    { max_tokens: -2 }, { model: "invalid" }, { tools: [{}] }, { messages: [] },
    { messages: [{ role: "user", content: "x".repeat(33000) }] },
    { messages: [{ role: "user", content: [{ type: "image_url" }] }] },
  ]) assert.equal((await chat(fields)).status, 400);
  const result = chat({ api_key: "synthetic", messages: [{ ...query.messages[0], extra: "synthetic" }] });
  await tick();
  const infer = ws.sent.at(-1);
  assert.deepEqual(infer.messages, query.messages);
  assert(!JSON.stringify(infer).includes("synthetic"));
  assert.equal((await chat()).status, 503);
  ws.answer("Hello.", { finish_reason: "length", usage: { prompt_tokens: 5, completion_tokens: 1, untrusted: "secret" } });
  const data = await (await result).json();
  assert.equal(data.choices[0].message.content, "Hello.");
  assert.equal(data.choices[0].finish_reason, "length");
  assert.equal(data.usage.total_tokens, 6);
  assert(!JSON.stringify(data).includes("secret"));
  origin = new CommunityOrigin(ctx);
  assert.equal(origin.health().totals.jobs_completed, 1);
});

test("OpenAI SSE is sanitized and end events respected, cancellation releases capacity", async () => {
  const ws = await ready();
  const result = await chat({ stream: true });
  const job_id = ws.sent.at(-1).job_id;
  ws.emit({ job_id, type: "delta", reasoning_content: "private" });
  ws.answer("Hi there\n\ndata: [DONE]");
  const raw = await result.text();
  assert(!raw.includes("private"));
  const frames = raw.trim().split("\n\n");
  assert.equal(frames.pop(), "data: [DONE]");
  assert.equal(JSON.parse(frames.shift().slice(6)).choices[0].delta.content, "Hi there\n\ndata: [DONE]");
  const cancel = await chat({ stream: true });
  await cancel.body.cancel();
  assert.equal(ws.sent.at(-1).type, "cancel");
  assert.equal((await getModel()).idle_workers, 1);
});

test("worker errors and disconnects cannot report success or leak worker details", async () => {
  const ws = await ready();
  const response = chat();
  await tick();
  ws.emit({ job_id: ws.sent.at(-1).job_id, type: "error", error: "private internal URL" });
  assert.equal((await response).status, 502);
  assert(!((await (await response).text()).includes("private")));
  assert.equal(origin.health().totals.jobs_failed, 1);
  assert.equal((await getModel()).available, false);
});

test("stalled probe expires and a captured hello cannot restart probation", async () => {
  const stalled = await enroll();
  now += 26000;
  await origin.alarm();
  assert.equal(stalled.code, 1008);
  // A fresh upgrade nonce does not allow replaying the same signed hello.
  const ws = await enroll(register, another);
  assert.equal(ws.code, 1008, "hello replay after failed probation");
});

test("excess output cannot be returned as a completed job", async () => {
  const ws = await ready();
  const pending = chat({ max_tokens: 1 });
  await tick();
  ws.emit({ type: "delta", content: "x".repeat(200), job_id: ws.sent.at(-1).job_id });
  assert.equal((await pending).status, 502);
  assert.equal(origin.health().totals.jobs_completed, undefined);
});

test('self-check verifies the GPU without advertising capacity or serving a customer', async () => {
  assert.equal((await req("/v1/workers/connect?check=1", {
    headers:{upgrade:"websocket",...upgrade},
  })).status,101);
  const ws=sockets.at(-1);
  ws.emit(register);
  assert.equal(ws.sent[0].check,true);
  assert.equal(origin.health().pool.ws_workers,0);
  ws.pass();
  assert.equal((await chat()).status,503);
  ws.pass();
  assert.equal(ws.code,1000);
  assert.deepEqual(ws.sent.at(-1),{type:"checked",probes:2});
  assert.equal((await getModel()).live_workers,0);
  assert.equal(origin.health().totals.self_checks_passed,1);
  assert.equal(origin.health().totals.jobs_completed,undefined);
});
