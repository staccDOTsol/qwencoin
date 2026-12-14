// Internal-only worker pool. The public edge owns admission and billing.
// BIP-340 authenticates a worker identity. Canaries check liveness and basic
// answers, never the claimed hardware, weights or provenance of a response.
import { schnorr } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { DEFAULT_MODELS } from "./generated_assets.js";

const CONNECT = "/v1/workers/connect";
const MODELS = DEFAULT_MODELS.map(m => m.id);
const LIMIT = 16;
const SKEW = 90_000;
const enc = new TextEncoder();
const digest = value => sha256(enc.encode(value));
const tag = value => bytesToHex(digest(value));
const fresh = ts => Number.isSafeInteger(ts) && Math.abs(ts * 1000 - Date.now()) < SKEW;
const reply = (body, status = 200) => Response.json(body, { status, headers: { "cache-control": "no-store" } });
const fail = (status, code) => reply({ error: { code, message: code.replaceAll("_", " ") } }, status);
const send = (ws, msg) => ws.send(JSON.stringify(msg));

function signed(pub, signature, text) {
  if (typeof pub !== "string" || !/^[0-9a-f]{64}$/.test(pub) ||
      typeof signature !== "string" || !/^[0-9a-f]{128}$/.test(signature)) return false;
  try { return schnorr.verify(hexToBytes(signature), digest(text), hexToBytes(pub)); }
  catch { return false; }
}

function validHello(m, pub) {
  const { worker_id: id, payout_address: payout = "", hello_ts: ts } = m;
  return m.type === "register" && m.meta?.community === true && m.pubkey === pub &&
    typeof id === "string" && /^[A-Za-z0-9_.@-]{1,128}$/.test(id) &&
    typeof payout === "string" && /^(?:|0x[0-9a-fA-F]{40}|[0-9a-f]{64}|(?:bc1|tb1)[ac-hj-np-z02-9]{11,87}|[13][1-9A-HJ-NP-Za-km-z]{25,34})$/.test(payout) &&
    Array.isArray(m.models) && m.models.length > 0 && m.models.length <= MODELS.length &&
    new Set(m.models).size === m.models.length && m.models.every(id => MODELS.includes(id)) &&
    fresh(ts) && signed(pub, m.hello_sig, `qwg-worker-hello-v1:${id}:${pub}:${payout}:${ts}`);
}

// Bound the input even when no Content-Length is supplied. Construct the
// worker job from a whitelist. No arbitrary headers, URLs or metadata.
async function readJob(req) {
  if (!req.body || Number(req.headers.get("content-length")) > 32768) return null;
  const reader = req.body.getReader();
  const bytes = new Uint8Array(32768);
  let used = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (used + value.length > bytes.length) { reader.cancel().catch(() => {}); return null; }
      bytes.set(value, used);
      used += value.length;
    }
    const data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, used)));
    if (data?.community !== true) return null;
    const { model, messages, max_tokens = 512, temperature, stream = false } = data;
    if (!MODELS.includes(model) || !Array.isArray(messages) || !messages.length || messages.length > 32 ||
        !Number.isSafeInteger(max_tokens) || max_tokens < 1 || max_tokens > 512 ||
        typeof stream !== "boolean" || (data.tools != null && (!Array.isArray(data.tools) || data.tools.length)) ||
        (temperature != null && (!Number.isFinite(temperature) || temperature < 0 || temperature > 2))) return null;
    if (!messages.every(m => ["user", "assistant", "system"].includes(m?.role) &&
        typeof m.content === "string" && m.content.length <= 16384 && !m.tool_calls) ||
        !messages.some(m => m.role === "user" && m.content.trim()) ||
        messages.reduce((sum, m) => sum + enc.encode(m.content).length, 0) > 24576) return null;
    return { model, max_tokens, temperature: temperature ?? 0.7, stream,
      messages: messages.map(({ role, content }) => ({ role, content })) };
  } catch { return null; }
}

export class CommunityOrigin {
  constructor(ctx) {
    this.ctx = ctx;
    this.sql = ctx.storage.sql;
    this.sockets = new Map();
    this.jobs = new Map();
    this.nextSweep = 0;
    this.sql.exec("CREATE TABLE IF NOT EXISTS gates (id TEXT PRIMARY KEY, expiry INTEGER NOT NULL, n INTEGER NOT NULL)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS totals (name TEXT PRIMARY KEY, n INTEGER NOT NULL)");
    for (const ws of ctx.getWebSockets()) {
      const session = ws.deserializeAttachment();
      if (session) this.sockets.set(ws, session);
    }
  }

  // Synchronous SQL serializes admission, including across object restarts.
  // Store hashes only and expire them after the entire replay window.
  gate(id, max, ttl) {
    const now = Date.now();
    return this.sql.exec(
      "INSERT INTO gates (id,expiry,n) VALUES (?, ?, 1) ON CONFLICT(id) DO UPDATE SET " +
      "n = CASE WHEN expiry <= ? THEN 1 ELSE n+1 END, expiry = CASE WHEN expiry <= ? THEN excluded.expiry ELSE expiry END " +
      "WHERE n < ? OR expiry <= ? RETURNING n", tag(id), now + ttl, now, now, max, now,
    ).toArray().length === 1;
  }

  count(name) {
    this.sql.exec("INSERT INTO totals VALUES (?, 1) ON CONFLICT(name) DO UPDATE SET n=n+1", name);
  }

  eligible(s) {
    return !s.check && s.ready && Date.now() - s.seen < 70000 && Date.now() - s.audited < 150000;
  }

  health() {
    const workers = Array.from(this.sockets).filter(([,s]) => !s.check).map(([ws, s]) => ({
      models: s.models, lane: "community", state: this.eligible(s) ? "verified" : "probation",
      active_jobs: Number(this.jobs.has(ws)), max_concurrent: 1,
    }));
    const verified = workers.filter(w => w.state === "verified").length;
    return {
      service: "qwencoin-hosted-gateway", ok: true,
      pool: { workers, ws_workers: workers.length, http_upstreams: 0 },
      worker_auth: { fail_closed: true, community_lane: {
        enabled: true, auth: "bip340_signed_self_enroll", routing: "explicit_opt_in",
        signed_hello_required: true, max_workers: LIMIT, verified_workers: verified,
        probation_workers: workers.length - verified, canary_auditor: workers.length ? "active" : "standby",
      } },
      totals: Object.fromEntries(this.sql.exec("SELECT name,n FROM totals").toArray().map(r => [r.name, r.n])),
      settlement: { automatic_worker_payout: false, per_reply_hardware_attestation: false },
    };
  }

  models(community) {
    return { object: "list", community, data: MODELS.map(id => {
      const eligible = [...this.sockets.entries()].filter(([, s]) => this.eligible(s) && s.models.includes(id));
      return {
        id, trusted_workers: 0, community_workers: eligible.length, live_workers_with_consent: eligible.length,
        requires_community_consent: eligible.length > 0, live_workers: community ? eligible.length : 0,
        idle_workers: community ? eligible.filter(([ws, s]) => !s.probe && !this.jobs.has(ws)).length : 0,
        available: community && eligible.length > 0,
      };
    }) };
  }

  async fetch(request) {
    const { pathname, searchParams } = new URL(request.url);
    if (request.method === "GET" && pathname === CONNECT) return this.connect(request);
    if (request.method === "GET" && pathname === "/health") return reply(this.health());
    if (request.method === "GET" && pathname === "/v1/models") {
      const scope = searchParams.getAll("community");
      return reply(this.models(scope.length === 1 && ["true", "1"].includes(scope[0])));
    }
    if (request.method === "POST" && pathname === "/v1/chat/completions") {
      const job = await readJob(request);
      if (!job) return fail(400, "explicit_community_consent_and_bounded_text_required");
      if (request.signal.aborted) return fail(499, "cancelled");
      const match = [...this.sockets.entries()].find(([ws, s]) =>
        this.eligible(s) && !s.probe && !this.jobs.has(ws) && s.models.includes(job.model));
      if (!match) return fail(503, "no_idle_community_worker");
      if (!this.gate("jobs", 120, 60000)) return fail(429, "busy");
      return this.dispatch(match[0], job, request.signal);
    }
    return fail(404, "not_found");
  }

  async connect(request) {
    const h = request.headers;
    if (h.get("upgrade")?.toLowerCase() !== "websocket") return fail(426, "websocket_required");
    if (this.sockets.size >= LIMIT) return fail(503, "pool_full");
    // No heartbeat alarm runs between sessions. Expire admission records
    // even when every incoming connection fails signature verification.
    if (!this.sockets.size && Date.now() >= this.nextSweep) {
      this.sql.exec("DELETE FROM gates WHERE expiry <= ?", Date.now());
      this.nextSweep = Date.now() + 60000;
    }
    if (!this.gate("connects", 80, 60000) || !this.gate("ip:" + (h.get("cf-connecting-ip") || "unknown"), 10, 60000)) {
      return fail(429, "retry_later");
    }
    const pub = h.get("x-worker-pubkey"), ts = h.get("x-worker-ts"), nonce = h.get("x-worker-nonce");
    if (!/^\d{10}$/.test(ts) || !fresh(Number(ts)) || !/^[0-9a-f]{32,64}$/.test(nonce) ||
        !signed(pub, h.get("x-worker-sig"), `qwg-worker-auth-v1:${CONNECT}:${ts}:${nonce}`)) {
      return fail(401, "invalid_worker_signature");
    }
    if (!this.gate("nonce:" + pub + ":" + nonce, 1, 2 * SKEW)) return fail(409, "replayed_signature");
    if (!this.gate("key:" + pub, 5, 60000)) return fail(429, "retry_later");
    if ([...this.sockets.values()].some(s => s.pub === pub)) return fail(409, "already_connected");
    const [client, server] = Object.values(new WebSocketPair());
    const now = Date.now();
    const check = new URL(request.url).searchParams.get("check") === "1";
    const session = { pub, check, models: [], seen: now, joined: now, ready: false, probes: 0, frames: 0, window: now };
    this.ctx.acceptWebSocket(server);
    this.sockets.set(server, session);
    server.serializeAttachment(session);
    if (this.sockets.size === 1) await this.ctx.storage.setAlarm(now + 10000);
    return new Response(null, { status: 101, webSocket: client });
  }

  probe(ws, s) {
    const r = crypto.getRandomValues(new Uint16Array(2));
    const a = 10 + r[0] % 89, b = 10 + r[1] % 89;
    const id = crypto.randomUUID();
    const model = s.models[Math.floor(s.probes / 2) % s.models.length];
    s.probe = { id, expected: String(a + b), answer: "", deadline: Date.now() + 25000 };
    ws.serializeAttachment(s);
    send(ws, { type: "infer", job_id: id, model, max_tokens: 32, temperature: 0, enable_thinking: false,
      messages: [{ role: "user", content: `What is ${a} + ${b}? Reply with the integer only.` }] });
  }

  webSocketMessage(ws, raw) {
    const s = this.sockets.get(ws);
    if (!s) return;
    const now = Date.now();
    try {
      if (typeof raw !== "string" || raw.length > 8192) return this.drop(ws);
      if (now - s.window >= 1000) { s.frames = 0; s.window = now; }
      if (++s.frames > 1024 || now - s.seen >= 70000) return this.drop(ws);
      const m = JSON.parse(raw);
      if (!s.models.length) {
        if (now - s.joined > 10000 || !validHello(m, s.pub) ||
            !this.gate("hello:" + s.pub + ":" + m.hello_ts, 1, 2 * SKEW)) return this.drop(ws);
        s.models = m.models;
        send(ws, { type: "registered", ...(s.check ? {check:true} : {}), lane: "community", state: "probation", max_concurrent: 1 });
        return this.probe(ws, s);
      }
      s.seen = now;
      if (m.type === "ping" || m.type === "pong") {
        if (m.type === "ping") send(ws, { type: "pong", ts: Math.floor(now / 1000) });
        ws.serializeAttachment(s);
        return;
      }
      if (s.probe) {
        const p = s.probe;
        if (now > p.deadline || m.job_id !== p.id) return this.drop(ws);
        if (m.type === "delta") {
          if (typeof m.content === "string") p.answer += m.content;
          if (p.answer.length > 80) return this.drop(ws);
          ws.serializeAttachment(s);
          return;
        }
        if (m.type !== "done" || p.answer.trim() !== p.expected) {
          this.count("canary_failures");
          return this.drop(ws);
        }
        this.count("canaries_passed");
        s.probes++;
        if (s.probes < 2 * s.models.length) return this.probe(ws, s);
        if (s.check) {
          this.count("self_checks_passed");
          send(ws,{type:"checked",probes:s.probes});
          this.sockets.delete(ws);
          ws.close(1000,"checks passed");
          return;
        }
        s.ready = true;
        s.probe = null;
        s.audited = now;
        ws.serializeAttachment(s);
        return;
      }
      const job = this.jobs.get(ws);
      if (!job || m.job_id !== job.id) return;
      if (m.type === "delta") {
        // Ignore private reasoning fields. Never forward raw worker events.
        const delta = typeof m.content === "string" ? m.content : "";
        job.bytes += enc.encode(delta).length;
        if (++job.frames > 1024 || job.bytes > job.limit * 24) return this.drop(ws);
        if (delta) job.delta(delta);
        return;
      }
      if (m.type !== "done" || !job.text.trim()) return this.drop(ws);
      job.finish(m.finish_reason === "length" ? "length" : "stop", m.usage);
      ws.serializeAttachment(s);
    } catch { this.drop(ws); }
  }

  dispatch(ws, input, signal) {
    const { stream, ...payload } = input;
    const id = crypto.randomUUID();
    const base = { id: "chatcmpl-" + id, created: Math.floor(Date.now()/1000), model: input.model };
    const headers = { "content-type": "text/event-stream; charset=utf-8", "cache-control": "no-store" };
    let resolve, controller, timer;
    const pending = new Promise(done => { resolve = done; });
    const frame = data => controller.enqueue(enc.encode("data: " + JSON.stringify(data) + "\n\n"));
    const chunk = (delta, finish_reason = null) => frame({ ...base, object: "chat.completion.chunk",
      choices: [{ index: 0, delta, finish_reason }] });
    const abort = () => {
      if (this.jobs.get(ws) !== job) return;
      try { send(ws, { type: "cancel", job_id: id }); } catch {}
      job.finish(null);
    };
    const job = {
      id, text: "", frames: 0, bytes: 0, limit: input.max_tokens,
      delta: text => {
        job.text += text;
        if (stream) chunk({ content: text });
      },
      finish: (reason, rawUsage) => {
        if (!this.jobs.delete(ws)) return;
        clearTimeout(timer);
        signal.removeEventListener("abort", abort);
        this.count(reason ? "jobs_completed" : "jobs_failed");
        const usage = {};
        if (Number.isSafeInteger(rawUsage?.prompt_tokens) && rawUsage.prompt_tokens >= 0 && rawUsage.prompt_tokens <= 32768 &&
            Number.isSafeInteger(rawUsage?.completion_tokens) && rawUsage.completion_tokens >= 0 && rawUsage.completion_tokens <= job.limit) {
          usage.usage = { prompt_tokens: rawUsage.prompt_tokens, completion_tokens: rawUsage.completion_tokens,
            total_tokens: rawUsage.prompt_tokens + rawUsage.completion_tokens };
        }
        if (stream) {
          try {
            if (reason) {
              chunk({}, reason);
              if (usage.usage) frame({ ...base, object: "chat.completion.chunk", choices: [], ...usage });
            } else frame({ error: { message: "Community inference interrupted" } });
            controller.enqueue(enc.encode("data: [DONE]\n\n"));
            controller.close();
          } catch { /* Reader cancelled. */ }
          resolve();
        } else {
          resolve(reason ? reply({ ...base, object: "chat.completion", ...usage, choices: [
            { index: 0, message: { role: "assistant", content: job.text }, finish_reason: reason },
          ] }) : fail(502, "community_inference_interrupted"));
        }
      },
    };
    const body = stream ? new ReadableStream({ start(c) { controller = c; }, cancel: abort }) : null;
    this.jobs.set(ws, job);
    signal.addEventListener("abort", abort, { once: true });
    timer = setTimeout(() => this.drop(ws), 45000);
    try { send(ws, { type: "infer", job_id: id, ...payload }); } catch { this.drop(ws); }
    if (!stream) return pending;
    this.ctx.waitUntil(pending);
    return new Response(body, { headers });
  }

  drop(ws) {
    if (!this.sockets.delete(ws)) return;
    this.jobs.get(ws)?.finish(null);
    try { ws.close(1008, "session ended"); } catch {}
  }
  webSocketClose(ws) { this.drop(ws); }
  webSocketError(ws) { this.drop(ws); }

  async alarm() {
    const now = Date.now();
    this.sql.exec("DELETE FROM gates WHERE expiry <= ?", now);
    for (const [ws, s] of this.sockets) {
      if (now - s.seen >= 70000 || (!s.models.length && now - s.joined >= 10000) ||
          (s.probe && now >= s.probe.deadline)) {
        this.drop(ws);
        continue;
      }
      try {
        if (s.ready && now - s.audited >= 60000 && !s.probe && !this.jobs.has(ws)) this.probe(ws, s);
        else if (s.models.length && now - s.seen >= 25000) send(ws, { type: "ping", ts: Math.floor(now / 1000) });
      } catch { this.drop(ws); }
    }
    if (this.sockets.size) await this.ctx.storage.setAlarm(now + 10000);
  }
}
