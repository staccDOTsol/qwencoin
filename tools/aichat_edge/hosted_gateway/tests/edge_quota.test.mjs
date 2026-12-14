import assert from "node:assert/strict";
import { beforeEach, afterEach, test } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";
import { EdgeQuota } from "../edge_worker/src/edge-quota.js";

let db, quota, state, now, failOnSpend;
const challenge = "qwg1.1700000000.6f14adee58ce9400";

// Actual SQLite schema, statements and rollbacks, only the DO API is mocked.
beforeEach(t => {
  now = Date.UTC(2026, 11, 14, 23, 59, 30);
  t.mock.method(Date, "now", () => now);
  db = new DatabaseSync(":memory:");
  failOnSpend = false;
  state = {storage: {
    sql: {exec(text, ...args) {
      if (text.includes("CREATE TABLE")) return db.exec(text);
      if (failOnSpend && text.startsWith("UPDATE edge_challenges")) throw new Error("mock transaction failure");
      const rows = db.prepare(text).all(...args.map(v => v instanceof ArrayBuffer ? new Uint8Array(v) : v));
      return { toArray: () => rows };
    }},
    transactionSync(fn) {
      db.exec("BEGIN");
      try {
        const result = fn();
        db.exec("COMMIT");
        return result;
      } catch (error) { db.exec("ROLLBACK"); throw error; }
    },
  }};
  quota = new EdgeQuota(state);
});
afterEach(() => db.close());

async function call(path, body) {
  const result = await quota.fetch(new Request("https://internal" + path, body === undefined ? {} :
    {method: "POST", body: JSON.stringify(body)}));
  const data = await result.json();
  assert.equal(data.ok, result.status === 200);
  return {status: result.status, ...data};
}

function stamp(name = challenge, valid = true, start = 0) {
  for (let nonce = start; nonce < start + 100000; nonce++) {
    const proof = name + ":" + nonce;
    const hash = createHash("sha256").update(proof).digest();
    const passesNine = hash[0] === 0 && hash[1] < 128;
    // Insufficient proofs still pass one bit, catching a difficulty downgrade.
    if (valid ? passesNine : hash[0] < 128 && !passesNine) return proof;
  }
  throw new Error("no fixture found");
}
const remember = (opts = {}) => call("/remember", {challenge, bits: 9, ...opts});
const consume = body => call("/consume", body);
const status = () => call("/status");

test("only an issued challenge with the original difficulty can win, exactly once", async () => {
  const proof = stamp();
  assert.equal((await consume({proof})).status, 403);
  assert.ok((await remember()).ok);
  await remember({bits: 1});
  assert.equal((await consume({proof: stamp(challenge, false), neurons: 30})).status, 403);
  assert.equal((await status()).pending_challenges, 1);
  const attempts = await Promise.all(Array.from({length: 12}, () => consume({proof, neurons: 30})));
  assert.equal(attempts.filter(r => r.ok).length, 1);
  quota = new EdgeQuota(state);
  await remember();
  assert.equal((await consume({proof: stamp(challenge, true, 5000)})).status, 403);
  assert.deepEqual(await status(), {status: 200, ok: true, neurons_limit: 1200,
    neurons_remaining: 1170, neurons_today: 30, pending_challenges: 0});
  const row = db.prepare("SELECT * FROM edge_challenges").get();
  assert.equal(row.hash.byteLength, 32);
  assert.deepEqual(Buffer.from(row.hash), createHash("sha256").update(challenge).digest());
  assert.ok(!JSON.stringify([row, attempts, await status()]).includes(challenge));
});

test("the earlier of two minutes or actual expiry wins, duplicate registration never extends it", async () => {
  assert.equal((await remember({expires_at: now / 1000})).status, 403);
  assert.ok((await remember({expires_at: now / 1000 + 5})).ok);
  now += 4000;
  await remember();
  now += 1000;
  assert.equal((await consume({proof: stamp()})).status, 403);
  assert.equal((await status()).pending_challenges, 0);
  await remember({challenge: "later", expires_at: now / 1000 + 600});
  now += 120_000;
  assert.equal((await consume({proof: stamp("later")})).status, 403);
});

test("hard UTC daily limit holds across clients, failed reservations preserve proofs", async () => {
  const results = await Promise.all(Array.from({length: 17}, () => consume({neurons: 100})));
  assert.equal(results.filter(r => r.ok).length, 12);
  assert.equal(results.filter(r => r.status === 429).length, 5);
  await remember();
  const proof = stamp();
  assert.equal((await consume({proof, neurons: 1})).status, 429);
  assert.equal((await status()).neurons_remaining, 0);
  assert.equal((await status()).pending_challenges, 1);
  quota = new EdgeQuota(state);
  now += 30_000;
  assert.equal((await status()).neurons_today, 0);
  assert.ok((await consume({proof, neurons: 1200})).ok);
  assert.equal((await status()).neurons_remaining, 0);
  await remember({challenge: "no-compute"});
  assert.ok((await consume({proof: stamp("no-compute")})).ok);
  assert.equal((await status()).neurons_today, 1200);
});

test("no implicit anonymous debit, invalid proof cannot degrade to budget-only mode", async () => {
  for (const body of [{}, [], null, {proof: {}}, {proof: "", neurons: 2}, {proof: null, neurons: 3},
    {proof: "a:b:c"}, {neurons: -1}, {neurons: 0}, {neurons: "1"}, {neurons: 0.5}, {neurons: true}]) {
    assert.equal((await consume(body)).status, 400);
  }
  assert.equal((await consume({neurons: 1201})).status, 429);
  for (const bits of [0, 257, 1.1, "9"]) assert.equal((await remember({bits})).status, 400);
  assert.equal((await status()).neurons_today, 0);
  assert.equal((await call("/consume")).status, 404);
  assert.equal((await call("/status", {})).status, 404);
});

test("an interrupted SQL transaction rolls back both the reservation and proof", async () => {
  await remember();
  const proof = stamp();
  failOnSpend = true;
  await assert.rejects(consume({proof, neurons: 40}), /mock transaction failure/);
  failOnSpend = false;
  assert.equal((await status()).neurons_today, 0);
  assert.ok((await consume({proof, neurons: 40})).ok);
});

test("bursts and full persistent buckets reject without writes and recover after expiry", async () => {
  const changes = () => db.prepare("SELECT total_changes() AS n").get().n;
  for (let second = 0; second < 64; second++) {
    for (let i = 0; i < 32; i++) assert.ok((await remember({challenge: second + "-" + i})).ok);
    const before = changes();
    assert.equal((await remember()).status, 429);
    assert.equal(changes(), before);
    now += 1000;
  }
  quota = new EdgeQuota(state);
  const before = changes();
  for (let i = 0; i < 40; i++) assert.equal((await remember()).status, 429);
  assert.equal(changes(), before);
  assert.equal((await status()).pending_challenges, 2048);
  now += 120_000;
  assert.ok((await remember()).ok);
  assert.equal((await status()).pending_challenges, 1);
});
