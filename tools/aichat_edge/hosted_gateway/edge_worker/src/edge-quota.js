// Internal binding only. Use a single object name for every non-origin model
// and client. Authentication and conservative per-model pricing are upstream.
const DAILY_LIMIT = 1200;
const TTL_MS = 120_000;
const MAX_CHALLENGES = 2048;
const MAX_PER_SECOND = 32;
const DAY_MS = 86_400_000;
const challengePattern = /^[A-Za-z0-9._~-]{1,192}$/;
const proofPattern = /^([A-Za-z0-9._~-]{1,192}):[A-Za-z0-9._~-]{1,64}$/;
const encoder = new TextEncoder();

const reply = (status, body) => Response.json(body, {status, headers: {"Cache-Control": "no-store"}});
const reject = (status, error) => reply(status, {ok: false, error});
const success = () => reply(200, {ok: true});

async function digest(text) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(text)));
}

function leadingZeros(bytes) {
  let bits = 0;
  for (const byte of bytes) {
    if (byte) return bits + Math.clz32(byte) - 24;
    bits += 8;
  }
  return bits;
}

export class EdgeQuota {
  constructor(state) {
    this.storage = state.storage;
    this.sql = state.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS edge_challenges (
        hash BLOB PRIMARY KEY, bits INTEGER NOT NULL, expires INTEGER NOT NULL,
        spent INTEGER NOT NULL DEFAULT 0
      ) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS edge_expiry ON edge_challenges(expires);
      CREATE TABLE IF NOT EXISTS edge_usage (
        id INTEGER PRIMARY KEY CHECK(id=1), day INTEGER NOT NULL,
        neurons INTEGER NOT NULL CHECK(neurons BETWEEN 0 AND ${DAILY_LIMIT})
      );
    `);
    this.window = 0;
    this.issued = 0;
    this.fullUntil = 0;
  }

  used(day) {
    return this.sql.exec("SELECT neurons FROM edge_usage WHERE id=1 AND day=?", day).toArray()[0]?.neurons ?? 0;
  }

  status() {
    const now = Date.now();
    const used = this.used(Math.floor(now / DAY_MS));
    const pending = this.sql.exec("SELECT count(*) AS n FROM edge_challenges WHERE spent=0 AND expires>?", now).toArray()[0].n;
    return reply(200, {ok: true, neurons_today: used, neurons_remaining: DAILY_LIMIT - used,
      neurons_limit: DAILY_LIMIT, pending_challenges: pending});
  }

  async remember({challenge, bits, expires_at}) {
    if (typeof challenge !== "string" || !challengePattern.test(challenge)
        || !Number.isInteger(bits) || bits < 1 || bits > 256
        || (expires_at !== undefined && !Number.isSafeInteger(expires_at))) {
      return reject(400, "invalid_challenge");
    }
    const now = Date.now();
    const expires = Math.min(now + TTL_MS, expires_at === undefined ? Infinity : expires_at * 1000);
    if (expires <= now) return reject(403, "expired_challenge");
    // Shed bursts before hashing or touching storage. The persistent cap
    // includes spent tombstones, so solving proofs cannot bypass it.
    const window = Math.floor(now / 1000);
    if (this.window !== window) { this.window = window; this.issued = 0; }
    if (now < this.fullUntil || this.issued >= MAX_PER_SECOND) return reject(429, "challenge_capacity");
    this.issued++;
    const hash = (await digest(challenge)).buffer;
    return this.storage.transactionSync(() => {
      const at = Date.now();
      if (expires <= at) return reject(403, "expired_challenge");
      if (at < this.fullUntil) return reject(429, "challenge_capacity");
      const n = this.sql.exec("SELECT count(*) AS n FROM edge_challenges").toArray()[0].n;
      if (n >= MAX_CHALLENGES) {
        const earliest = this.sql.exec("SELECT min(expires) AS t FROM edge_challenges").toArray()[0].t;
        if (earliest > at) {
          this.fullUntil = earliest;
          return reject(429, "challenge_capacity");
        }
      }
      this.sql.exec("DELETE FROM edge_challenges WHERE expires<=?", at);
      // Repeated registrations cannot downgrade difficulty, extend validity
      // or revive a consumed proof.
      this.sql.exec("INSERT OR IGNORE INTO edge_challenges(hash,bits,expires) VALUES(?,?,?)", hash, bits, expires);
      return success();
    });
  }

  async consume(body) {
    const hasProof = Object.hasOwn(body, "proof");
    const hasBudget = Object.hasOwn(body, "neurons");
    if (!hasProof && !hasBudget) return reject(400, "missing_proof_or_budget");
    if (hasBudget && (!Number.isSafeInteger(body.neurons) || body.neurons < 1)) return reject(400, "invalid_budget");

    let hash, zeros;
    if (hasProof) {
      const match = typeof body.proof === "string" && proofPattern.exec(body.proof);
      if (!match) return reject(400, "malformed_proof");
      const [challenge, proof] = await Promise.all([digest(match[1]), digest(body.proof)]);
      hash = challenge.buffer;
      zeros = leadingZeros(proof);
    }

    // No await between the checks and the commit. Reservations survive
    // provider failure because compute might already have been incurred.
    return this.storage.transactionSync(() => {
      const now = Date.now();
      if (hasProof) {
        const row = this.sql.exec("SELECT bits,expires,spent FROM edge_challenges WHERE hash=?", hash).toArray()[0];
        if (!row || row.spent || row.expires <= now || zeros < row.bits) return reject(403, "invalid_proof");
      }
      if (hasBudget) {
        const day = Math.floor(now / DAY_MS);
        const used = this.used(day);
        if (body.neurons > DAILY_LIMIT - used) return reject(429, "daily_quota_exhausted");
        this.sql.exec("INSERT OR REPLACE INTO edge_usage(id,day,neurons) VALUES(1,?,?)", day, used + body.neurons);
      }
      if (hasProof) this.sql.exec("UPDATE edge_challenges SET spent=1 WHERE hash=?", hash);
      return success();
    });
  }

  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (request.method === "GET" && path === "/status") return this.status();
    if (request.method !== "POST" || !["/remember", "/consume"].includes(path)) return reject(404, "not_found");
    if (Number(request.headers.get("Content-Length")) > 1024) return reject(413, "too_large");
    const body = await request.json().catch(() => null);
    if (!body || typeof body !== "object" || Array.isArray(body)) return reject(400, "invalid_body");
    return path === "/remember" ? this.remember(body) : this.consume(body);
  }
}
