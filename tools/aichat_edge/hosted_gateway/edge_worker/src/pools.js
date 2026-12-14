import { supportsCommunityRouting } from "./worker-directory.js";

export function communityPool(env) {
  return env.COMMUNITY_ORIGIN.getByName("community-v1");
}
export function quota(env, path, body) {
  return env.EDGE_QUOTA.getByName("edge-v1").fetch("https://quota.internal/" + path,
    body ? {method:"POST", body:JSON.stringify(body)} : {});
}

export async function challenge(request, env) {
  const res = await fetch(new URL("/v1/pow-challenge", request.url), {
    headers: {"X-Aichat-Edge-Origin":"1", "Cache-Control":"no-store", Accept:"application/json"},
  });
  if (!res.ok) return res;
  const {challenge, bits, expires_at, free_max_tokens} = await res.json();
  const body = {challenge, bits, expires_at, free_max_tokens};
  try {
    const gate = await quota(env, "remember", {challenge, bits, expires_at});
    body.edge_ready = gate.ok;
  } catch { body.edge_ready = false; }
  return Response.json(body, {headers: {"Cache-Control":"no-store", "Access-Control-Allow-Origin":"*"}});
}

export function connect(request, env) {
  const headers = new Headers({Upgrade: "websocket"});
  for (const name of ["cf-connecting-ip","x-worker-pubkey","x-worker-ts","x-worker-nonce","x-worker-sig","sec-websocket-key","sec-websocket-version"]) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  const check = new URL(request.url).searchParams.get("check") === "1";
  return communityPool(env).fetch("https://community.internal/v1/workers/connect" + (check ? "?check=1" : ""),{headers});
}
export async function poolState(env) {
  if (!env?.COMMUNITY_ORIGIN) return null;
  try {
    const res = await communityPool(env).fetch("https://community.internal/health");
    const state = res.ok && await res.json();
    if (!supportsCommunityRouting(state) || !state.worker_auth.community_lane.enabled) return null;
    return state;
  } catch { return null; }
}

export async function combinedHealth(request,env) {
  const [origin, edge] = await Promise.all([
    fetch(new URL("/health", request.url), {headers:{"X-Aichat-Edge-Origin":"1",Accept:"application/json"},
      signal: AbortSignal.timeout(3200)}).then(r => r.ok ? r.json() : null).catch(()=>null),
    poolState(env),
  ]);
  if (!edge) return origin?.ok ? Response.json(origin) : Response.json({ok:false},{status:503});
  const trusted = (origin?.pool?.workers || []).filter(w => w.lane !== "community")
    .map(w => ({ ...w, lane:"trusted", state:"trusted" }));
  const workers = [...trusted, ...edge.pool.workers];
  return Response.json({
    ...origin, service:edge.service, ok:true, trusted_origin_up: origin?.ok === true,
    pool:{...origin?.pool, workers, ws_workers:workers.length, http_upstreams:origin?.pool?.http_upstreams || 0},
    worker_auth:{...origin?.worker_auth, ...edge.worker_auth},
    community_origin: { transport:"edge_websocket", ...edge.totals, automatic_worker_payout:false,
      verified_workers:edge.worker_auth.community_lane.verified_workers, per_reply_hardware_attestation:false },
  });
}

export async function scopedSnapshot(env, trusted) {
  try {
    const [health, resp] = await Promise.all([poolState(env),
      communityPool(env).fetch("https://community.internal/v1/models?community=1")]);
    const extra = resp.ok && await resp.json();
    if (!health || extra.community !== true || !Array.isArray(extra.data)) return [trusted,null];
    const rows = new Map();
    if (trusted?.community !== true && Array.isArray(trusted?.data)) {
      for (const row of trusted.data) {
        const n = row.trusted_workers ?? (row.requires_community_consent ? 0 : row.live_workers);
        rows.set(row.id,{ ...row, trusted_workers:n, live_workers:n, community_workers:0 });
      }
    }
    for (const entry of extra.data) {
      if (!entry.available || !(entry.community_workers > 0)) continue;
      const row = rows.get(entry.id);
      const n = row?.trusted_workers || 0;
      rows.set(entry.id, { ...row, id:entry.id, available:true, trusted_workers:n,
        community_workers:entry.community_workers, live_workers:n + entry.community_workers,
        idle_workers: (row?.idle_workers || 0) + entry.idle_workers, community_idle:entry.idle_workers,
        community_origin:"edge", community_text_only:true, max_community_bytes:24576 });
    }
    return [{ data:[...rows.values()],community:true },health];
  } catch { return [trusted,null]; }
}

export function supportedText(messages, req) {
  if (req.tools?.length || req.tool_choice || req.functions || req.function_call ||
      !Array.isArray(messages) || !messages.length || messages.length > 32 ||
      (req.temperature != null && (!Number.isFinite(req.temperature) || req.temperature < 0 || req.temperature > 2))) return false;
  return messages.some(m => m?.role === "user" && typeof m.content === "string" && m.content.trim()) &&
    messages.every(m => ["system","assistant","user"].includes(m?.role) &&
      typeof m.content === "string" && m.content.length <= 16384 && !m.tool_calls) &&
    new TextEncoder().encode(JSON.stringify(messages)).length <= 24576;
}

export function inferCommunity(env, input, signal) {
  if (input.community !== true) return Response.json({error:{code:"community_opt_in_required"}},{status:403});
  const {model,messages,max_tokens,temperature,stream} = input;
  return communityPool(env).fetch("https://community.internal/v1/chat/completions",{
    method:"POST", headers:{"content-type":"application/json"}, signal,
    body:JSON.stringify({model, messages:messages.map(({role,content})=>({role,content})),
      community:true, max_tokens, temperature, stream}),
  });
}
