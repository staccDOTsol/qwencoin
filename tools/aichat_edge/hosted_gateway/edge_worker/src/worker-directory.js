// Project only publicly useful fields. The gateway's raw health payload may
// include hostnames, payout metadata and per-worker configuration.
const websocket = "wss://aichat.fyi/v1/workers/connect";
const count = n => Number.isSafeInteger(n) && n >= 0 ? n : null;

// The enrollment flag predates per-request prompt isolation. It is not
// sufficient on its own to authorize routing to independent workers.
export function supportsCommunityRouting(report) {
  const auth = report?.worker_auth;
  const lane = auth?.community_lane;
  return report?.ok === true && report.service === "qwencoin-hosted-gateway" &&
    auth?.fail_closed === true && lane?.auth === "bip340_signed_self_enroll" &&
    lane.routing === "explicit_opt_in" && lane.signed_hello_required === true;
}

export async function workerDirectory(request, fetchOrigin = fetch) {
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    Allow: "GET, HEAD, OPTIONS",
  };
  const reply = (status, data) => new Response(
    request.method === "HEAD" || status === 204 ? null : JSON.stringify(data),
    { status, headers }
  );
  if (request.method === "OPTIONS") return reply(204);
  if (!["GET", "HEAD"].includes(request.method)) {
    return reply(405, {
      error: "websocket_required",
      message: "Check GET /v1/workers/enroll, then sign the WebSocket upgrade and registration. Never send a private key.",
      connect: websocket,
    });
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 2500);
  try {
    const res = await fetchOrigin(new URL("/health", request.url), {
      headers: { Accept: "application/json", "X-Aichat-Edge-Origin": "1", "Cache-Control": "no-cache" },
      signal: controller.signal,
    });
    if (!res.ok) throw new Error();
    const report = await res.json();
    const auth = report?.worker_auth;
    const lane = auth?.community_lane;
    const pool = report?.pool;
    if (report?.ok !== true || report.service !== "qwencoin-hosted-gateway" ||
        typeof lane?.enabled !== "boolean" || !Array.isArray(pool?.workers)) throw new Error();
    const workers = pool.workers.map(w => ({
      models: Array.isArray(w.models) ? w.models.filter(m => typeof m === "string" && /^staccs\/[a-z0-9_.-]{1,128}$/i.test(m)) : [],
      active_jobs: count(w.active_jobs),
      max_concurrent: count(w.max_concurrent),
      lane: ["trusted", "community"].includes(w.lane) ? w.lane : null,
      state: ["trusted", "verified", "degraded", "probation", "quarantined"].includes(w.state) ? w.state : null,
    }));
    const cap = count(lane.max_workers);
    const connected = workers.filter(w => w.lane === "community").length;
    const ready = supportsCommunityRouting(report);
    const state = !lane.enabled ? "disabled" : !ready ? "unverified" :
      cap !== null && connected >= cap ? "full" : "open";
    return reply(200, {
      ok: true, source: "/health", workers, count: workers.length,
      http_upstreams: count(pool.http_upstreams),
      community_lane: {
        enabled: lane.enabled, state, accepting: state === "open", max_workers: cap,
        connected: workers.some(w => !w.lane) ? null : connected,
        auth: "bip340_signed_self_enroll",
        routing: ready ? "explicit_opt_in" : null,
      },
      enrollment: {
        transport: "websocket", connect: websocket,
        command: state === "open" ? "uvx qwencoin share --community" : null,
        message: state === "open"
          ? "Start an OpenAI-compatible local model, then run the command. The client signs the upgrade and registration locally."
          : state === "disabled" ? "Community enrollment is disabled on this gateway."
          : state === "full" ? "All community slots are occupied. Check again later."
          : "Community routing isolation is unconfirmed. Enrollment instructions are paused.",
        ...(ready && lane.enabled ? {
          models: "https://aichat.fyi/v1/models?community=1",
          ...(report.community_origin?.transport === "edge_websocket" ? {
            self_check: websocket + "?check=1",
            checked: count(report.community_origin.self_checks_passed) || 0,
            verified: count(lane.verified_workers),
            text_only:true,
          } : {}),
          consent: (report.community_origin ? "Independent providers can read the messages you send." : "Independent providers can read messages and tools.") + " Set community to true in each chat request to permit this. Listing models does not opt in.",
        } : {}),
        disclosure: "A public worker can receive model requests and verification tasks. No guaranteed jobs or earnings. Keep signing keys private.",
      },
    });
  } catch {
    return reply(503, { ok: false, error: "worker_status_unavailable", community_lane: { state: "unknown", accepting: false } });
  } finally {
    clearTimeout(timeout);
  }
}
