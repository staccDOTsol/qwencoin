// The current pool runs at most 512 tokens per generation. A paid caller
// may request a larger text budget. Only continue a length-truncated text
// reply, on the same model, without replaying payments or tool calls.
export const FREE_LIMIT = 512;
export const PAID_LIMIT = 4096;
export const invalidLimit = n => n != null && (!Number.isSafeInteger(n) || n < 1);
export const paidLimit = (session, x402) =>
  (session.ok && session.trial === false) || x402.ok ? PAID_LIMIT : FREE_LIMIT;

function nextInput(body, text, budget) {
  return { ...body, max_tokens: Math.min(budget, FREE_LIMIT),
    messages: [...body.messages, {role:"assistant", content:text},
      {role:"user", content:"Continue your answer exactly where it ended. Output only the missing continuation, without a preamble or repeating text."}] };
}

function addUsage(total, usage) {
  const prompt_tokens = total?.prompt_tokens ?? Number(usage?.prompt_tokens || 0);
  const completion_tokens = (total?.completion_tokens || 0) + Number(usage?.completion_tokens || 0);
  return {prompt_tokens, completion_tokens, total_tokens: prompt_tokens + completion_tokens};
}

// Bound each origin body before it can be combined or inspected for billing.
// Cancel the reader on timeout/abort without waiting on a stalled transport.
async function* chunks(response, signal) {
  const reader = response.body.getReader(), decoder = new TextDecoder();
  const cancel = () => { reader.cancel().catch(() => {}); };
  let expired = false, remaining = 1024 * 1024;
  const timeout = () => { expired = true; cancel(); };
  let timer = setTimeout(timeout, 30_000);
  signal?.addEventListener("abort", cancel, {once:true});
  try {
    for (let count = 0; count < 4096; count++) {
      const {value,done} = await reader.read();
      if (expired || signal?.aborted) throw new Error("Interrupted model response");
      if (done) { yield decoder.decode(); return; }
      remaining -= value.byteLength;
      if (remaining < 0) break;
      // Keep a total deadline for JSON. For SSE bound idle reads, allowing
      // slow models to keep streaming and clients to exert backpressure.
      if (signal) clearTimeout(timer);
      yield decoder.decode(value, {stream:true});
      if (signal) timer = setTimeout(timeout, 30_000);
    }
    throw new Error("Oversized model response");
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", cancel);
    cancel();
  }
}

async function readJson(response) {
  if (response.headers.get("content-type")?.toLowerCase().includes("text/event-stream")) {
    response.body?.cancel().catch(()=>{});
    throw new Error("Expected a JSON response");
  }
  let text = "";
  for await (const chunk of chunks(response)) text += chunk;
  return JSON.parse(text);
}

async function joinText(first, body, budget, send) {
  const result = await readJson(first);
  const choice = result?.choices?.[0];
  const msg = choice?.message;
  const receiptIds = [first.headers.get("x-aichat-receipt-id")].filter(Boolean);
  let previous = msg?.content;
  let segments = 1;
  while (budget > 0 && choice?.finish_reason === "length" && !msg?.tool_calls?.length &&
         typeof previous === "string" && previous.trim() && msg.content.length < 262144) {
    try {
      const next = await send(nextInput(body, msg.content, budget));
      if (!next?.ok) { next?.body?.cancel().catch(()=>{}); break; }
      const part = await readJson(next);
      const c = part?.choices?.[0];
      const text = c?.message?.content;
      if (part.error || c?.message?.tool_calls?.length || typeof text !== "string" || !text.trim() || text === previous) break;
      previous = text;
      msg.content += text;
      choice.finish_reason = c.finish_reason || "stop";
      if (part.usage || result.usage) result.usage = addUsage(result.usage, part.usage);
      const receipt = next.headers.get("x-aichat-receipt-id");
      if (receipt) receiptIds.push(receipt);
      budget -= FREE_LIMIT;
      segments++;
    } catch { break; } // Keep the partial output and its length indicator.
  }
  if (segments > 1) result.aichat_continuation = {segments, receipt_ids: receiptIds};
  const headers = new Headers(first.headers);
  for (const key of ["content-length","content-encoding","etag"]) headers.delete(key);
  return Response.json(result,{headers});
}

async function* frames(response, signal) {
  let buffer = "";
  for await (const chunk of chunks(response, signal)) {
    buffer += chunk;
    if (buffer.length > 65536) throw new Error("Oversized event");
    const events = buffer.split(/\r?\n\r?\n/);
    buffer = events.pop();
    for (const event of events) {
      if (/^event:\s*error\s*$/m.test(event)) throw new Error("Model stream failed");
      const raw = event.split(/\r?\n/).filter(line => line.startsWith("data:"))
        .map(line => line.slice(5)).join("\n").trim();
      if (raw === "[DONE]") return;
      if (raw) yield JSON.parse(raw);
    }
  }
  if (buffer.trim()) throw new Error("Incomplete model event");
}

async function* continueStream(first, body, budget, send, signal) {
  let response = first, header, finish, usage, text = "", hasTools = false;
  while (response && !signal.aborted) {
    let current = "", currentFinish, currentUsage;
    try {
      for await (const frame of frames(response, signal)) {
        if (signal.aborted) return;
        if (frame.error) { if (!finish) yield frame; break; }
        header ??= { id:frame.id, object:"chat.completion.chunk", created:frame.created, model:body.model };
        if (frame.usage) currentUsage = frame.usage;
        const choice = frame.choices?.[0];
        if (!choice) continue;
        if (choice.finish_reason) currentFinish = choice.finish_reason;
        const delta = {...choice.delta};
        if (finish) delete delta.role;
        if (delta.tool_calls?.length) hasTools = true;
        if (typeof delta.content === "string") current += delta.content;
        if (Object.keys(delta).length) yield {...header, choices:[{index:0,delta,finish_reason:null}]};
      }
    } catch { if (!finish) yield {error:{message:"Model stream interrupted"}}; break; }
    if (currentUsage) usage = addUsage(usage, currentUsage);
    if (currentFinish) finish = currentFinish;
    text += current;
    if (!current?.trim() || currentFinish !== "length" || hasTools || budget <= 0 || text.length >= 262144) break;
    try {
      response = await send(nextInput(body, text, budget), signal);
      if (!response?.ok || !response.headers.get("content-type")?.includes("text/event-stream")) {
        response?.body?.cancel().catch(()=>{}); break;
      }
    } catch { break; }
    budget -= FREE_LIMIT;
  }
  if (header) {
    yield {...header,choices:[{index:0,delta:{},finish_reason:finish || "length"}]};
    if (usage) yield {...header,choices:[],usage};
  }
}

export async function hostedOutput(body, cap, send) {
  const limit = Math.min(cap, body.max_tokens ?? FREE_LIMIT);
  const input = {...body,max_tokens:Math.min(limit,FREE_LIMIT)};
  delete input.max_completion_tokens;
  delete input.max_output_tokens;
  const first = await send(input);
  if (limit <= FREE_LIMIT || !first.ok || !first.body) return first;
  const budget = limit - FREE_LIMIT;
  if (!body.stream) return joinText(first, input, budget, send);
  if (!first.headers.get("content-type")?.includes("text/event-stream")) return first;
  const abort = new AbortController();
  const iterator = continueStream(first,input,budget,send,abort.signal);
  const encoder = new TextEncoder();
  return new Response(new ReadableStream({
    async pull(controller) {
      const {value,done} = await iterator.next();
      controller.enqueue(encoder.encode("data: " + (done ? "[DONE]" : JSON.stringify(value)) + "\n\n"));
      if (done) controller.close();
    },
    cancel() { abort.abort(); iterator.return().catch(()=>{}); },
  }),{headers:{"Content-Type":"text/event-stream","Cache-Control":"no-cache"}});
}
