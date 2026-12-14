// Browser and API free Auto only. Do not substitute a named model, touch
// billing, send attachments or transfer community prompts to this provider.
import { quota, supportedText } from "./pools.js";
export const FAST = "@cf/qwen/qwen3-30b-a3b-fp8";
const enc = new TextEncoder();
const headers = {"cache-control":"no-store","access-control-allow-origin":"*"};
const reject = (status,code) => Response.json({error:{code}}, {status,headers});

export async function quickChat(request, env, req) {
  const proof = request.headers.get("X-Qwencoin-Work");
  if (!proof || !env?.EDGE_QUOTA || !env?.AI) return reject(403,"free_proof_required");
  if (req.stream !== true || req.community !== undefined ||
      !["aichat/auto","auto"].includes(req.model) || !supportedText(req.messages, req) ||
      !Object.keys(req).every(k=>["model","messages","max_tokens","fast","stream"].includes(k))) {
    return reject(400,"free_auto_text_only");
  }
  const messages = req.messages.map(({role,content})=>({role,content}));
  if (messages.length > 8) return reject(413,"use_standard_chat");
  const max_tokens = req.max_tokens ?? 512;
  if (!Number.isSafeInteger(max_tokens) || max_tokens < 1 || max_tokens > 512) return reject(400,"invalid_budget");
  const bytes = enc.encode(JSON.stringify(messages)).length;
  if (bytes > 4096) return reject(413,"use_standard_chat");
  // Upper bound using UTF-8 bytes plus a template allowance. No refunds on
  // disconnect. One shared SQL counter for the whole site, across all PoPs.
  const neurons = Math.ceil((bytes + 512) * .004625 + max_tokens * .030475);
  const reserve = await quota(env, "consume", {proof, neurons});
  if (!reserve.ok) return reserve;
  try {
    const stream = await env.AI.run(FAST, {
      messages:[{role:"system",content:"Answer directly and concisely. /no_think"}, ...messages],
      max_tokens, stream:true, chat_template_kwargs:{enable_thinking:false},
    });
    if (!(stream instanceof ReadableStream)) return reject(503,"fast_unavailable");
    return new Response(openAIStream(stream), {headers:{...headers, "content-type":"text/event-stream",
      "X-Aichat-Resolved-Model":FAST, "X-Aichat-Token-Cap":"512","X-Aichat-Rail":"free_pow",
      "access-control-expose-headers":"X-Aichat-Resolved-Model,X-Aichat-Token-Cap"}});
  } catch { return reject(503,"fast_unavailable"); }
}

export function openAIStream(stream) {
  let buf = "", done = false, pending = "", hidden = false, count = 0;
  const dec = new TextDecoder();
  const id = "chatcmpl-" + crypto.randomUUID();
  const chunk = (ctr,delta,finish_reason=null) => ctr.enqueue(enc.encode("data: "+JSON.stringify({
    id,object:"chat.completion.chunk",model:FAST,choices:[{index:0,delta,finish_reason}],
  })+"\n\n"));
  function visible(ctr, text, end = false) {
    pending += text;
    while (pending) {
      const delimiter = hidden ? "</think>" : "<think>";
      const at = pending.indexOf(delimiter);
      if (at >= 0) {
        if (!hidden && at) chunk(ctr, {content:pending.slice(0,at)});
        pending = pending.slice(at+delimiter.length);
        hidden = !hidden;
        continue;
      }
      let n = 0;
      if (!end) for (let i=1;i<delimiter.length;i++) if (pending.endsWith(delimiter.slice(0,i))) n=i;
      if (!hidden && pending.length>n) chunk(ctr,{content:pending.slice(0,pending.length-n)});
      pending = pending.slice(pending.length-n);
      break;
    }
  }
  function line(ctr,line) {
    if (done || !line.startsWith("data:")) return;
    const data = line.slice(5).trim();
    if (!data) return;
    const obj = data === "[DONE]" ? null : JSON.parse(data);
    if (obj?.error) throw new Error("Generation failed");
    const choice = obj?.choices?.[0];
    const text = choice?.delta?.content ?? obj?.response;
    if (typeof text === "string") visible(ctr,text);
    if (!obj || choice?.finish_reason || obj.finish_reason) {
      visible(ctr,"",true);
      chunk(ctr,{},(choice?.finish_reason || obj?.finish_reason) === "length" ? "length" : "stop");
      ctr.enqueue(enc.encode("data: [DONE]\n\n"));
      done = true;
    }
  }
  return stream.pipeThrough(new TransformStream({
    transform(bytes, ctr) {
      count+=bytes.byteLength;
      if (count > 1048576) throw new Error("Stream exceeded limit");
      buf += dec.decode(bytes,{stream:true});
      const lines=buf.split("\n");
      buf=lines.pop();
      for(const l of lines) line(ctr,l);
    },
    flush(ctr) { line(ctr,buf + dec.decode()); if (!done) throw new Error("Incomplete stream"); },
  }));
}
