import { poolState } from "./pools.js";
import { DEFAULT_MODELS } from "./generated_assets.js";

export async function gpuPage(request,env) {
  const health = await poolState(env);
  const lane = health?.worker_auth?.community_lane;
  const open = lane && lane.enabled && health.pool.workers.length < lane.max_workers;
  const available = lane ? lane.max_workers - health.pool.workers.length : 0;
  const first = DEFAULT_MODELS.find(m=>m.id.includes("Qwen3-4B"));
  const models = [first,...DEFAULT_MODELS.filter(m=>m!==first)].filter(m=>m && /^staccs\/[A-Za-z0-9_.-]+$/.test(m.id));
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Share a GPU · aichat.fyi</title><style>
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 40% -5%,#103036,transparent 60%),#07090f;color:#f4f8fc;font:16px/1.5 system-ui,sans-serif;min-height:100dvh}
main{width:min(580px,100%);padding:clamp(24px,8vh,84px) 20px;margin:auto}
a{color:#91f0e1;text-underline-offset:3px}nav{display:flex;align-items:center;justify-content:space-between;font-size:14px}
nav a{text-decoration:none;font-weight:650;color:white}nav span{color:#a4f6d4;background:#073126;border-radius:18px;padding:4px 12px}
h1{font-size:clamp(36px,8vw,52px);line-height:1.1;letter-spacing:-.04em;margin:38px 0 12px}
p{color:#c0cbd8;margin:10px 0 20px}strong{font-weight:660;color:#effefa}
label{font-size:14px}select,button,code{display:block;width:100%;border-radius:12px;border:1px solid #384754;color:inherit;background:#0c121b;font:inherit;padding:12px}
select{margin:8px 0 12px;font-size:14px}code{overflow-wrap:anywhere;font:14px/1.55 ui-monospace,monospace;background:#080b10;color:#b6ebe4}
small{color:#abbaca;font-size:14px;display:block;margin:16px 0}button{background:#91f0e1;color:#06211e;font-weight:720;border:0;cursor:pointer;min-height:50px}button:active{background:#50cebc}
footer{margin-top:24px;font-size:14px;color:#b7c4cc}
</style></head><body><main>
<nav><a href="/">← aichat.fyi</a><span>${lane ? lane.verified_workers+" verified" : "Status unavailable"}</span></nav>
<h1>Share your GPU</h1>
${open ? `<p><strong>${available} open slots</strong> · Two checks before your first job.</p>
<label for="model">Model running on 127.0.0.1:8080</label>
<select id="model">${models.map(m=>'<option>'+m.id+'</option>').join("")}</select>
<code id="cmd"></code>
<small>Run with uv on a dedicated local model server without tools. This connects to aichat.fyi and accepts public text jobs, one at a time. It uses your power and bandwidth. No automatic payouts. Stop with Ctrl+C.</small>
<button id="copy" aria-live="polite">Copy join command</button>
<footer><a href="/v1/workers">Live workers</a> · <a href="/v1/workers/telemetry">Verification stats</a></footer>
<script>
const model=document.querySelector("#model"),cmd=document.querySelector("#cmd"),button=document.querySelector("#copy");
function update(){
 cmd.textContent="uvx qwencoin share --community --max-concurrent 1 --upstream http://127.0.0.1:8080 --models "+model.value;
 button.textContent="Copy join command";
}
model.onchange=update;update();
button.onclick=async()=>{
 try{await navigator.clipboard.writeText(cmd.textContent);button.textContent="Copied · Paste in your terminal"}
 catch{const range=document.createRange();range.selectNodeContents(cmd);window.getSelection().removeAllRanges();window.getSelection().addRange(range);button.textContent="Selected · Copy the command"}
};
</script>` : `<p>${lane ? "All slots are occupied." : "We can’t verify worker availability."}</p><a href="/gpu">Check again</a>`}
</main></body></html>`;
  return new Response(request.method === "HEAD" ? null : html,{status:lane ? 200 : 503, headers:{
    "content-type":"text/html; charset=utf-8", "cache-control":"no-store",
    "content-security-policy":"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    "referrer-policy":"no-referrer","x-content-type-options":"nosniff",
  }});
}
