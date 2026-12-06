"""Minimal instant chat (/), 1-click Buzz install (/buzz), 12 rails (/rails), and /lab HTML surfaces."""
from __future__ import annotations

import html as _html
import json
from typing import Any


def render_home_html(models: list[dict[str, Any]], *, public_base_url: str = "https://aichat.fyi") -> str:
    models_json = json.dumps(models, ensure_ascii=False)
    base = _html.escape(public_base_url.rstrip("/"))
    run_cmd = f"curl -fsSL {base}/run.sh | sh"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi</title>
<style>
  :root {{
    --bg:#101010; --surface:#171717; --composer:#1e1e1e; --hover:#282828;
    --line:#2b2b2b; --line-hi:#424242; --fg:#ffffff; --subtle:#c7c7c7;
    --muted:#8a8a8a; --ok:#3dd68c;
  }}
  * {{ box-sizing:border-box; }}
  html, body {{ height:100%; margin:0; background:var(--bg); color:var(--fg); font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",sans-serif; -webkit-font-smoothing:antialiased; }}
  body {{ display:flex; flex-direction:column; }}
  header {{
    height:52px; flex-shrink:0; display:flex; align-items:center; justify-content:space-between;
    padding:0 20px; border-bottom:1px solid var(--line);
  }}
  .brand {{ font-weight:600; font-size:14.5px; letter-spacing:-0.01em; color:var(--fg); text-decoration:none; }}
  nav {{ display:flex; align-items:center; gap:18px; }}
  nav a {{ color:var(--muted); text-decoration:none; font-size:13.5px; transition:color 120ms ease; }}
  nav a:hover {{ color:var(--fg); }}
  main {{
    flex:1; min-height:0; display:flex; flex-direction:column; align-items:center;
    width:100%; max-width:740px; margin:0 auto; padding:0 18px 20px;
  }}
  #chat {{
    flex:1; width:100%; min-height:0; overflow-y:auto; padding:28px 2px 16px;
    display:flex; flex-direction:column;
  }}
  #chat.is-empty {{ justify-content:center; align-items:center; }}
  .empty-mark {{
    font-size:28px; font-weight:600; letter-spacing:-0.03em; color:var(--fg);
    margin:0; user-select:none;
  }}
  #log {{ width:100%; display:flex; flex-direction:column; gap:16px; }}
  #chat.is-empty #log {{ display:none; }}
  .msg {{ max-width:100%; line-height:1.6; font-size:15px; white-space:pre-wrap; word-break:break-word; }}
  .msg.user {{
    align-self:flex-end; max-width:82%; background:#262626; color:var(--fg);
    padding:10px 15px; border-radius:18px; border:1px solid var(--line);
  }}
  .msg.assistant {{ align-self:flex-start; width:100%; color:#f2f2f2; }}
  .msg-body {{ white-space:pre-wrap; }}
  .footer-cta {{
    margin-top:8px; display:flex; align-items:center; gap:8px; flex-wrap:wrap;
    font-size:12px; color:var(--muted);
  }}
  .footer-cta button, .footer-cta a {{
    font:inherit; font-size:11.5px; color:var(--subtle); background:transparent;
    border:1px solid var(--line); border-radius:999px; padding:2px 9px;
    text-decoration:none; cursor:pointer; transition:border-color 120ms ease, color 120ms ease;
  }}
  .footer-cta button:hover, .footer-cta a:hover {{ border-color:var(--line-hi); color:var(--fg); }}
  .dock {{ width:100%; flex-shrink:0; display:flex; flex-direction:column; gap:10px; padding-top:8px; }}
  .composer-box {{
    width:100%; background:var(--composer); border:1px solid var(--line);
    border-radius:18px; padding:12px 14px 10px; display:flex; flex-direction:column; gap:8px;
    transition:border-color 120ms ease;
  }}
  .composer-box:focus-within {{ border-color:var(--line-hi); }}
  textarea#prompt {{
    width:100%; border:none; outline:none; resize:none; background:transparent;
    color:var(--fg); font:inherit; font-size:15px; line-height:1.5;
    min-height:24px; max-height:180px; padding:0;
  }}
  textarea#prompt::placeholder {{ color:var(--muted); }}
  .composer-foot {{ display:flex; align-items:center; justify-content:space-between; gap:10px; }}
  .foot-left {{ display:flex; align-items:center; gap:8px; position:relative; min-width:0; }}
  .auto-pill {{
    height:26px; padding:0 10px; border-radius:999px; border:1px solid var(--line);
    background:transparent; color:var(--muted); font:inherit; font-size:12px;
    cursor:pointer; display:inline-flex; align-items:center; gap:5px;
  }}
  .auto-pill:hover {{ color:var(--fg); border-color:var(--line-hi); }}
  .model-pop {{
    position:absolute; bottom:34px; left:0; z-index:20;
    background:#222222; border:1px solid var(--line-hi); border-radius:12px;
    padding:8px; box-shadow:0 12px 32px rgba(0,0,0,0.45); display:none;
  }}
  .model-pop.open {{ display:block; }}
  select#model {{
    font:inherit; font-size:12.5px; color:var(--fg); background:var(--bg);
    border:1px solid var(--line); border-radius:8px; padding:6px 8px; max-width:340px;
  }}
  #status {{ font-size:12px; color:var(--muted); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }}
  button#send {{
    width:32px; height:32px; border-radius:999px; border:none; flex-shrink:0;
    background:var(--fg); color:#000000; font-size:16px; font-weight:700;
    cursor:pointer; display:inline-flex; align-items:center; justify-content:center;
    transition:opacity 120ms ease;
  }}
  button#send:hover {{ opacity:0.88; }}
  button#send:disabled {{ opacity:0.35; cursor:default; }}
  .local-strip {{
    width:100%; display:flex; align-items:center; justify-content:center; gap:8px; flex-wrap:wrap;
    padding:8px 12px; border-top:1px solid var(--line); font-size:12.5px; color:var(--muted);
  }}
  .local-strip code {{
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px;
    color:var(--subtle); background:var(--surface); border:1px solid var(--line);
    padding:3px 8px; border-radius:7px;
  }}
  .copy-btn {{
    font:inherit; font-size:12px; color:var(--subtle); background:var(--surface);
    border:1px solid var(--line); border-radius:7px; padding:3px 9px; cursor:pointer;
  }}
  .copy-btn:hover {{ color:var(--fg); border-color:var(--line-hi); }}
</style>
</head>
<body>
<header>
  <a class="brand" href="/">aichat.fyi</a>
  <nav>
    <a href="https://huggingface.co/staccs" target="_blank" rel="noopener">Models</a>
    <a href="/buzz">Buzz</a>
    <a href="/rails">Rails</a>
    <a href="/lab">Lab</a>
  </nav>
</header>
<main>
  <div id="chat" class="is-empty">
    <h1 class="empty-mark" id="emptyMark">aichat.fyi</h1>
    <div id="log" role="log" aria-live="polite"></div>
  </div>
  <div class="dock">
    <div class="composer-box">
      <textarea id="prompt" rows="1" placeholder="Message aichat.fyi" autofocus></textarea>
      <div class="composer-foot">
        <div class="foot-left">
          <button type="button" class="auto-pill" id="modelToggle" aria-expanded="false">Auto &#9662;</button>
          <div class="model-pop" id="modelPop">
            <select id="model" aria-label="Model"></select>
          </div>
          <span id="status"></span>
        </div>
        <button type="button" id="send" aria-label="Send">&#8593;</button>
      </div>
    </div>
    <div class="local-strip">
      <span>Run locally ($0):</span>
      <code id="runShCmd">{run_cmd}</code>
      <button type="button" class="copy-btn" id="copyRunSh">Copy</button>
    </div>
  </div>
</main>
<script>
const MODELS = {models_json};
const sel = document.getElementById("model");
const toggleBtn = document.getElementById("modelToggle");
const pop = document.getElementById("modelPop");
const chat = document.getElementById("chat");
const logEl = document.getElementById("log");
const emptyMark = document.getElementById("emptyMark");
const promptEl = document.getElementById("prompt");
const statusEl = document.getElementById("status");
const sendBtn = document.getElementById("send");
const copyRunBtn = document.getElementById("copyRunSh");
const historyMsgs = [];

const preferredModel =
  (MODELS.find(m => Number(m.live_workers || 0) > 0) ||
   MODELS.find(m => m.id === "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF") ||
   MODELS[0] || {{ id: "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF" }}).id;

for (const m of MODELS) {{
  const opt = document.createElement("option");
  opt.value = m.id;
  opt.textContent = m.id;
  if (m.id === preferredModel) opt.selected = true;
  sel.appendChild(opt);
}}

function shortName(id) {{
  const tail = String(id || "").split("/").pop() || "Auto";
  return tail.replace(/-GGUF$/i, "").replace(/-Qwencoin$/i, "").slice(0, 20);
}}

toggleBtn.onclick = (e) => {{
  e.stopPropagation();
  const next = !pop.classList.contains("open");
  pop.classList.toggle("open", next);
  toggleBtn.setAttribute("aria-expanded", String(next));
}};
sel.onchange = () => {{
  toggleBtn.innerHTML = `${{shortName(sel.value)}} &#9662;`;
  pop.classList.remove("open");
  toggleBtn.setAttribute("aria-expanded", "false");
}};
document.addEventListener("click", (e) => {{
  if (!pop.contains(e.target) && e.target !== toggleBtn) {{
    pop.classList.remove("open");
    toggleBtn.setAttribute("aria-expanded", "false");
  }}
}});

copyRunBtn.onclick = () => {{
  const cmd = document.getElementById("runShCmd").textContent || "";
  if (navigator.clipboard) navigator.clipboard.writeText(cmd).catch(() => {{}});
  copyRunBtn.textContent = "Copied";
  setTimeout(() => {{ copyRunBtn.textContent = "Copy"; }}, 1400);
}};

promptEl.addEventListener("input", () => {{
  promptEl.style.height = "auto";
  promptEl.style.height = Math.min(180, Math.max(24, promptEl.scrollHeight)) + "px";
}});
promptEl.addEventListener("keydown", (e) => {{
  if (e.key === "Enter" && !e.shiftKey) {{
    e.preventDefault();
    sendBtn.click();
  }}
}});

async function sha256Hex(str) {{
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
}}
function leadingZeroBitsHex(hex) {{
  let bits = 0;
  for (const ch of hex) {{
    const v = parseInt(ch, 16);
    if (v === 0) {{ bits += 4; }} else {{ bits += 4 - v.toString(2).length; break; }}
  }}
  return bits;
}}
async function solvePow(ch, bits) {{
  for (let n = 0; n < 500000; n++) {{
    const h = await sha256Hex(`${{ch}}:${{n}}`);
    if (leadingZeroBitsHex(h) >= bits) return {{ challenge: ch, nonce: String(n), digest: h }};
  }}
  throw new Error("PoW budget exceeded");
}}
function addMsg(role, text) {{
  if (chat.classList.contains("is-empty")) {{
    chat.classList.remove("is-empty");
    if (emptyMark) emptyMark.style.display = "none";
  }}
  const div = document.createElement("div");
  div.className = "msg " + role;
  const body = document.createElement("div");
  body.className = "msg-body";
  body.textContent = text;
  div.appendChild(body);
  logEl.appendChild(div);
  chat.scrollTop = chat.scrollHeight;
  return {{ div, body }};
}}

sendBtn.onclick = async () => {{
  const text = promptEl.value.trim();
  if (!text) return;
  promptEl.value = "";
  promptEl.style.height = "24px";
  addMsg("user", text);
  historyMsgs.push({{ role: "user", content: text }});
  const model = sel.value || preferredModel;
  sendBtn.disabled = true;
  statusEl.textContent = "Working...";
  try {{
    const chResp = await (await fetch("/v1/pow-challenge")).json();
    const pow = await solvePow(chResp.challenge, chResp.bits);
    statusEl.textContent = "Streaming...";
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${{proto}}//${{location.host}}/v1/stream`);
    const aMsg = addMsg("assistant", "");
    let acc = "";
    ws.onopen = () => ws.send(JSON.stringify({{ type: "chat", model, messages: historyMsgs, stream: true, pow }}));
    ws.onmessage = (ev) => {{
      const d = JSON.parse(ev.data);
      if (d.type === "delta") {{
        acc += d.content || "";
        aMsg.body.textContent = acc;
        chat.scrollTop = chat.scrollHeight;
      }} else if (d.type === "done") {{
        historyMsgs.push({{ role: "assistant", content: acc }});
        const f = document.createElement("div");
        f.className = "footer-cta";
        const sats = Number((d.receipt && d.receipt.cost_sats) || 0);
        const span = document.createElement("span");
        span.textContent = `${{sats}} sats`;
        const cpBtn = document.createElement("button");
        cpBtn.type = "button";
        cpBtn.textContent = "Copy uvx";
        cpBtn.onclick = () => {{
          if (navigator.clipboard) navigator.clipboard.writeText(d.local_cmd || "").catch(() => {{}});
          cpBtn.textContent = "Copied";
          setTimeout(() => {{ cpBtn.textContent = "Copy uvx"; }}, 1400);
        }};
        const hfLink = document.createElement("a");
        hfLink.href = d.huggingface_url || "https://huggingface.co/staccs";
        hfLink.target = "_blank";
        hfLink.rel = "noopener";
        hfLink.textContent = "Hugging Face";
        f.appendChild(span);
        f.appendChild(cpBtn);
        f.appendChild(hfLink);
        aMsg.div.appendChild(f);
        statusEl.textContent = "Ready";
        sendBtn.disabled = false;
        ws.close();
      }} else if (d.type === "payment_required") {{
        const amt = d.amount_sats || (d.invoice && d.invoice.amount_sats) || 25;
        const bolt11 = d.bolt11 || (d.invoice && d.invoice.bolt11) || "";
        aMsg.body.textContent = `${{amt}} sats (${{bolt11}}) or run locally: ${{d.local_cmd || "uvx qwencoin run"}}`;
        statusEl.textContent = "Payment required";
        sendBtn.disabled = false;
        ws.close();
      }} else if (d.type === "error") {{
        aMsg.body.textContent = "Error: " + (d.error || d.message || "stream error");
        statusEl.textContent = "Error";
        sendBtn.disabled = false;
        ws.close();
      }}
    }};
    ws.onerror = () => {{
      statusEl.textContent = "Error";
      sendBtn.disabled = false;
    }};
  }} catch (err) {{
    statusEl.textContent = "Error";
    sendBtn.disabled = false;
  }}
}};
</script>
</body>
</html>
"""


def render_buzz_html(
    *,
    repo_url: str = "https://github.com/staccDOTsol/qwencoin-buzz-plugin",
    public_base_url: str = "https://aichat.fyi",
) -> str:
    deep_link = f"buzz://plugin-install?repository={repo_url}&ref=main"
    slug = repo_url.replace("https://github.com/", "").strip("/")
    base = _html.escape(public_base_url.rstrip("/"))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi · Buzz</title>
<style>
  :root {{ --bg:#101010; --surface:#171717; --line:#2b2b2b; --line-hi:#424242; --fg:#ffffff; --subtle:#c7c7c7; --muted:#8a8a8a; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; min-height:100vh; display:flex; flex-direction:column; font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",sans-serif; background:var(--bg); color:var(--fg); }}
  header {{ height:52px; display:flex; align-items:center; justify-content:space-between; padding:0 20px; border-bottom:1px solid var(--line); }}
  .brand {{ font-weight:600; font-size:14.5px; color:var(--fg); text-decoration:none; }}
  nav {{ display:flex; gap:18px; }}
  nav a {{ color:var(--muted); text-decoration:none; font-size:13.5px; }}
  nav a:hover {{ color:var(--fg); }}
  main {{ flex:1; display:flex; align-items:center; justify-content:center; padding:24px 16px; }}
  .box {{ width:100%; max-width:460px; background:var(--surface); border:1px solid var(--line); border-radius:16px; padding:28px 24px; display:flex; flex-direction:column; gap:16px; align-items:center; text-align:center; }}
  h1 {{ margin:0; font-size:22px; font-weight:600; letter-spacing:-0.02em; }}
  a.btn {{
    display:inline-flex; align-items:center; justify-content:center; width:100%;
    background:#ffffff; color:#000000; font-weight:600; font-size:14.5px;
    text-decoration:none; padding:12px 18px; border-radius:11px;
  }}
  a.btn:hover {{ opacity:0.9; }}
  .row {{ width:100%; display:flex; align-items:center; justify-content:space-between; gap:8px; background:var(--bg); border:1px solid var(--line); border-radius:10px; padding:8px 10px; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:var(--subtle); overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }}
  button.cp {{ font:inherit; font-size:12px; color:var(--subtle); background:var(--surface); border:1px solid var(--line); border-radius:7px; padding:4px 10px; cursor:pointer; flex-shrink:0; }}
  button.cp:hover {{ color:var(--fg); border-color:var(--line-hi); }}
  .sub {{ font-size:12px; color:var(--muted); }}
</style>
</head>
<body>
<header>
  <a class="brand" href="/">aichat.fyi</a>
  <nav>
    <a href="https://huggingface.co/staccs" target="_blank" rel="noopener">Models</a>
    <a href="/buzz">Buzz</a>
    <a href="/rails">Rails</a>
    <a href="/lab">Lab</a>
  </nav>
</header>
<main>
  <div class="box">
    <h1>Buzz Plugin</h1>
    <a class="btn" href="{deep_link}">Install in Buzz</a>
    <div class="row">
      <code id="repoSlug">{_html.escape(slug)}</code>
      <button type="button" class="cp" onclick="navigator.clipboard&&navigator.clipboard.writeText(document.getElementById('repoSlug').textContent);this.textContent='Copied'">Copy</button>
    </div>
    <div class="sub">Local ($0): <code>curl -fsSL {base}/run.sh | sh</code></div>
  </div>
</main>
</body>
</html>
"""


def render_lab_html(*, public_base_url: str = "https://aichat.fyi") -> str:
    base = _html.escape(public_base_url.rstrip("/"))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi · Protocol Lab</title>
<style>
  :root {{ --bg:#101010; --surface:#171717; --line:#2b2b2b; --fg:#ffffff; --subtle:#c7c7c7; --muted:#8a8a8a; --ok:#3dd68c; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",sans-serif; background:var(--bg); color:var(--fg); }}
  header {{ height:52px; display:flex; align-items:center; justify-content:space-between; padding:0 20px; border-bottom:1px solid var(--line); }}
  .brand {{ font-weight:600; font-size:14.5px; color:var(--fg); text-decoration:none; }}
  nav {{ display:flex; gap:18px; }}
  nav a {{ color:var(--muted); text-decoration:none; font-size:13.5px; }}
  nav a:hover {{ color:var(--fg); }}
  .box {{ max-width:560px; margin:40px auto; background:var(--surface); border:1px solid var(--line); border-radius:14px; padding:24px; }}
  h1 {{ margin:0 0 16px; font-size:20px; font-weight:600; }}
  ul {{ list-style:none; padding:0; margin:0; display:flex; flex-direction:column; gap:10px; }}
  li a {{ color:var(--subtle); text-decoration:none; font-size:14px; }}
  li a:hover {{ color:var(--fg); }}
</style>
</head>
<body>
<header>
  <a class="brand" href="/">aichat.fyi</a>
  <nav>
    <a href="https://huggingface.co/staccs" target="_blank" rel="noopener">Models</a>
    <a href="/buzz">Buzz</a>
    <a href="/rails">Rails</a>
    <a href="/lab">Lab</a>
  </nav>
</header>
<div class="box">
  <h1>Protocol Lab</h1>
  <ul>
    <li><a href="{base}/graph/status.json">/graph/status.json</a></li>
    <li><a href="{base}/graph/feed.json">/graph/feed.json</a></li>
    <li><a href="{base}/ord/inscriptions">/ord/inscriptions</a></li>
    <li><a href="{base}/infer/market.json">/infer/market.json</a></li>
    <li><a href="https://huggingface.co/staccs" target="_blank" rel="noopener">huggingface.co/staccs</a></li>
  </ul>
</div>
</body>
</html>
"""


def render_rails_html(rails: list[dict[str, Any]], *, public_base_url: str = "https://aichat.fyi") -> str:
    """Minimal dark HTML catalog of all 12 enabled Qwencoin settlement rails."""
    base = _html.escape(public_base_url.rstrip("/"))
    rows = []
    for r in rails:
        cell = _html.escape(str(r.get("cell", "")))
        rank = int(r.get("rank", 0))
        name = _html.escape(str(r.get("name", "")))
        axis = _html.escape(str(r.get("axis", "")))
        mut = _html.escape(str(r.get("top_mutation", "")))
        hf_repo = _html.escape(str(r.get("hf_repo", "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF")))
        summary = _html.escape(str(r.get("summary", "")))
        badge = '<span class="badge top">TOP 3</span>' if rank <= 3 else '<span class="badge">LIVE</span>'
        rows.append(
            f"""<article class="card">
  <div class="head"><span class="rank">#{rank}</span> <strong>{name}</strong> <code>{cell}</code> <span class="axis">{axis}</span> {badge}</div>
  <p class="sum">{summary}</p>
  <p class="meta">{mut}</p>
  <div class="foot">
    <a href="https://huggingface.co/{hf_repo}" target="_blank" rel="noopener">{hf_repo.split("/")[-1]}</a>
    <code>qwencoin rails run {cell}</code>
  </div>
</article>"""
        )
    cards_html = "\n".join(rows)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi · Rails</title>
<style>
  :root {{ --bg:#101010; --surface:#171717; --line:#2b2b2b; --line-hi:#424242; --fg:#ffffff; --subtle:#c7c7c7; --muted:#8a8a8a; --ok:#3dd68c; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",sans-serif; background:var(--bg); color:var(--fg); }}
  header {{ height:52px; display:flex; align-items:center; justify-content:space-between; padding:0 20px; border-bottom:1px solid var(--line); }}
  .brand {{ font-weight:600; font-size:14.5px; color:var(--fg); text-decoration:none; }}
  nav {{ display:flex; gap:18px; }}
  nav a {{ color:var(--muted); text-decoration:none; font-size:13.5px; }}
  nav a:hover {{ color:var(--fg); }}
  main {{ max-width:980px; margin:24px auto; padding:0 18px 48px; }}
  .top-row {{ display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; margin-bottom:18px; }}
  h1 {{ margin:0; font-size:20px; font-weight:600; }}
  .top-meta {{ display:flex; align-items:center; gap:10px; font-size:12.5px; color:var(--muted); }}
  .top-meta a {{ color:var(--subtle); text-decoration:none; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(290px,1fr)); gap:12px; }}
  .card {{ background:var(--surface); border:1px solid var(--line); border-radius:12px; padding:14px; display:flex; flex-direction:column; gap:8px; }}
  .head {{ display:flex; flex-wrap:wrap; gap:6px; align-items:center; font-size:13.5px; }}
  .rank {{ color:var(--fg); font-weight:600; }}
  .axis {{ font-size:11.5px; color:var(--muted); }}
  .badge {{ font-size:10.5px; padding:2px 7px; border-radius:999px; background:#142821; color:var(--ok); border:1px solid #244b3d; margin-left:auto; }}
  .badge.top {{ background:#262626; color:var(--fg); border-color:var(--line-hi); }}
  .sum {{ margin:0; font-size:12.5px; color:var(--subtle); line-height:1.45; }}
  .meta {{ margin:0; font-size:11.5px; color:var(--muted); line-height:1.35; }}
  .foot {{ margin-top:auto; padding-top:8px; border-top:1px solid var(--line); display:flex; align-items:center; justify-content:space-between; gap:8px; font-size:11.5px; }}
  .foot a {{ color:var(--muted); text-decoration:none; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }}
  .foot a:hover {{ color:var(--fg); }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; background:var(--bg); border:1px solid var(--line); padding:2px 6px; border-radius:6px; color:var(--subtle); font-size:11.5px; white-space:nowrap; }}
</style>
</head>
<body>
<header>
  <a class="brand" href="/">aichat.fyi</a>
  <nav>
    <a href="https://huggingface.co/staccs" target="_blank" rel="noopener">Models</a>
    <a href="/buzz">Buzz</a>
    <a href="/rails">Rails</a>
    <a href="/lab">Lab</a>
  </nav>
</header>
<main>
  <div class="top-row">
    <h1>12 Rails</h1>
    <div class="top-meta">
      <code>uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin rails verify</code>
      <a href="{base}/v1/rails">/v1/rails</a>
    </div>
  </div>
  <section class="grid">
{cards_html}
  </section>
</main>
</body>
</html>
"""


def render_run_sh() -> str:
    """Serve canonical POSIX run.sh directly from inside tools/hosted_gateway (survives tools/*-only syncs)."""
    return """#!/usr/bin/env sh
# Thin cross-platform bootstrapper for the canonical `qwencoin` local runner.
# Usage:
#   curl -fsSL https://aichat.fyi/run.sh | sh
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF
set -eu

REPO_ARG="${1:-}"
QWENCOIN_PKG="${QWENCOIN_PKG:-git+https://github.com/staccDOTsol/qwencoin}"

say() {
  printf "[qwencoin] %s\\n" "$*"
}

launch_uvx() {
  case "${QWENCOIN_PKG}" in
    git+*|https://*|http://*|/*|./*)
      if [ -n "${REPO_ARG}" ]; then
        exec uvx --from "${QWENCOIN_PKG}" qwencoin run "$@"
      else
        exec uvx --from "${QWENCOIN_PKG}" qwencoin run
      fi
      ;;
    *)
      if [ -n "${REPO_ARG}" ]; then
        exec uvx "${QWENCOIN_PKG}" run "$@"
      else
        exec uvx "${QWENCOIN_PKG}" run
      fi
      ;;
  esac
}

if command -v uvx >/dev/null 2>&1; then
  say "Launching via uvx (${QWENCOIN_PKG})..."
  launch_uvx "$@"
fi

if command -v python3 >/dev/null 2>&1; then
  if python3 -c "import qwencoin_runner" >/dev/null 2>&1; then
    say "Launching local python3 -m qwencoin_runner.cli..."
    if [ -n "${REPO_ARG}" ]; then
      exec python3 -m qwencoin_runner.cli run "$@"
    else
      exec python3 -m qwencoin_runner.cli run
    fi
  fi
fi

if ! command -v uv >/dev/null 2>&1; then
  if command -v curl >/dev/null 2>&1; then
    say "Installing uv bootstrapper (https://astral.sh/uv/install.sh)..."
    curl -LsSf https://astral.sh/uv/install.sh | sh
    PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"
    export PATH
  else
    say "ERROR: install uv (https://docs.astral.sh/uv/) or Python 3.10+ first."
    exit 1
  fi
fi

if command -v uvx >/dev/null 2>&1; then
  launch_uvx "$@"
fi

say "ERROR: uvx not found on PATH after install. Open a new shell and run: uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run"
exit 1
"""
