"""Above-the-fold instant chat (/), 1-click Buzz install (/buzz), and quarantined /lab HTML surfaces."""
from __future__ import annotations

import json
from typing import Any


def render_home_html(models: list[dict[str, Any]], *, public_base_url: str = "https://aichat.fyi") -> str:
    models_json = json.dumps(models, ensure_ascii=False)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi · Try Qwencoin Models Free, Then Run Locally for $0</title>
<style>
  :root {{ --bg:#0b0d12; --card:#131722; --line:#242b3d; --fg:#e8edf7; --muted:#93a0b8; --accent:#f7931a; --ok:#3ad29f; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); }}
  header {{ display:flex; align-items:center; justify-content:space-between; padding:14px 20px; border-bottom:1px solid var(--line); }}
  .brand {{ font-weight:700; letter-spacing:.01em; }}
  nav a {{ color:var(--muted); text-decoration:none; margin-left:16px; font-size:14px; }}
  nav a:hover {{ color:var(--fg); }}
  main {{ max-width:900px; margin:20px auto; padding:0 16px 40px; }}
  .hero {{ background:var(--card); border:1px solid var(--line); border-radius:14px; padding:16px; }}
  .bar {{ display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin-bottom:12px; }}
  select, button, textarea {{ font:inherit; color:var(--fg); background:#0f131d; border:1px solid var(--line); border-radius:10px; padding:9px 12px; }}
  button.primary {{ background:var(--accent); color:#111; border-color:var(--accent); font-weight:600; cursor:pointer; }}
  button.ghost {{ cursor:pointer; }}
  #chat {{ min-height:280px; max-height:460px; overflow:auto; padding:12px; background:#090b10; border:1px solid var(--line); border-radius:10px; margin-bottom:12px; }}
  .msg {{ margin:10px 0; line-height:1.45; white-space:pre-wrap; }}
  .msg.user {{ color:#c8d8ff; }}
  .msg.assistant {{ color:var(--fg); }}
  .footer-cta {{ margin-top:6px; font-size:12px; color:var(--muted); display:flex; flex-wrap:wrap; gap:10px; align-items:center; }}
  .footer-cta a, .footer-cta button {{ font-size:12px; padding:3px 8px; border-radius:6px; color:var(--ok); border:1px solid #234237; background:#0d1a16; text-decoration:none; cursor:pointer; }}
  .composer {{ display:flex; gap:10px; }}
  .composer textarea {{ flex:1; min-height:54px; resize:vertical; }}
  .subcards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(250px,1fr)); gap:12px; margin-top:16px; }}
  .sub {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:14px; font-size:13px; color:var(--muted); }}
  .sub h3 {{ margin:0 0 6px; color:var(--fg); font-size:14px; }}
  code {{ background:#090b10; padding:2px 6px; border-radius:6px; color:#ffd49b; font-size:12px; }}
</style>
</head>
<body>
<header>
  <div class="brand">aichat.fyi · Qwencoin OpenRouter Funnel</div>
  <nav>
    <a href="https://huggingface.co/staccs" target="_blank" rel="noopener">Hugging Face (staccs)</a>
    <a href="/buzz">1-Click Buzz Plugin</a>
    <a href="/rails">12 Rails</a>
    <a href="/run.sh">run.sh</a>
    <a href="/lab">Protocol Lab</a>
  </nav>
</header>
<main>
  <section class="hero">
    <div class="bar">
      <label for="model">Model:</label>
      <select id="model"></select>
      <span id="status" style="font-size:12px;color:#93a0b8;">Ready (0 sats micro-PoW free tier)</span>
    </div>
    <div id="chat"></div>
    <div class="composer">
      <textarea id="prompt" placeholder="Ask anything. Free turns use automatic browser micro-PoW; graduate to $0 unlimited locally via Hugging Face."></textarea>
      <button class="primary" id="send">Send</button>
    </div>
  </section>

  <section class="subcards">
    <div class="sub">
      <h3>Drop-In OpenAI / OpenRouter API (30s)</h3>
      <p>Point Cursor, Goose, Cline, or Open WebUI at <code>{public_base_url}/v1</code> using canonical <code>staccs/*</code> model IDs.</p>
    </div>
    <div class="sub">
      <h3>Run Locally Forever for $0 (2 min)</h3>
      <p><code>uvx qwencoin run</code> or <code>curl -fsSL {public_base_url}/run.sh | sh</code>. Auto-sizes for 16 GB, 24 GB, 36 GB, or 128+ GB hosts with in-weight circuits.</p>
    </div>
    <div class="sub">
      <h3>1-Click Buzz Desktop</h3>
      <p>Install the zero-setup remote-first plugin at <a href="/buzz" style="color:#3ad29f;">/buzz</a> with native WebSocket token streaming.</p>
    </div>
  </section>
</main>
<script>
const MODELS = {models_json};
const sel = document.getElementById("model");
const chat = document.getElementById("chat");
const promptEl = document.getElementById("prompt");
const statusEl = document.getElementById("status");
const historyMsgs = [];
for (const m of MODELS) {{
  const opt = document.createElement("option");
  opt.value = m.id;
  opt.textContent = `${{m.id}} (${{m.ram_gb}} GB local)`;
  sel.appendChild(opt);
}}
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
  const div = document.createElement("div");
  div.className = "msg " + role;
  div.textContent = (role === "user" ? "You: " : "Model: ") + text;
  chat.appendChild(div);
  chat.scrollTop = chat.scrollHeight;
  return div;
}}
document.getElementById("send").onclick = async () => {{
  const text = promptEl.value.trim();
  if (!text) return;
  promptEl.value = "";
  addMsg("user", text);
  historyMsgs.push({{ role: "user", content: text }});
  const model = sel.value;
  statusEl.textContent = "Solving micro-PoW stamp...";
  const chResp = await (await fetch("/v1/pow-challenge")).json();
  const pow = await solvePow(chResp.challenge, chResp.bits);
  statusEl.textContent = "Streaming via WebSocket...";
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${{proto}}//${{location.host}}/v1/stream`);
  const aDiv = addMsg("assistant", "");
  let acc = "";
  ws.onopen = () => ws.send(JSON.stringify({{ type: "chat", model, messages: historyMsgs, stream: true, pow }}));
  ws.onmessage = (ev) => {{
    const d = JSON.parse(ev.data);
    if (d.type === "delta") {{
      acc += d.content || "";
      aDiv.textContent = "Model: " + acc;
      chat.scrollTop = chat.scrollHeight;
    }} else if (d.type === "done") {{
      historyMsgs.push({{ role: "assistant", content: acc }});
      const f = document.createElement("div");
      f.className = "footer-cta";
      f.innerHTML = `<span>Served by ${{d.hf_repo}} · ${{d.receipt.cost_sats}} sats (${{d.receipt.rail}}) · Run locally forever for $0:</span>
        <button onclick="navigator.clipboard.writeText('${{d.local_cmd}}')">Copy: ${{d.local_cmd}}</button>
        <a href="${{d.huggingface_url}}" target="_blank" rel="noopener">HF Model Card</a>`;
      aDiv.appendChild(f);
      statusEl.textContent = "Ready";
      ws.close();
    }} else if (d.type === "payment_required") {{
      aDiv.textContent = `Top up ${{d.invoice.amount_sats}} sats (${{d.invoice.bolt11}}) OR run locally for $0: ${{d.local_cmd}}`;
      statusEl.textContent = "Payment or local graduation offered";
      ws.close();
    }} else if (d.type === "error") {{
      aDiv.textContent = "Error: " + d.error;
      statusEl.textContent = "Error";
      ws.close();
    }}
  }};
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
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Install stacc.aichat for Buzz Desktop</title>
<style>
  body {{ margin:0; font-family:ui-sans-serif,system-ui,sans-serif; background:#0b0d12; color:#e8edf7; padding:32px 18px; }}
  .box {{ max-width:680px; margin:0 auto; background:#131722; border:1px solid #242b3d; border-radius:14px; padding:24px; }}
  a.btn {{ display:inline-block; background:#f7931a; color:#111; font-weight:700; text-decoration:none; padding:12px 18px; border-radius:10px; margin:12px 0; }}
  code {{ background:#090b10; padding:3px 7px; border-radius:6px; color:#ffd49b; }}
  p, li {{ color:#b3bfd4; line-height:1.5; }}
</style>
</head>
<body>
<div class="box">
  <h1>1-Click Buzz Desktop Install</h1>
  <p>Install the zero-setup, remote-first <strong>stacc.aichat</strong> plugin in Buzz Desktop v1.0.11+. Connects immediately to <code>{public_base_url}</code> over native WebSocket token streaming with zero local server setup.</p>
  <a class="btn" href="{deep_link}">Install in Buzz Desktop</a>
  <h2>Graduate to $0 Local Inference Anytime</h2>
  <ol>
    <li>Run <code>uvx qwencoin run</code> (or <code>curl -fsSL {public_base_url}/run.sh | sh</code>).</li>
    <li>Open plugin Settings in Buzz and toggle <strong>Connect Local</strong> (<code>http://127.0.0.1:8089</code>).</li>
    <li>Browse canonical weights at <a href="https://huggingface.co/staccs" style="color:#3ad29f;">huggingface.co/staccs</a>.</li>
  </ol>
  <p><a href="/" style="color:#93a0b8;">Back to instant chat</a> · <a href="/rails" style="color:#93a0b8;">12 Settlement Rails</a> · <a href="/lab" style="color:#93a0b8;">Protocol Lab</a></p>
</div>
</body>
</html>
"""


def render_lab_html(*, public_base_url: str = "https://aichat.fyi") -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi · Protocol Lab</title>
<style>
  body {{ margin:0; font-family:ui-sans-serif,system-ui,sans-serif; background:#0b0d12; color:#e8edf7; padding:32px 18px; }}
  .box {{ max-width:720px; margin:0 auto; background:#131722; border:1px solid #242b3d; border-radius:14px; padding:24px; }}
  a {{ color:#3ad29f; }}
  li {{ margin:8px 0; color:#b3bfd4; }}
</style>
</head>
<body>
<div class="box">
  <h1>Qwencoin Protocol Lab (Secondary Surfaces)</h1>
  <p>Advanced L1 covenant, explorer, and market surfaces live here so the main landing page stays focused on instant chat and Hugging Face model adoption.</p>
  <ul>
    <li><a href="{public_base_url}/graph/status.json">Graph Status JSON</a></li>
    <li><a href="{public_base_url}/graph/feed.json">Graph Feed JSON</a></li>
    <li><a href="{public_base_url}/ord/inscriptions">Ord Inscriptions Explorer</a></li>
    <li><a href="{public_base_url}/infer/market.json">Pay4Inference Market JSON</a></li>
    <li><a href="https://huggingface.co/staccs">Hugging Face staccs Model Hub</a></li>
  </ul>
  <p><a href="/">Back to Instant Chat</a> · <a href="/buzz">1-Click Buzz Plugin</a> · <a href="/rails">12 Settlement Rails</a></p>
</div>
</body>
</html>
"""


def render_rails_html(rails: list[dict[str, Any]], *, public_base_url: str = "https://aichat.fyi") -> str:
    """Dark HTML catalog showcasing all 12 enabled nontraditional Qwencoin settlement rails."""
    import html as _html

    rows = []
    for r in rails:
        cell = _html.escape(str(r.get("cell", "")))
        rank = int(r.get("rank", 0))
        name = _html.escape(str(r.get("name", "")))
        axis = _html.escape(str(r.get("axis", "")))
        mut = _html.escape(str(r.get("top_mutation", "")))
        hook = _html.escape(str(r.get("hf_funnel_hook", "")))
        hf_repo = _html.escape(str(r.get("hf_repo", "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF")))
        summary = _html.escape(str(r.get("summary", "")))
        badge = '<span class="badge top">TOP 3</span>' if rank <= 3 else '<span class="badge">LIVE</span>'
        rows.append(
            f"""<article class="card">
  <div class="head"><span class="rank">#{rank}</span> <strong>{name}</strong> <code>{cell}</code> <span class="axis">{axis}</span> {badge}</div>
  <p class="sum">{summary}</p>
  <p class="meta"><strong>Mutation:</strong> {mut}</p>
  <p class="meta"><strong>HF Funnel:</strong> {hook} (<a href="https://huggingface.co/{hf_repo}" target="_blank" rel="noopener">{hf_repo}</a>)</p>
  <div class="cmd"><code>uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin rails run {cell}</code></div>
</article>"""
        )
    cards_html = "\n".join(rows)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi · 12 Nontraditional Qwencoin Settlement Rails</title>
<style>
  :root {{ --bg:#0b0d12; --card:#131722; --line:#242b3d; --fg:#e8edf7; --muted:#93a0b8; --accent:#f7931a; --ok:#3ad29f; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); }}
  header {{ display:flex; align-items:center; justify-content:space-between; padding:14px 20px; border-bottom:1px solid var(--line); }}
  nav a {{ color:var(--muted); text-decoration:none; margin-left:16px; font-size:14px; }}
  nav a:hover {{ color:var(--fg); }}
  main {{ max-width:980px; margin:20px auto; padding:0 16px 48px; }}
  .hero {{ background:var(--card); border:1px solid var(--line); border-radius:14px; padding:18px; margin-bottom:18px; }}
  .hero h1 {{ margin:0 0 8px; font-size:22px; }}
  .hero p {{ margin:6px 0; color:var(--muted); line-height:1.5; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:14px; }}
  .card {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:15px; display:flex; flex-direction:column; gap:8px; }}
  .head {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; font-size:14px; }}
  .rank {{ color:var(--accent); font-weight:700; }}
  .axis {{ font-size:12px; color:var(--muted); }}
  .badge {{ font-size:11px; padding:2px 7px; border-radius:999px; background:#142821; color:var(--ok); border:1px solid #244b3d; }}
  .badge.top {{ background:#2d200e; color:var(--accent); border-color:#5a3b14; }}
  .sum {{ margin:0; font-size:13px; color:var(--fg); line-height:1.45; }}
  .meta {{ margin:0; font-size:12px; color:var(--muted); line-height:1.4; }}
  .meta a {{ color:var(--ok); text-decoration:none; }}
  .cmd {{ margin-top:auto; padding-top:6px; }}
  code {{ background:#090b10; padding:3px 6px; border-radius:6px; color:#ffd49b; font-size:12px; word-break:break-all; }}
</style>
</head>
<body>
<header>
  <div><strong>aichat.fyi</strong> · 12 Nontraditional Rails (4 H x 3 V)</div>
  <nav>
    <a href="/">Instant Chat</a>
    <a href="/buzz">1-Click Buzz</a>
    <a href="/v1/rails">JSON API</a>
    <a href="https://huggingface.co/staccs" target="_blank" rel="noopener">HF Models</a>
    <a href="/lab">Protocol Lab</a>
  </nav>
</header>
<main>
  <section class="hero">
    <h1>12 Enabled Weight-Bound &amp; Bitcoin L1 Settlement Rails</h1>
    <p>Every rail below is enabled, stdlib-only, isolated-verified, and backed by <code>staccs/*</code> weight-resident circuits. Top 3 priorities: <strong>#1 DustWarrant (h3_v1)</strong>, <strong>#2 BreachWarrant (h2_v1)</strong>, and <strong>#3 Engram-Seal (h4_v2)</strong>. Top 3 mutations: <strong>H4' Anti-Engram Immunogen</strong>, <strong>V1' Executable Audit Badge + PR-Bond</strong>, and <strong>H3' Streisand Covenants</strong>.</p>
    <p>Verify all 12 locally: <code>uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin rails verify</code> · JSON feed: <a href="{public_base_url}/v1/rails" style="color:#3ad29f;">/v1/rails</a></p>
  </section>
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
