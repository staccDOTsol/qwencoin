"""Minimal kinetic instant chat (/), 1-click Buzz install (/buzz), 12 rails (/rails), and /lab HTML surfaces."""
from __future__ import annotations

import html as _html
import json
from typing import Any


def _short_model_name(model_id: str) -> str:
    tail = str(model_id or "").split("/")[-1] or "Auto"
    for suffix in ("-GGUF", "-gguf", "-Qwencoin", "-qwencoin"):
        if tail.endswith(suffix):
            tail = tail[: -len(suffix)]
    return tail[:20] or "Auto"


def _render_nav_html() -> str:
    return """  <nav aria-label="Primary">
    <a href="https://huggingface.co/staccs" target="_blank" rel="noopener">Models</a>
    <a href="/buzz">Buzz</a>
    <a href="/rails">Rails</a>
    <a href="/lab">Lab</a>
    <a href="https://holosol.xyz/pulse" target="_blank" rel="noopener noreferrer">Pulse</a>
    <a href="https://noflowers.fyi" target="_blank" rel="noopener noreferrer">No Flowers</a>
  </nav>"""


def _render_proto_links_html(base: str) -> str:
    return (
        f'<div class="proto-links" aria-label="Discovery and specs">'
        f'<a href="{base}/gpu" target="_blank" rel="noopener">Share your GPU</a>'
        f'<span aria-hidden="true">&#183;</span>'
        f'<a href="{base}/openapi.json" target="_blank" rel="noopener">OpenAPI</a>'
        f'<span aria-hidden="true">&#183;</span>'
        f'<a href="{base}/.well-known/x402.json" target="_blank" rel="noopener">x402.json</a>'
        f'<span aria-hidden="true">&#183;</span>'
        f'<a href="{base}/.well-known/agent-card.json" target="_blank" rel="noopener">Agent Card</a>'
        f'<span aria-hidden="true">&#183;</span>'
        f'<a href="{base}/llms.txt" target="_blank" rel="noopener">llms.txt</a>'
        f'<span aria-hidden="true">&#183;</span>'
        f'<a href="https://holosol.xyz/pulse" target="_blank" rel="noopener noreferrer">Holosol Pulse</a>'
        f'</div>'
    )


def _render_credit_footer_html() -> str:
    return (
        '<footer class="x-credit">'
        'Made with <span class="x-heart" title="love">&#9829;</span> by '
        '<a href="https://x.com/staccoverflow" target="_blank" rel="noopener noreferrer">x.com/staccoverflow</a>. '
        'Inspired by the '
        '<a href="https://stateofintent.github.io/epistemic-happ/" target="_blank" rel="noopener noreferrer">Epistemic Resonance hApp</a> '
        '(<a href="https://github.com/StateofIntent/epistemic-happ" target="_blank" rel="noopener noreferrer">code</a>, '
        '<a href="https://stateofintent.github.io/epistemic-happ/" target="_blank" rel="noopener noreferrer">app</a>, '
        '<a href="https://stateofintent.github.io/specification-map/" target="_blank" rel="noopener noreferrer">biology</a>) '
        'and by '
        '<a href="https://ipipublishing.org/index.php/ipil/article/view/177" target="_blank" rel="noopener noreferrer">Bryce Weiner&#39;s holography papers</a>. '
        'Powered by <a href="https://bitcoin.org/" target="_blank" rel="noopener noreferrer">Bitcoin</a>.'
        '</footer>'
    )


HX402_DEFAULT_MINT = "CbVwNM5WuBhrGbZTc1Yfxy8Ec2r85trYznuZe4uJb24D"


def _render_og_meta_html(
    base: str,
    *,
    title: str = "aichat.fyi \u00b7 Free AI chat \u00b7 Free AI + Localhost Desktop Proxy",
    description: str = "Chat free with a live model, up to 512 output tokens per response. Connect desktop apps with a local proxy or bring your own provider key.",
    path: str = "/",
) -> str:
    t = _html.escape(title)
    d = _html.escape(description)
    og_img = f"{base}/og.svg"
    page_url = f"{base}{path}"
    return (
        f'<meta name="description" content="{d}" />\n'
        f'<meta property="og:site_name" content="aichat.fyi" />\n'
        f'<meta property="og:type" content="website" />\n'
        f'<meta property="og:title" content="{t}" />\n'
        f'<meta property="og:description" content="{d}" />\n'
        f'<meta property="og:url" content="{page_url}" />\n'
        f'<meta property="og:image" content="{og_img}" />\n'
        f'<meta property="og:image:width" content="1200" />\n'
        f'<meta property="og:image:height" content="630" />\n'
        f'<meta name="twitter:card" content="summary_large_image" />\n'
        f'<meta name="twitter:title" content="{t}" />\n'
        f'<meta name="twitter:description" content="{d}" />\n'
        f'<meta name="twitter:image" content="{og_img}" />'
    )


def render_og_svg(
    models: list[dict[str, Any]] | None = None,
    *,
    public_base_url: str = "https://aichat.fyi",
    slot: int | None = None,
    toro_sol_nav: float | None = None,
    live_402_hr: int | None = None,
    price_usd: str = "$0.0005",
) -> str:
    """Dynamic 1200x630 SVG OpenGraph card stamped with live workers, slot, NAV, and x402 state."""
    ms = list(models or [])
    default_m = next((m for m in reversed(ms) if int(m.get("live_workers") or 0) > 0), None)
    if default_m is None:
        default_m = next((m for m in ms if m.get("id") == "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"), None)
    if default_m is None and ms:
        default_m = ms[0]
    model_short = _html.escape(_short_model_name(str((default_m or {}).get("id") or "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF")))
    workers = max((int(m.get("live_workers") or 0) for m in ms), default=0)
    worker_lbl = f"{workers} WORKER LIVE" if workers == 1 else f"{workers} WORKERS LIVE"
    slot_txt = f"SLOT {slot:,}" if isinstance(slot, int) and slot > 0 else "SOLANA MAINNET LIVE"
    nav_txt = f"toroSOL {toro_sol_nav:.4f} SOL" if isinstance(toro_sol_nav, (int, float)) and toro_sol_nav > 0 else "toroSOL LIVE NAV"
    rate_txt = f" · {live_402_hr:,} 402/hr" if isinstance(live_402_hr, int) and live_402_hr > 0 else ""
    price_esc = _html.escape(price_usd)
    base_clean = _html.escape(public_base_url.rstrip("/"))
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="aichat.fyi live status card">
  <defs>
    <radialGradient id="g1" cx="18%" cy="20%" r="58%">
      <stop offset="0%" stop-color="#22d3ee" stop-opacity="0.24" />
      <stop offset="100%" stop-color="#07080d" stop-opacity="0" />
    </radialGradient>
    <radialGradient id="g2" cx="84%" cy="24%" r="54%">
      <stop offset="0%" stop-color="#a78bfa" stop-opacity="0.24" />
      <stop offset="100%" stop-color="#07080d" stop-opacity="0" />
    </radialGradient>
    <radialGradient id="g3" cx="50%" cy="88%" r="56%">
      <stop offset="0%" stop-color="#34d399" stop-opacity="0.18" />
      <stop offset="100%" stop-color="#07080d" stop-opacity="0" />
    </radialGradient>
    <linearGradient id="titleGrad" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#ffffff" />
      <stop offset="40%" stop-color="#a5f3fc" />
      <stop offset="75%" stop-color="#c4b5fd" />
      <stop offset="100%" stop-color="#6ee7b7" />
    </linearGradient>
    <linearGradient id="haloBorder" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#22d3ee" />
      <stop offset="50%" stop-color="#a78bfa" />
      <stop offset="100%" stop-color="#34d399" />
    </linearGradient>
  </defs>
  <rect width="1200" height="630" fill="#07080d" />
  <rect width="1200" height="630" fill="url(#g1)" />
  <rect width="1200" height="630" fill="url(#g2)" />
  <rect width="1200" height="630" fill="url(#g3)" />
  <rect x="34" y="34" width="1132" height="562" rx="28" fill="#0d101a" fill-opacity="0.86" stroke="url(#haloBorder)" stroke-width="2" />
  <circle cx="94" cy="96" r="10" fill="#34d399" />
  <text x="118" y="105" font-family="-apple-system,BlinkMacSystemFont,Inter,Segoe UI,sans-serif" font-size="28" font-weight="700" fill="#ffffff">aichat.fyi</text>
  <rect x="854" y="72" width="276" height="44" rx="22" fill="#34d399" fill-opacity="0.14" stroke="#34d399" stroke-opacity="0.45" />
  <text x="992" y="101" text-anchor="middle" font-family="-apple-system,BlinkMacSystemFont,Inter,Segoe UI,sans-serif" font-size="18" font-weight="700" fill="#a7f3d0">3-WAY SYNC · PULSE LIVE</text>
  <text x="80" y="218" font-family="-apple-system,BlinkMacSystemFont,Inter,Segoe UI,sans-serif" font-size="68" font-weight="800" letter-spacing="-2" fill="url(#titleGrad)">FREE AI CHAT.</text>
  <text x="80" y="276" font-family="-apple-system,BlinkMacSystemFont,Inter,Segoe UI,sans-serif" font-size="30" font-weight="600" fill="#d1d5db">Unlimited images &amp; files · 0 account · OpenAI + Anthropic + OpenRouter + Ollama</text>
  <rect x="80" y="320" width="320" height="52" rx="26" fill="#22d3ee" fill-opacity="0.12" stroke="#22d3ee" stroke-opacity="0.42" />
  <text x="240" y="353" text-anchor="middle" font-family="-apple-system,BlinkMacSystemFont,Inter,Segoe UI,sans-serif" font-size="21" font-weight="700" fill="#cffafe">{worker_lbl} · {model_short}</text>
  <rect x="418" y="320" width="356" height="52" rx="26" fill="#34d399" fill-opacity="0.12" stroke="#34d399" stroke-opacity="0.42" />
  <text x="596" y="353" text-anchor="middle" font-family="-apple-system,BlinkMacSystemFont,Inter,Segoe UI,sans-serif" font-size="21" font-weight="700" fill="#a7f3d0">x402 {price_esc} BASE+SOL{rate_txt}</text>
  <rect x="792" y="320" width="328" height="52" rx="26" fill="#a78bfa" fill-opacity="0.12" stroke="#a78bfa" stroke-opacity="0.42" />
  <text x="956" y="353" text-anchor="middle" font-family="-apple-system,BlinkMacSystemFont,Inter,Segoe UI,sans-serif" font-size="21" font-weight="700" fill="#ddd6fe">{slot_txt}</text>
  <rect x="80" y="406" width="1040" height="72" rx="16" fill="#06070d" stroke="#ffffff" stroke-opacity="0.16" />
  <text x="108" y="451" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="24" fill="#a5f3fc">curl -fsSL {base_clean}/proxy.mjs | node -</text>
  <text x="80" y="544" font-family="-apple-system,BlinkMacSystemFont,Inter,Segoe UI,sans-serif" font-size="20" font-weight="600" fill="#8b93a7">{nav_txt} · HX402 Token-2022 · holosol.xyz/pulse</text>
  <text x="1120" y="544" text-anchor="end" font-family="-apple-system,BlinkMacSystemFont,Inter,Segoe UI,sans-serif" font-size="20" font-weight="700" fill="#67e8f9">{base_clean}</text>
</svg>
"""


def render_home_html(models: list[dict[str, Any]], *, public_base_url: str = "https://aichat.fyi") -> str:
    base = _html.escape(public_base_url.rstrip("/"))
    public_base_json = json.dumps(public_base_url.rstrip("/"))
    run_cmd = f"curl -fsSL {base}/run.sh | sh"
    proxy_cmd = f"curl -fsSL {base}/proxy.mjs | node --input-type=module -"
    ollama_cmd = f"curl -fsSL {base}/proxy.mjs | node --input-type=module - --ollama-port 11434"
    claude_cmd = "ANTHROPIC_BASE_URL=http://127.0.0.1:4141 ANTHROPIC_API_KEY=aichat claude --model aichat/auto"
    proxy_cmd_json = json.dumps(f"curl -fsSL {public_base_url.rstrip('/')}/proxy.mjs | node --input-type=module -")
    ollama_cmd_json = json.dumps(f"curl -fsSL {public_base_url.rstrip('/')}/proxy.mjs | node --input-type=module - --ollama-port 11434")
    claude_cmd_json = json.dumps(claude_cmd)

    # HTML is bundled ahead of time. Only the browser's live snapshot can report capacity.
    nav_html = _render_nav_html()
    proto_links_html = _render_proto_links_html(base)
    credit_html = _render_credit_footer_html()
    og_meta_html = _render_og_meta_html(base, path="/")
    hx402_url = f"https://holosol.xyz/api/x402/t22/{HX402_DEFAULT_MINT}"

    return rf"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Ccircle cx='16' cy='16' r='14' fill='%2307080d'/%3E%3Ccircle cx='16' cy='16' r='8' fill='%2322d3ee'/%3E%3Ccircle cx='16' cy='16' r='4' fill='%2334d399'/%3E%3C/svg%3E" />
{og_meta_html}
<style>
  @property --halo-angle {{
    syntax: "<angle>";
    inherits: false;
    initial-value: 0deg;
  }}
  :root {{
    --bg:#07080d; --surface:rgba(16,18,26,0.78); --composer:rgba(14,16,24,0.92);
    --hover:rgba(34,38,54,0.88); --line:rgba(255,255,255,0.09); --line-hi:rgba(255,255,255,0.22);
    --fg:#ffffff; --subtle:#d1d5db; --muted:#8b93a7;
    --cyan:#22d3ee; --violet:#a78bfa; --amber:#f59e0b; --emerald:#34d399; --rose:#fb7185;
    --spring:cubic-bezier(0.34, 1.56, 0.64, 1);
  }}
  * {{ box-sizing:border-box; }}
  html, body {{
    height:100%; width:100%; margin:0; background:var(--bg); color:var(--fg);
    font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",sans-serif;
    -webkit-font-smoothing:antialiased; overflow:hidden;
  }}
  body {{ display:flex; flex-direction:column; position:relative; }}

  /* Deep obsidian ambient aurora + 60fps interactive constellation canvas */
  .bg-aurora {{
    position:fixed; inset:0; z-index:0; pointer-events:none; overflow:hidden;
    background:
      radial-gradient(62% 52% at 18% 18%, rgba(34,211,238,0.09), transparent 70%),
      radial-gradient(56% 48% at 84% 22%, rgba(167,139,250,0.09), transparent 70%),
      radial-gradient(52% 46% at 52% 86%, rgba(245,158,11,0.065), transparent 72%),
      radial-gradient(48% 42% at 78% 76%, rgba(52,211,153,0.06), transparent 70%),
      #07080d;
  }}
  canvas#fx {{ position:fixed; inset:0; width:100%; height:100%; z-index:0; pointer-events:none; }}

  header, main {{ position:relative; z-index:2; }}
  header {{
    height:52px; flex-shrink:0; display:flex; align-items:center; justify-content:space-between; gap:12px;
    padding:0 22px; border-bottom:1px solid var(--line);
    background:rgba(7,8,13,0.58); backdrop-filter:blur(14px);
    max-width:100%; overflow:hidden;
  }}
  .brand {{
    display:inline-flex; align-items:center; gap:8px; flex-shrink:0;
    font-weight:600; font-size:14.5px; letter-spacing:-0.015em; color:var(--fg); text-decoration:none;
  }}
  .orb {{
    width:8px; height:8px; border-radius:999px; background:var(--emerald);
    box-shadow:0 0 10px rgba(52,211,153,0.85), 0 0 22px rgba(52,211,153,0.35);
    animation:orbPulse 2.8s ease-in-out infinite;
    transition:background 200ms ease, box-shadow 200ms ease;
  }}
  body.is-pow .orb {{
    background:var(--amber);
    box-shadow:0 0 12px rgba(245,158,11,0.95), 0 0 26px rgba(245,158,11,0.45);
    animation:orbFast 0.65s ease-in-out infinite;
  }}
  body.is-streaming .orb {{
    background:var(--cyan);
    box-shadow:0 0 12px rgba(34,211,238,0.95), 0 0 28px rgba(34,211,238,0.5);
    animation:orbFast 0.8s ease-in-out infinite;
  }}
  nav {{
    display:flex; align-items:center; gap:18px; min-width:0;
    overflow-x:auto; scrollbar-width:none; white-space:nowrap;
  }}
  nav::-webkit-scrollbar {{ display:none; }}
  nav a {{
    color:var(--muted); text-decoration:none; font-size:13.5px; flex-shrink:0;
    transition:color 140ms ease, text-shadow 140ms ease;
  }}
  nav a:hover {{ color:var(--fg); text-shadow:0 0 14px rgba(34,211,238,0.45); }}

  main {{
    flex:1; min-height:0; display:flex; flex-direction:column; align-items:center;
    width:100%; max-width:780px; margin:0 auto; padding:0 18px 14px; overflow:hidden;
  }}
  #chat {{
    flex:1; width:100%; min-height:0; overflow-y:auto; overflow-x:hidden; padding:22px 4px 14px;
    display:flex; flex-direction:column;
  }}
  #chat.is-empty {{ justify-content:center; align-items:center; }}

  .hero-mark {{
    display:flex; flex-direction:column; align-items:center; gap:12px; user-select:none;
  }}
  .hero-orb-ring {{
    width:40px; height:40px; border-radius:999px; display:flex; align-items:center; justify-content:center;
    background:radial-gradient(circle, rgba(34,211,238,0.18), rgba(167,139,250,0.08) 55%, transparent 72%);
    border:1px solid rgba(255,255,255,0.12);
    box-shadow:0 0 36px rgba(34,211,238,0.2), inset 0 0 14px rgba(167,139,250,0.2);
  }}
  .hero-orb-core {{
    width:11px; height:11px; border-radius:999px;
    background:linear-gradient(135deg, var(--emerald), var(--cyan));
    box-shadow:0 0 16px rgba(34,211,238,0.9), 0 0 30px rgba(52,211,153,0.45);
    animation:orbPulse 2.6s ease-in-out infinite;
  }}
  .empty-mark {{
    margin:0; font-size:38px; font-weight:700; letter-spacing:-0.04em; line-height:1.05;
    background:linear-gradient(100deg, #ffffff 0%, #a5f3fc 26%, #c4b5fd 52%, #fde68a 76%, #ffffff 100%);
    background-size:240% 100%;
    -webkit-background-clip:text; background-clip:text; color:transparent;
    animation:shimmerText 7.5s linear infinite;
    filter:drop-shadow(0 0 24px rgba(167,139,250,0.22));
  }}

  #log {{ width:100%; display:flex; flex-direction:column; gap:16px; }}
  #chat.is-empty #log {{ display:none; }}

  .msg {{
    max-width:100%; line-height:1.62; font-size:15px; word-break:break-word; overflow-wrap:anywhere;
    animation:msgIn 240ms var(--spring) both;
  }}
  .msg.user {{
    align-self:flex-end; max-width:84%;
    background:linear-gradient(180deg, rgba(36,40,56,0.92), rgba(24,27,39,0.92));
    color:var(--fg); padding:10px 15px; border-radius:18px;
    border:1px solid rgba(255,255,255,0.12);
    box-shadow:0 6px 24px rgba(0,0,0,0.28);
    display:flex; flex-direction:column; gap:8px;
  }}
  .msg.user .msg-body {{ white-space:pre-wrap; }}
  .msg-atts {{ display:flex; flex-wrap:wrap; gap:7px; align-items:center; }}
  .msg-att-img {{
    min-width:48px; min-height:48px; max-width:168px; max-height:112px; border-radius:10px; object-fit:cover;
    border:1px solid rgba(255,255,255,0.16); background:rgba(7,8,13,0.82); display:block;
  }}
  .msg-att-file {{
    display:inline-flex; align-items:center; gap:6px; font-size:12px; color:#e5e7eb;
    background:rgba(7,8,13,0.68); border:1px solid rgba(34,211,238,0.28);
    border-radius:8px; padding:4px 9px; max-width:100%; overflow:hidden;
  }}
  .msg-att-file span:last-child {{ overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }}

  .msg.assistant {{
    align-self:flex-start; width:100%; color:#f3f4f6;
    padding:4px 2px; border-radius:12px; transition:background 420ms ease;
  }}
  .msg.assistant.just-done {{ animation:doneFlash 720ms ease-out; }}
  .msg-body {{ white-space:normal; }}
  .reply-progress {{font-size:13px;color:var(--subtle);font-variant-numeric:tabular-nums}}
  .msg.assistant.is-streaming .msg-body::after {{
    content:""; display:inline-block; width:7px; height:15px; margin-left:4px; vertical-align:-2px;
    border-radius:2px; background:linear-gradient(180deg, var(--cyan), var(--emerald));
    box-shadow:0 0 12px rgba(34,211,238,0.9);
    animation:caretBlink 0.72s steps(2, start) infinite;
  }}

  /* Safe DOM Markdown styling (desktop + mobile) */
  .md-root {{ display:flex; flex-direction:column; gap:10px; min-width:0; }}
  .md-p {{ margin:0; line-height:1.65; color:#f3f4f6; }}
  .md-h1, .md-h2, .md-h3, .md-h4 {{
    margin:6px 0 2px; font-weight:650; letter-spacing:-0.02em; color:#ffffff; line-height:1.3;
  }}
  .md-h1 {{ font-size:1.28em; }}
  .md-h2 {{ font-size:1.15em; color:#e0f2fe; }}
  .md-h3 {{ font-size:1.05em; color:#ddd6fe; }}
  .md-h4 {{ font-size:0.98em; color:#d1d5db; }}
  .md-ul, .md-ol {{ margin:0; padding-left:22px; display:flex; flex-direction:column; gap:5px; }}
  .md-ul li, .md-ol li {{ line-height:1.6; color:#f3f4f6; }}
  .md-ul li::marker {{ color:var(--cyan); }}
  .md-ol li::marker {{ color:var(--violet); font-weight:600; }}
  .md-code {{
    font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:0.86em;
    color:#a5f3fc; background:rgba(34,211,238,0.09); border:1px solid rgba(34,211,238,0.2);
    padding:1px 5px; border-radius:6px; overflow-wrap:anywhere;
  }}
  .md-pre-wrap {{
    width:100%; border-radius:12px; overflow:hidden;
    background:rgba(10,12,19,0.92); border:1px solid rgba(255,255,255,0.11);
    box-shadow:0 6px 20px rgba(0,0,0,0.32);
  }}
  .md-pre-head {{
    display:flex; align-items:center; justify-content:space-between; gap:8px;
    padding:6px 11px; border-bottom:1px solid rgba(255,255,255,0.08);
    background:rgba(255,255,255,0.03); font-size:11.5px; color:var(--muted);
  }}
  .md-pre-lang {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; text-transform:lowercase; }}
  .md-pre-copy {{
    font:inherit; font-size:11px; color:var(--subtle); background:rgba(255,255,255,0.04);
    border:1px solid var(--line); border-radius:6px; padding:2px 8px; cursor:pointer;
    transition:color 140ms ease, border-color 140ms ease, background 140ms ease;
  }}
  .md-pre-copy:hover {{ color:#ffffff; border-color:rgba(34,211,238,0.5); background:rgba(34,211,238,0.1); }}
  .md-pre-copy.copied {{ color:#6ee7b7; border-color:rgba(52,211,153,0.65); background:rgba(52,211,153,0.14); }}
  .md-pre {{
    margin:0; padding:11px 13px; overflow-x:auto; -webkit-overflow-scrolling:touch;
    font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12.5px;
    line-height:1.55; color:#e5e7eb; white-space:pre;
  }}
  .md-quote {{
    margin:0; padding:6px 12px; border-left:2.5px solid rgba(167,139,250,0.65);
    background:rgba(167,139,250,0.06); border-radius:0 8px 8px 0; color:#d1d5db;
  }}
  .md-link {{
    color:#67e8f9; text-decoration:none; border-bottom:1px solid rgba(103,232,249,0.38);
    transition:color 140ms ease, border-color 140ms ease;
  }}
  .md-link:hover {{ color:#ffffff; border-color:#22d3ee; }}
  .md-hr {{ border:none; border-top:1px solid var(--line); margin:4px 0; }}

  .footer-cta {{
    margin-top:9px; display:flex; align-items:center; gap:8px; flex-wrap:wrap;
    font-size:12px; color:var(--muted);
  }}
  .footer-cta button, .footer-cta a {{
    font:inherit; font-size:11.5px; color:var(--subtle); background:rgba(255,255,255,0.03);
    border:1px solid var(--line); border-radius:999px; padding:3px 10px;
    text-decoration:none; cursor:pointer;
    transition:transform 180ms var(--spring), border-color 140ms ease, color 140ms ease, background 140ms ease;
  }}
  .footer-cta button:hover, .footer-cta a:hover {{
    transform:translateY(-1px); border-color:rgba(34,211,238,0.5); color:var(--fg); background:rgba(34,211,238,0.08);
  }}
  .footer-cta button.copied, .copy-btn.copied, .deck-copy-btn.copied, .deck-mini-copy.copied {{
    border-color:rgba(52,211,153,0.78) !important; color:#6ee7b7 !important;
    background:rgba(52,211,153,0.2) !important; transform:scale(1.05);
    box-shadow:0 0 18px rgba(52,211,153,0.35);
  }}

  /* Full-screen drag-and-drop overlay */
  .drop-overlay {{
    position:fixed; inset:14px; z-index:40; pointer-events:none; opacity:0;
    border-radius:20px; border:2px dashed rgba(34,211,238,0.85);
    background:rgba(7,10,18,0.84); backdrop-filter:blur(12px);
    display:flex; flex-direction:column; align-items:center; justify-content:center; gap:10px;
    transition:opacity 160ms ease;
  }}
  body.is-dragging .drop-overlay {{ opacity:1; }}
  .drop-title {{ font-size:19px; font-weight:700; color:#ecfeff; letter-spacing:-0.02em; }}
  .drop-pill {{
    font-size:11.5px; font-weight:700; letter-spacing:0.06em; color:#6ee7b7;
    background:rgba(52,211,153,0.14); border:1px solid rgba(52,211,153,0.45);
    border-radius:999px; padding:4px 12px;
  }}

  .dock {{
    width:100%; max-width:100%; flex-shrink:0; display:flex; flex-direction:column;
    gap:8px; padding-top:4px; min-width:0;
  }}

  /* 3 tiny magnetic 2-word zero-reading starter spark chips */
  .sparks {{
    display:flex; align-items:center; justify-content:center; gap:8px; flex-wrap:wrap;
    transition:opacity 200ms ease, transform 220ms ease;
  }}
  .sparks.hidden {{ display:none; }}
  .spark-chip {{
    font:inherit; font-size:12.5px; font-weight:500; color:var(--subtle);
    background:rgba(18,20,30,0.74); backdrop-filter:blur(10px);
    border:1px solid rgba(255,255,255,0.11); border-radius:999px;
    padding:5px 12px; cursor:pointer; display:inline-flex; align-items:center; gap:7px;
    transition:transform 220ms var(--spring), border-color 160ms ease, color 160ms ease, box-shadow 180ms ease;
  }}
  .spark-chip:hover {{
    transform:translateY(-2px) scale(1.03); color:var(--fg);
    border-color:rgba(34,211,238,0.48);
    box-shadow:0 6px 20px rgba(34,211,238,0.16);
  }}
  .spark-chip:active {{ transform:scale(0.95); }}
  .spark-dot {{ width:6px; height:6px; border-radius:999px; flex-shrink:0; }}

  /* Compact punchy live status badge row directly above composer */
  .composer-meta {{
    width:100%; display:flex; align-items:center; justify-content:space-between;
    gap:6px; flex-wrap:wrap; padding:0 2px;
  }}
  .zero-cap-badge, .live-worker-pill {{
    display:inline-flex; align-items:center; gap:6px;
    font-size:11px; font-weight:700; letter-spacing:0.045em;
    border-radius:999px; padding:3px 10px; white-space:nowrap;
    font-variant-numeric:tabular-nums;
  }}
  .zero-cap-badge {{
    color:#a7f3d0; background:rgba(16,185,129,0.12);
    border:1px solid rgba(52,211,153,0.34);
    box-shadow:0 0 14px rgba(52,211,153,0.10);
  }}
  .cap-dot {{
    width:6px; height:6px; border-radius:999px; background:var(--emerald);
    box-shadow:0 0 8px rgba(52,211,153,0.95); flex-shrink:0;
  }}
  .live-worker-pill {{
    color:#cffafe; background:rgba(34,211,238,0.10);
    border:1px solid rgba(34,211,238,0.28);
    max-width:100%; overflow:hidden; text-overflow:ellipsis;
  }}
  .worker-dot {{
    width:6px; height:6px; border-radius:999px; background:var(--cyan);
    box-shadow:0 0 8px rgba(34,211,238,0.95); flex-shrink:0;
    animation:orbPulse 2.4s ease-in-out infinite;
  }}
  .worker-dot.is-warm {{
    background:var(--amber); box-shadow:0 0 8px rgba(245,158,11,0.9);
  }}

  /* Iridescent breathing rotating conic-gradient composer halo */
  .composer-aura {{
    position:relative; width:100%; border-radius:20px; padding:1.5px;
    background:conic-gradient(from var(--halo-angle), rgba(34,211,238,0.45), rgba(167,139,250,0.45), rgba(245,158,11,0.38), rgba(52,211,153,0.45), rgba(34,211,238,0.45));
    animation:haloSpin 9s linear infinite;
    box-shadow:0 0 28px rgba(34,211,238,0.10), 0 0 46px rgba(167,139,250,0.08);
    transition:box-shadow 260ms ease, transform 220ms var(--spring);
  }}
  .composer-aura:focus-within {{
    background:conic-gradient(from var(--halo-angle), #22d3ee, #a78bfa, #f59e0b, #34d399, #22d3ee);
    box-shadow:0 0 34px rgba(34,211,238,0.26), 0 0 64px rgba(167,139,250,0.20);
  }}
  .composer-aura.is-active {{
    animation:haloSpin 1.7s linear infinite;
    background:conic-gradient(from var(--halo-angle), #22d3ee, #34d399, #f59e0b, #a78bfa, #22d3ee);
    box-shadow:0 0 42px rgba(34,211,238,0.34), 0 0 76px rgba(52,211,153,0.22);
  }}
  .composer-box {{
    width:100%; background:var(--composer); backdrop-filter:blur(20px);
    border-radius:18.5px; padding:11px 14px 9px;
    display:flex; flex-direction:column; gap:8px;
  }}

  /* Crisp attachment preview chips above textarea */
  .attach-tray {{
    display:flex; flex-wrap:wrap; gap:7px; align-items:center;
    max-height:112px; overflow-y:auto; padding-bottom:2px;
  }}
  .attach-tray:empty {{ display:none; }}
  .att-chip {{
    display:inline-flex; align-items:center; gap:7px; max-width:240px;
    background:rgba(24,28,42,0.92); border:1px solid rgba(34,211,238,0.32);
    border-radius:11px; padding:4px 7px 4px 5px;
    animation:chipPop 140ms var(--spring);
  }}
  .att-thumb {{
    width:36px; height:36px; border-radius:7px; object-fit:cover; flex-shrink:0;
    border:1px solid rgba(255,255,255,0.14); background:#07080d;
  }}
  .att-badge {{
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:10px; font-weight:700;
    color:#67e8f9; background:rgba(34,211,238,0.14); border:1px solid rgba(34,211,238,0.32);
    border-radius:6px; padding:2px 6px; flex-shrink:0; letter-spacing:0.03em;
  }}
  .att-info {{ display:flex; flex-direction:column; min-width:0; line-height:1.22; }}
  .att-name {{
    font-size:12px; font-weight:500; color:#f3f4f6;
    white-space:nowrap; overflow:hidden; text-overflow:ellipsis; max-width:136px;
  }}
  .att-size {{ font-size:10.5px; color:var(--muted); font-variant-numeric:tabular-nums; }}
  .att-rm {{
    width:20px; height:20px; border-radius:999px; border:1px solid rgba(255,255,255,0.14);
    background:rgba(255,255,255,0.05); color:var(--subtle); font-size:13px; line-height:1;
    cursor:pointer; display:inline-flex; align-items:center; justify-content:center; flex-shrink:0;
    transition:transform 160ms var(--spring), background 140ms ease, color 140ms ease, border-color 140ms ease;
  }}
  .att-rm:hover {{
    background:rgba(251,113,133,0.22); border-color:rgba(251,113,133,0.65); color:#fecdd3;
    transform:scale(1.1);
  }}

  textarea#prompt {{
    width:100%; border:none; outline:none; resize:none; background:transparent;
    color:var(--fg); font:inherit; font-size:15.5px; line-height:1.5;
    min-height:24px; max-height:160px; padding:0;
  }}
  textarea#prompt::placeholder {{ color:var(--muted); }}
  .composer-foot {{ display:flex; align-items:center; justify-content:space-between; gap:8px; }}
  .foot-left {{ display:flex; align-items:center; gap:7px; position:relative; min-width:0; }}

  .attach-btn {{
    width:28px; height:28px; border-radius:999px; flex-shrink:0;
    border:1px solid rgba(255,255,255,0.16); background:rgba(255,255,255,0.05);
    color:var(--fg); font:inherit; font-size:18px; font-weight:500; line-height:1;
    cursor:pointer; display:inline-flex; align-items:center; justify-content:center;
    transition:transform 180ms var(--spring), border-color 140ms ease, background 140ms ease, box-shadow 160ms ease;
  }}
  .attach-btn:hover {{
    border-color:rgba(34,211,238,0.7); background:rgba(34,211,238,0.14); color:#ecfeff;
    box-shadow:0 0 14px rgba(34,211,238,0.28); transform:scale(1.08);
  }}
  .attach-btn:active {{ transform:scale(0.92); }}
  .attach-btn.has-files {{
    border-color:rgba(52,211,153,0.75); background:rgba(52,211,153,0.16); color:#a7f3d0;
    box-shadow:0 0 14px rgba(52,211,153,0.28);
  }}

  .auto-pill {{
    height:26px; padding:0 10px; border-radius:999px; border:1px solid var(--line);
    background:rgba(255,255,255,0.03); color:var(--muted); font:inherit; font-size:12px;
    cursor:pointer; display:inline-flex; align-items:center; gap:5px; flex-shrink:0;
    transition:color 140ms ease, border-color 140ms ease;
  }}
  .auto-pill:hover {{ color:var(--fg); border-color:var(--line-hi); }}
  .model-pop {{
    position:absolute; bottom:34px; left:0; z-index:20;
    background:rgba(16,18,28,0.96); backdrop-filter:blur(16px);
    border:1px solid var(--line-hi); border-radius:12px;
    padding:8px; box-shadow:0 16px 40px rgba(0,0,0,0.58); display:none;
    max-width:calc(100vw - 44px);
  }}
  .model-pop.open {{ display:block; }}
  .community-pick {{ display:flex; align-items:center; gap:6px; font-size:13px; margin-top:9px; }}
  .community-pick input {{ accent-color:#34d399; margin:0; }}
  .community-note {{ display:block; font-size:12px; line-height:1.35; color:var(--muted); margin-top:4px; white-space:normal; }}
  #communityBanner {{ color:#fcd34d; margin:2px 0 4px; font-size:12px; line-height:1.3; }}
  #modelToggle.community {{ color:#fcd34d; border-color:#fcd34d88; }}
  select#model {{
    font:inherit; font-size:12.5px; color:var(--fg); background:#090b12;
    border:1px solid var(--line); border-radius:8px; padding:6px 8px;
    max-width:min(340px, calc(100vw - 64px));
  }}
  #status {{ font-size:12px; color:var(--muted); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }}

  button#send {{
    width:34px; height:34px; border-radius:999px; border:none; flex-shrink:0;
    background:linear-gradient(135deg, #ffffff 0%, #e0f2fe 100%); color:#05060a;
    font-size:16px; font-weight:700; cursor:pointer;
    display:inline-flex; align-items:center; justify-content:center;
    box-shadow:0 0 18px rgba(34,211,238,0.28);
    transition:transform 200ms var(--spring), box-shadow 180ms ease, opacity 140ms ease;
  }}
  button#send:hover:not(:disabled) {{
    transform:scale(1.09) translateY(-1px);
    box-shadow:0 0 26px rgba(34,211,238,0.58), 0 0 12px rgba(255,255,255,0.4);
  }}
  button#send:active:not(:disabled) {{ transform:scale(0.91); }}
  button#send:disabled {{ opacity:0.35; cursor:default; box-shadow:none; }}

  /* Instant 1-Click Desktop Proxy & API Copy Deck */
  .desktop-deck {{
    width:100%; max-width:100%; border-radius:14px; padding:10px 12px;
    background:rgba(11,13,22,0.95); backdrop-filter:blur(18px);
    border:1px solid rgba(34,211,238,0.34);
    box-shadow:0 12px 34px rgba(0,0,0,0.5), 0 0 26px rgba(34,211,238,0.12);
    display:none; flex-direction:column; gap:8px; min-width:0;
    animation:msgIn 180ms var(--spring) both;
  }}
  .desktop-deck.open {{ display:flex; }}
  .deck-head {{
    display:flex; align-items:center; justify-content:space-between; gap:8px; min-width:0;
  }}
  .deck-tabs {{
    display:flex; align-items:center; gap:5px; overflow-x:auto; scrollbar-width:none;
    min-width:0; padding-bottom:1px;
  }}
  .deck-tabs::-webkit-scrollbar {{ display:none; }}
  .deck-tab {{
    font:inherit; font-size:11.5px; font-weight:600; color:var(--muted);
    background:rgba(255,255,255,0.03); border:1px solid var(--line);
    border-radius:999px; padding:4px 10px; cursor:pointer; white-space:nowrap; flex-shrink:0;
    transition:color 140ms ease, border-color 140ms ease, background 140ms ease, transform 160ms var(--spring);
  }}
  .deck-tab:hover {{ color:var(--fg); border-color:rgba(34,211,238,0.42); }}
  .deck-tab.is-active {{
    color:#05060a; background:linear-gradient(135deg, #67e8f9 0%, #6ee7b7 100%);
    border-color:transparent; box-shadow:0 0 14px rgba(34,211,238,0.32);
  }}
  .deck-close {{
    width:24px; height:24px; border-radius:999px; border:1px solid var(--line);
    background:rgba(255,255,255,0.04); color:var(--muted); font-size:14px; line-height:1;
    cursor:pointer; flex-shrink:0; display:inline-flex; align-items:center; justify-content:center;
    transition:color 140ms ease, border-color 140ms ease;
  }}
  .deck-close:hover {{ color:var(--fg); border-color:var(--line-hi); }}
  .deck-specs {{
    display:flex; align-items:center; gap:5px; flex-wrap:wrap;
  }}
  .deck-spec-pill {{
    font-size:10.5px; font-weight:600; color:#bae6fd;
    background:rgba(34,211,238,0.09); border:1px solid rgba(34,211,238,0.22);
    border-radius:999px; padding:2px 8px; white-space:nowrap;
  }}
  .deck-cmd-row {{
    display:flex; align-items:center; gap:8px; width:100%; min-width:0;
    background:rgba(5,6,11,0.92); border:1px solid rgba(255,255,255,0.12);
    border-radius:10px; padding:6px 8px 6px 11px;
  }}
  .deck-cmd-row code {{
    flex:1; min-width:0; overflow-x:auto; scrollbar-width:none; white-space:nowrap;
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px;
    color:#ecfeff; cursor:pointer; padding:2px 0;
  }}
  .deck-cmd-row code::-webkit-scrollbar {{ display:none; }}
  .deck-copy-btn {{
    font:inherit; font-size:12px; font-weight:700; color:#05060a;
    background:linear-gradient(135deg, #ffffff 0%, #a5f3fc 100%);
    border:1px solid transparent; border-radius:8px; padding:5px 12px;
    cursor:pointer; flex-shrink:0; white-space:nowrap;
    transition:transform 180ms var(--spring), box-shadow 160ms ease, background 140ms ease, color 140ms ease;
  }}
  .deck-copy-btn:hover {{ transform:translateY(-1px) scale(1.03); box-shadow:0 0 18px rgba(34,211,238,0.42); }}
  .deck-copy-btn:active {{ transform:scale(0.94); }}
  .deck-extras {{
    display:flex; align-items:center; gap:6px; flex-wrap:wrap; font-size:11px; color:var(--muted);
  }}
  .deck-extras:empty {{ display:none; }}
  .deck-mini-copy {{
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11px; color:#d1d5db;
    background:rgba(255,255,255,0.04); border:1px solid var(--line);
    border-radius:7px; padding:2px 8px; cursor:pointer; max-width:100%;
    overflow:hidden; text-overflow:ellipsis; white-space:nowrap;
    transition:border-color 140ms ease, color 140ms ease, transform 160ms var(--spring);
  }}
  .deck-mini-copy:hover {{ color:#ffffff; border-color:rgba(34,211,238,0.5); transform:translateY(-1px); }}

  .local-strip {{
    width:100%; max-width:100%; display:flex; align-items:center; justify-content:center;
    gap:7px; flex-wrap:wrap;
    padding:6px 4px 1px; border-top:1px solid var(--line); font-size:12px; color:var(--muted);
  }}
  .local-strip code {{
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11.5px;
    color:var(--subtle); background:rgba(16,18,28,0.78); border:1px solid var(--line);
    padding:3px 8px; border-radius:8px; max-width:100%;
    overflow-x:auto; white-space:nowrap; scrollbar-width:none;
  }}
  .local-strip code::-webkit-scrollbar {{ display:none; }}
  .copy-btn {{
    font:inherit; font-size:11.5px; font-weight:600; color:var(--subtle); background:rgba(18,20,30,0.82);
    border:1px solid var(--line); border-radius:8px; padding:3px 10px; cursor:pointer; flex-shrink:0;
    transition:transform 200ms var(--spring), color 140ms ease, border-color 140ms ease, background 140ms ease;
  }}
  .copy-btn:hover {{ color:var(--fg); border-color:rgba(34,211,238,0.45); transform:translateY(-1px); }}
  .copy-btn:active {{ transform:scale(0.94); }}

  .desktop-toggle {{
    font:inherit; font-size:11.5px; font-weight:700; color:#ecfeff; flex-shrink:0;
    background:linear-gradient(135deg, rgba(34,211,238,0.20), rgba(52,211,153,0.18));
    border:1px solid rgba(34,211,238,0.55); border-radius:999px; padding:4px 12px;
    cursor:pointer; display:inline-flex; align-items:center; gap:6px;
    box-shadow:0 0 18px rgba(34,211,238,0.18);
    transition:transform 200ms var(--spring), border-color 140ms ease, box-shadow 160ms ease, background 140ms ease;
  }}
  .desktop-toggle:hover {{
    transform:translateY(-1px) scale(1.03);
    border-color:rgba(103,232,249,0.9);
    box-shadow:0 0 24px rgba(34,211,238,0.36);
  }}
  .desktop-toggle:active {{ transform:scale(0.95); }}
  .desktop-toggle[aria-expanded="true"] {{
    background:linear-gradient(135deg, rgba(34,211,238,0.32), rgba(52,211,153,0.28));
    border-color:#67e8f9;
  }}
  .dt-dot {{
    width:6px; height:6px; border-radius:999px; background:#34d399;
    box-shadow:0 0 8px rgba(52,211,153,0.95); flex-shrink:0;
  }}
  .dt-chev {{ display:inline-block; transition:transform 160ms ease; font-size:10px; }}
  .desktop-toggle[aria-expanded="true"] .dt-chev {{ transform:rotate(180deg); }}

  .proto-links {{
    width:100%; display:flex; align-items:center; justify-content:center;
    gap:7px; flex-wrap:wrap; font-size:11px; color:rgba(139,147,167,0.72);
    padding:1px 4px 0;
  }}
  .proto-links a {{
    color:rgba(165,243,252,0.78); text-decoration:none;
    transition:color 140ms ease, text-shadow 140ms ease;
  }}
  .proto-links a:hover {{ color:#ffffff; text-shadow:0 0 12px rgba(34,211,238,0.5); }}

  .x-credit {{
    width:100%; text-align:center; font-size:10.5px; line-height:1.45;
    color:rgba(139,147,167,0.72); padding:1px 8px 0; position:relative; z-index:2;
  }}
  .x-credit a {{
    color:rgba(209,213,219,0.8); text-decoration:none;
    border-bottom:1px solid rgba(255,255,255,0.12);
    transition:color 140ms ease, border-color 140ms ease;
  }}
  .x-credit a:hover {{ color:#ffffff; border-color:rgba(34,211,238,0.55); }}
  .x-heart {{ color:#fb7185; text-shadow:0 0 8px rgba(251,113,133,0.45); }}

  /* Compact 1-line ON-CHAIN x402 PULSE 3-way sync bar + real other-players play tape */
  body:not(.live-mode) .sync-strip, body:not(.live-mode) #shareFlexBtn {{ display:none; }}
  .desktop-pitch {{ color:var(--subtle); font-size:12px; line-height:1.4; margin:0; }}
  .sync-strip {{
    position:relative; z-index:2; flex-shrink:0; width:100%; max-width:100%;
    border-bottom:1px solid var(--line); background:rgba(8,10,17,0.78); backdrop-filter:blur(12px);
    display:flex; flex-direction:column;
  }}
  .sync-bar {{
    width:100%; max-width:100%; padding:5px 16px;
    display:flex; align-items:center; justify-content:safe center; gap:7px;
    overflow-x:auto; scrollbar-width:none; white-space:nowrap;
    font-size:11px; font-weight:600; font-variant-numeric:tabular-nums;
  }}
  .sync-bar::-webkit-scrollbar {{ display:none; }}
  .sync-tag {{
    display:inline-flex; align-items:center; gap:5px; flex-shrink:0;
    padding:2px 8px; border-radius:999px; letter-spacing:0.04em;
    color:#a7f3d0; background:rgba(16,185,129,0.12); border:1px solid rgba(52,211,153,0.32);
  }}
  .sync-pill {{
    display:inline-flex; align-items:center; gap:5px; flex-shrink:0;
    padding:2px 8px; border-radius:999px; text-decoration:none;
    color:#e2e8f0; background:rgba(255,255,255,0.04); border:1px solid rgba(255,255,255,0.11);
    transition:border-color 140ms ease, color 140ms ease, background 140ms ease, transform 160ms var(--spring);
  }}
  a.sync-pill:hover {{
    color:#ffffff; border-color:rgba(34,211,238,0.55); background:rgba(34,211,238,0.10);
    transform:translateY(-1px);
  }}
  .sync-pill.is-parlay {{
    color:#fde68a; background:rgba(245,158,11,0.11); border-color:rgba(245,158,11,0.36);
  }}
  .sync-pill.is-parlay:hover {{
    color:#fef3c7; border-color:rgba(245,158,11,0.75); background:rgba(245,158,11,0.18);
  }}
  .sync-pill.is-hx {{
    color:#ddd6fe; background:rgba(167,139,250,0.11); border-color:rgba(167,139,250,0.34);
  }}
  .sync-pill.is-pulse {{
    color:#a5f3fc; background:rgba(34,211,238,0.11); border-color:rgba(34,211,238,0.36);
  }}
  .sync-pill.is-tick {{
    color:#ecfeff; border-color:rgba(34,211,238,0.88);
    background:rgba(34,211,238,0.20); box-shadow:0 0 14px rgba(34,211,238,0.38);
  }}
  .worker-dot.is-beat {{
    transform:scale(1.48); background:#34d399; box-shadow:0 0 12px rgba(52,211,153,1);
  }}
  .composer-aura.is-burst {{
    transform:scale(1.008);
    box-shadow:0 0 48px rgba(34,211,238,0.48), 0 0 88px rgba(52,211,153,0.28);
  }}
  .play-tape {{
    width:100%; max-width:100%; padding:3px 16px 5px;
    border-top:1px solid rgba(255,255,255,0.05);
    display:flex; align-items:center; justify-content:flex-start; gap:6px;
    overflow-x:auto; scrollbar-width:none; white-space:nowrap;
    font-size:10.5px; font-variant-numeric:tabular-nums;
  }}
  .play-tape:empty {{ display:none; }}
  .play-tape::-webkit-scrollbar {{ display:none; }}
  .play-chip {{
    display:inline-flex; align-items:center; gap:5px; flex-shrink:0;
    padding:2px 8px; border-radius:999px; text-decoration:none;
    color:#d1d5db; background:rgba(18,21,32,0.88); border:1px solid rgba(255,255,255,0.09);
    transition:border-color 140ms ease, color 140ms ease, background 140ms ease;
  }}
  .play-chip:hover {{ color:#ffffff; border-color:rgba(34,211,238,0.48); background:rgba(34,211,238,0.09); }}
  .play-chip.is-open {{
    color:#6ee7b7; background:rgba(52,211,153,0.11); border-color:rgba(52,211,153,0.36); font-weight:700;
  }}
  .play-chip.is-outside {{
    color:#fde68a; background:rgba(245,158,11,0.11); border-color:rgba(245,158,11,0.34); font-weight:600;
  }}
  .play-chip.is-fresh {{
    animation:chipSlideFlash 950ms var(--spring) both;
  }}

  .share-flex-btn {{
    display:inline-flex; align-items:center; gap:5px; flex-shrink:0;
    font:inherit; font-size:10.5px; font-weight:700; letter-spacing:0.04em;
    color:#ddd6fe; background:rgba(167,139,250,0.13);
    border:1px solid rgba(167,139,250,0.42); border-radius:999px;
    padding:3px 9px; cursor:pointer; white-space:nowrap;
    transition:transform 180ms var(--spring), border-color 140ms ease, color 140ms ease, background 140ms ease;
  }}
  .share-flex-btn:hover {{
    color:#ffffff; border-color:rgba(196,181,253,0.85); background:rgba(167,139,250,0.24);
    transform:translateY(-1px) scale(1.03);
  }}
  .share-flex-btn:active {{ transform:scale(0.94); }}
  .share-flex-btn.copied {{
    border-color:rgba(52,211,153,0.78) !important; color:#6ee7b7 !important;
    background:rgba(52,211,153,0.2) !important;
  }}
  .composer-meta-right {{
    display:inline-flex; align-items:center; gap:6px; flex-wrap:wrap; justify-content:flex-end; max-width:100%;
  }}
  .receipt-3way {{
    display:inline-flex; align-items:center; gap:5px; flex-wrap:wrap;
    font-size:11px; font-weight:600; color:#a7f3d0; font-variant-numeric:tabular-nums;
    background:rgba(16,185,129,0.11); border:1px solid rgba(52,211,153,0.34);
    border-radius:999px; padding:2px 9px;
  }}
  .receipt-3way a {{
    color:#ddd6fe !important; background:none !important; border:none !important;
    padding:0 !important; font-weight:700; text-decoration:underline;
  }}

  @media (max-width: 600px) {{
    .sync-bar {{ justify-content:flex-start; padding:4px 10px; font-size:10px; gap:5px; }}
    .play-tape {{ justify-content:flex-start; padding:3px 10px 4px; font-size:10px; }}
    header {{ padding:0 10px; gap:8px; height:48px; }}
    .brand {{ font-size:13.5px; gap:6px; }}
    nav {{ gap:9px; }}
    nav a {{ font-size:12px; }}
    main {{ padding:0 10px 10px; }}
    #chat {{ padding:14px 2px 10px; }}
    .empty-mark {{ font-size:30px; }}
    .hero-orb-ring {{ width:34px; height:34px; }}
    .msg {{ font-size:14.5px; }}
    .md-pre {{ font-size:12px; padding:10px 11px; }}
    .composer-meta {{ justify-content:center; }}
    .zero-cap-badge, .live-worker-pill {{ font-size:10px; padding:2.5px 8px; }}
    .local-strip {{ gap:5px; font-size:11px; }}
    .local-strip code {{ font-size:10.5px; padding:2.5px 7px; }}
    .x-credit {{ font-size:10px; }}
  }}

  @keyframes haloSpin {{ to {{ --halo-angle: 360deg; }} }}
  @keyframes shimmerText {{ 0% {{ background-position: 0% 50%; }} 100% {{ background-position: 240% 50%; }} }}
  @keyframes orbPulse {{ 0%, 100% {{ transform:scale(1); opacity:0.92; }} 50% {{ transform:scale(1.18); opacity:1; }} }}
  @keyframes orbFast {{ 0%, 100% {{ transform:scale(0.92); opacity:0.8; }} 50% {{ transform:scale(1.28); opacity:1; }} }}
  @keyframes caretBlink {{ 0%, 49% {{ opacity:1; }} 50%, 100% {{ opacity:0.15; }} }}
  @keyframes msgIn {{ from {{ opacity:0; transform:translateY(8px) scale(0.985); }} to {{ opacity:1; transform:translateY(0) scale(1); }} }}
  @keyframes chipPop {{ from {{ transform:scale(0.94); }} to {{ transform:scale(1); }} }}
  @keyframes chipSlideFlash {{
    0% {{ opacity:0; transform:translateX(-14px) scale(0.92); border-color:rgba(34,211,238,0.95); background:rgba(34,211,238,0.28); box-shadow:0 0 18px rgba(34,211,238,0.55); color:#ffffff; }}
    30% {{ opacity:1; transform:translateX(0) scale(1.03); border-color:rgba(52,211,153,0.88); background:rgba(52,211,153,0.22); box-shadow:0 0 16px rgba(52,211,153,0.45); color:#ecfeff; }}
    100% {{ opacity:1; transform:translateX(0) scale(1); box-shadow:none; }}
  }}
  @keyframes doneFlash {{
    0% {{ background:rgba(52,211,153,0.14); }}
    100% {{ background:transparent; }}
  }}
  @media (prefers-reduced-motion: reduce) {{
    .composer-aura, .empty-mark, .orb, .hero-orb-core, .msg, .worker-dot, .play-chip.is-fresh {{ animation:none !important; }}
  }}
  .pay-settings {{width:100%; padding:12px; background:#101721; border-radius:14px; border:1px solid var(--line-hi); font-size:13px; color:var(--subtle)}}
  .pay-settings a {{color:var(--cyan)}}
  .pay-settings input {{font:inherit; background:#05080f; color:white; border:1px solid var(--line-hi); border-radius:8px; padding:8px; flex:1; min-width:0; accent-color:var(--emerald)}}
  .pay-settings button {{font-weight:700; color:var(--emerald); background:none; border:none; cursor:pointer}}
  .pay-settings .key-row {{display:flex; align-items:center; gap:8px; padding:6px 0}}
  .pay-settings [hidden], [data-paid] #proKeyCta, [data-paid] .sparks {{display:none!important}}
  #zeroCapBadge {{cursor:pointer; font-family:inherit; padding:6px 10px}}
  .composer-meta-right {{justify-content:center}}
  .composer-meta .live-worker-pill {{background:none; border:none; color:var(--subtle); text-transform:none; font-weight:500}}
  @media(max-width:620px) {{
    .composer-meta-right {{display:contents}}
    .composer-meta .live-worker-pill {{order:-1; width:100%; justify-content:center; font-size:11px}}
    header nav a:nth-child(n+3), .proto-links, .x-credit, .local-strip>span {{display:none}}
    .composer-meta {{justify-content:center}}
  }}
</style>
</head>
<body>
<div class="bg-aurora"></div>
<canvas id="fx"></canvas>
<div class="drop-overlay" id="dropOverlay" aria-hidden="true">
  <div class="drop-title">Drop images, screenshots, or code</div>
  <div class="drop-pill">Attach to your next message</div>
</div>
<header>
  <a class="brand" href="/"><span class="orb" aria-hidden="true"></span><span>aichat.fyi</span></a>
{nav_html}
</header>
<div class="sync-strip" aria-label="Live on-chain, x402, and Pulse sync">
  <div class="sync-bar" id="syncBar" data-sse-state="connecting" data-sse-ticks="0" data-sse-plays="0">
    <span class="sync-tag"><span class="cap-dot" aria-hidden="true"></span>ON-CHAIN &#183; x402 &#183; PULSE</span>
    <span class="sync-pill" id="syncSlot">SOLANA LIVE</span>
    <span class="sync-pill" id="syncNav">toroSOL LIVE</span>
    <a class="sync-pill" id="syncX402" href="{base}/.well-known/x402.json" target="_blank" rel="noopener">x402 $0.0005 &#183; BASE+SOL</a>
    <a class="sync-pill is-parlay" id="syncParlay" href="https://starswar.holosol.xyz" target="_blank" rel="noopener noreferrer">PARLAY &#183; STARS WAR</a>
    <a class="sync-pill is-hx" id="syncHx402" href="{hx402_url}" target="_blank" rel="noopener noreferrer">HX402 TERMS</a>
    <a class="sync-pill is-pulse" id="syncPulse" href="https://holosol.xyz/pulse" target="_blank" rel="noopener noreferrer"><span class="worker-dot" id="syncPulseDot" aria-hidden="true"></span><span id="syncPulseText">LIVE SSE</span></a>
  </div>
  <div class="play-tape" id="playTape" aria-label="Live other players tape"></div>
</div>
<main>
  <div id="chat" class="is-empty">
    <div class="hero-mark" id="emptyMark">
      <div class="hero-orb-ring"><div class="hero-orb-core"></div></div>
      <h1 class="empty-mark">aichat.fyi</h1>
    </div>
    <div id="log" role="log" aria-live="polite"></div>
  </div>
  <div class="dock">
    <div class="sparks" id="sparks">
      <button type="button" class="spark-chip" data-prompt="Write a fast, clean Python async worker pool in 25 lines."><span class="spark-dot" style="background:#22d3ee;box-shadow:0 0 8px #22d3ee;"></span>Write code</button>
      <button type="button" class="spark-chip" data-prompt="Audit a Bitcoin BIP-340 Schnorr signature verifier for subtle edge cases in 5 bullets."><span class="spark-dot" style="background:#a78bfa;box-shadow:0 0 8px #a78bfa;"></span>Audit logic</button>
      <button type="button" class="spark-chip" data-prompt="Explain zero-knowledge SNARKs in 3 crisp sentences."><span class="spark-dot" style="background:#34d399;box-shadow:0 0 8px #34d399;"></span>Explain fast</button>
    </div>
    <div class="composer-meta">
      <button type="button" class="zero-cap-badge" id="zeroCapBadge" title="Set your reply limit or connect a Holosol key" aria-expanded="false" aria-controls="paySettings">Free · 512 tokens ▾</button>
      <div class="composer-meta-right">
        <span class="live-worker-pill" id="liveWorkerPill"><span class="worker-dot is-warm" id="workerDot" aria-hidden="true"></span><span id="liveWorkerText" aria-live="polite">Checking availability</span></span>
        <button type="button" class="share-flex-btn" id="shareFlexBtn" title="Copy live flex card link">SHARE FLEX</button>
      </div>
    </div>
    <section class="pay-settings" id="paySettings" aria-label="Reply limit and payment" hidden>
      <div id="keyEntry">
        <label for="chatKey">Use a Holosol key · 2 credits per reply</label>
        <div class="key-row">
          <input id="chatKey" type="password" placeholder="hs_…" autocomplete="off" spellcheck="false" autocapitalize="off">
          <button type="button" id="useKey">Check key</button>
        </div>
        <span id="keyInfo" role="status">This tab only. Trial keys keep the free limit.</span>
      </div>
      <div id="keyControls" hidden>
        <div class="key-row">
          <label for="budget">Limit</label><input type="range" id="budget" min="512" max="4096" step="512" value="2048">
          <button type="button" id="clearKey">Use free</button>
        </div>
        <span id="balanceText"></span> · Longer text continues in 512-token steps
      </div>
    </section>
    <div class="composer-aura" id="composerAura">
      <div class="composer-box">
        <div id="communityBanner" role="status" hidden>Community on · Other operators may see messages and files sent in this mode.</div>
        <div class="attach-tray" id="attachTray" aria-live="polite"></div>
        <textarea id="prompt" rows="1" placeholder="Message aichat.fyi or paste screenshot" autofocus></textarea>
        <div class="composer-foot">
          <div class="foot-left">
            <input type="file" id="fileInput" multiple hidden />
            <button type="button" class="attach-btn" id="attachBtn" title="Attach images, screenshots, or files" aria-label="Attach files">+</button>
            <button type="button" class="auto-pill" id="modelToggle" aria-expanded="false">Auto &#9662;</button>
            <div class="model-pop" id="modelPop">
              <select id="model" aria-label="Model"><option value="auto">Auto</option></select>
              <label class="community-pick"><input type="checkbox" id="community" autocomplete="off" aria-describedby="communityNote" /> Allow community GPUs</label>
              <small class="community-note" id="communityNote">Independent operators can read messages and files. Separate history for this tab.</small>
              <small class="community-note" id="communityState" role="status"></small>
              <a class="community-note" href="/gpu" target="_blank" rel="noopener">Share your GPU ↗</a>
            </div>
            <span id="status"></span>
          </div>
          <button type="button" id="send" aria-label="Send">&#8593;</button>
        </div>
      </div>
    </div>
    <section class="desktop-deck" id="desktopDeck" aria-label="Desktop Proxy and API">
      <p class="desktop-pitch">Connect your desktop apps with one command. Auto prefers a local model, then a live hosted model. For other providers, bring your own key. Provider charges apply.</p>
      <div class="deck-head">
        <div class="deck-tabs" role="tablist" aria-label="Desktop API targets">
          <button type="button" class="deck-tab is-active" role="tab" aria-selected="true" data-tab="proxy">Localhost Proxy</button>
          <button type="button" class="deck-tab" role="tab" aria-selected="false" data-tab="claude">Claude Code</button>
          <button type="button" class="deck-tab" role="tab" aria-selected="false" data-tab="cursor">Cursor / Cline / Open WebUI</button>
          <button type="button" class="deck-tab" role="tab" aria-selected="false" data-tab="openrouter">OpenRouter</button>
          <button type="button" class="deck-tab" role="tab" aria-selected="false" data-tab="ollama">Ollama</button>
        </div>
        <button type="button" class="deck-close" id="deckClose" aria-label="Close Desktop Proxy panel">&#215;</button>
      </div>
      <div class="deck-specs" id="deckSpecs"></div>
      <div class="deck-cmd-row">
        <code id="deckCmd" title="Click to copy">{proxy_cmd}</code>
        <button type="button" class="deck-copy-btn" id="deckCopyBtn">Copy</button>
      </div>
      <div class="deck-extras" id="deckExtras"></div>
    </section>
    <div class="local-strip">
      <span>Run locally ($0):</span>
      <code id="runShCmd">{run_cmd}</code>
      <button type="button" class="copy-btn" id="copyRunSh">Copy</button>
      <button type="button" class="desktop-toggle" id="desktopToggle" aria-expanded="false" aria-controls="desktopDeck"><span class="dt-dot" aria-hidden="true"></span>Desktop Proxy &amp; API <span class="dt-chev" aria-hidden="true">&#9662;</span></button>
    </div>
    {proto_links_html}
    {credit_html}
  </div>
</main>
<script>
const liveMode = new URLSearchParams(location.search).get("live") === "1";
document.body.classList.toggle("live-mode", liveMode);
const PUBLIC_BASE = {public_base_json};
const DESKTOP_TABS = {{
  proxy: {{
    specs: ["OpenAI", "Anthropic", "OpenRouter", "Ollama", "http://127.0.0.1:4141"],
    cmd: {proxy_cmd_json},
    extras: [],
  }},
  claude: {{
    specs: ["Start the proxy first", "Anthropic /v1/messages", "aichat/auto"],
    cmd: {claude_cmd_json},
    extras: [],
  }},
  cursor: {{
    specs: ["Start the proxy first", "OpenAI /v1", "aichat/auto"],
    cmd: "http://127.0.0.1:4141/v1",
    extras: [
      {{ label: "Hosted:", value: PUBLIC_BASE + "/v1" }},
    ],
  }},
  openrouter: {{
    specs: ["Start the proxy first", "OpenRouter API", "BYOK optional"],
    cmd: "http://127.0.0.1:4141/api/v1",
    extras: [
      {{ label: "Model:", value: "aichat/auto" }},
    ],
  }},
  ollama: {{
    specs: ["Ollama /api/tags + /api/chat", "Port 4141 or 11434"],
    cmd: {ollama_cmd_json},
    extras: [
      {{ label: "Host:", value: "http://127.0.0.1:4141" }},
    ],
  }},
}};

const sel = document.getElementById("model");
const toggleBtn = document.getElementById("modelToggle");
const pop = document.getElementById("modelPop");
const chat = document.getElementById("chat");
const logEl = document.getElementById("log");
const emptyMark = document.getElementById("emptyMark");
const sparksEl = document.getElementById("sparks");
const auraEl = document.getElementById("composerAura");
const promptEl = document.getElementById("prompt");
const statusEl = document.getElementById("status");
const sendBtn = document.getElementById("send");
const copyRunBtn = document.getElementById("copyRunSh");
const attachBtn = document.getElementById("attachBtn");
const fileInput = document.getElementById("fileInput");
const attachTray = document.getElementById("attachTray");
const workerDot = document.getElementById("workerDot");
const liveWorkerText = document.getElementById("liveWorkerText");
const desktopToggle = document.getElementById("desktopToggle");
const desktopDeck = document.getElementById("desktopDeck");
const deckClose = document.getElementById("deckClose");
const deckSpecs = document.getElementById("deckSpecs");
const deckCmd = document.getElementById("deckCmd");
const deckCopyBtn = document.getElementById("deckCopyBtn");
const deckExtras = document.getElementById("deckExtras");
const syncBarEl = document.getElementById("syncBar");
const syncSlotEl = document.getElementById("syncSlot");
const syncNavEl = document.getElementById("syncNav");
const syncX402El = document.getElementById("syncX402");
const syncParlayEl = document.getElementById("syncParlay");
const syncHx402El = document.getElementById("syncHx402");
const syncPulseDotEl = document.getElementById("syncPulseDot");
const syncPulseTextEl = document.getElementById("syncPulseText");
const playTapeEl = document.getElementById("playTape");
const shareFlexBtn = document.getElementById("shareFlexBtn");
const communityEl = document.getElementById("community");
const communityState = document.getElementById("communityState");
const communityBanner = document.getElementById("communityBanner");
communityEl.checked = false;
const privateHistory = [], communityHistory = [];
const pendingAttachments = [];
let nextAttId = 1;

// 60fps Interactive Obsidian Constellation Canvas (respects prefers-reduced-motion)
const fx = (() => {{
  const canvas = document.getElementById("fx");
  const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const ctx = canvas && canvas.getContext ? canvas.getContext("2d") : null;
  if (!ctx) return {{ shock: () => {{}}, sparkle: () => {{}}, tokenPulse: () => {{}}, setMode: () => {{}} }};

  const COLORS = ["#22d3ee", "#a78bfa", "#f59e0b", "#34d399"];
  let w = 0, h = 0, dpr = 1;
  let mode = "idle";
  let mx = 0.5, my = 0.5, tx = 0.5, ty = 0.5;
  const nodes = [];
  const sparks = [];
  const rings = [];

  function resize() {{
    dpr = Math.min(2, window.devicePixelRatio || 1);
    w = window.innerWidth;
    h = window.innerHeight;
    canvas.width = Math.floor(w * dpr);
    canvas.height = Math.floor(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }}
  resize();
  window.addEventListener("resize", resize);
  window.addEventListener("pointermove", (e) => {{
    tx = e.clientX / Math.max(1, w);
    ty = e.clientY / Math.max(1, h);
  }}, {{ passive: true }});

  const count = Math.min(76, Math.max(40, Math.floor((w * h) / 21000)));
  for (let i = 0; i < count; i++) {{
    nodes.push({{
      x: Math.random() * w,
      y: Math.random() * h,
      vx: (Math.random() - 0.5) * 0.34,
      vy: (Math.random() - 0.5) * 0.34,
      r: 1.1 + Math.random() * 1.6,
      c: COLORS[i % COLORS.length],
      phase: Math.random() * Math.PI * 2,
    }});
  }}

  function spawnBurst(x, y, n, colorHex, speedScale) {{
    if (reduced) return;
    for (let i = 0; i < n; i++) {{
      const ang = (Math.PI * 2 * i) / n + (Math.random() - 0.5) * 0.45;
      const spd = (1.6 + Math.random() * 3.8) * (speedScale || 1);
      sparks.push({{
        x, y,
        vx: Math.cos(ang) * spd,
        vy: Math.sin(ang) * spd,
        life: 1,
        decay: 0.02 + Math.random() * 0.022,
        r: 1.4 + Math.random() * 2.1,
        c: colorHex || COLORS[i % COLORS.length],
      }});
    }}
  }}

  function shock(x, y, colorHex) {{
    if (reduced) return;
    rings.push({{ x, y, r: 10, maxR: Math.max(w, h) * 0.38, life: 1, c: colorHex || "#22d3ee" }});
    spawnBurst(x, y, 26, colorHex, 1.15);
  }}

  function sparkle(x, y, colorHex) {{
    if (reduced) return;
    rings.push({{ x, y, r: 4, maxR: 72, life: 0.9, c: colorHex || "#34d399" }});
    spawnBurst(x, y, 14, colorHex || "#34d399", 0.72);
  }}

  function tokenPulse() {{
    if (reduced) return;
    const cx = w * (0.42 + Math.random() * 0.16);
    const cy = h * (0.34 + Math.random() * 0.22);
    spawnBurst(cx, cy, 3, Math.random() > 0.5 ? "#22d3ee" : "#34d399", 0.52);
  }}

  function drawFrame(t) {{
    ctx.clearRect(0, 0, w, h);
    mx += (tx - mx) * 0.045;
    my += (ty - my) * 0.045;
    const px = (mx - 0.5) * 26;
    const py = (my - 0.5) * 26;
    const speedMult = mode === "pow" ? 2.9 : mode === "stream" ? 1.75 : 1.0;

    for (let i = 0; i < nodes.length; i++) {{
      const p = nodes[i];
      if (!reduced) {{
        p.x += p.vx * speedMult;
        p.y += p.vy * speedMult;
        if (p.x < -30) p.x = w + 30;
        if (p.x > w + 30) p.x = -30;
        if (p.y < -30) p.y = h + 30;
        if (p.y > h + 30) p.y = -30;
      }}
      const sx = p.x + px * (0.35 + (i % 5) * 0.14);
      const sy = p.y + py * (0.35 + (i % 5) * 0.14);
      p._sx = sx;
      p._sy = sy;

      const tw = 0.48 + 0.42 * Math.sin(t * (mode === "pow" ? 0.008 : 0.0018) + p.phase);
      ctx.globalAlpha = tw * (mode === "pow" ? 0.92 : 0.65);
      ctx.fillStyle = p.c;
      ctx.beginPath();
      ctx.arc(sx, sy, p.r, 0, Math.PI * 2);
      ctx.fill();
    }}

    const maxDist = 132;
    ctx.lineWidth = 0.7;
    for (let i = 0; i < nodes.length; i++) {{
      const a = nodes[i];
      for (let j = i + 1; j < nodes.length; j++) {{
        const b = nodes[j];
        const dx = a._sx - b._sx;
        const dy = a._sy - b._sy;
        const d2 = dx * dx + dy * dy;
        if (d2 < maxDist * maxDist) {{
          const alpha = (1 - Math.sqrt(d2) / maxDist) * (mode === "pow" ? 0.22 : 0.11);
          ctx.globalAlpha = alpha;
          ctx.strokeStyle = a.c;
          ctx.beginPath();
          ctx.moveTo(a._sx, a._sy);
          ctx.lineTo(b._sx, b._sy);
          ctx.stroke();
        }}
      }}
    }}

    for (let i = rings.length - 1; i >= 0; i--) {{
      const rg = rings[i];
      rg.r += (rg.maxR - rg.r) * 0.095 + 2.2;
      rg.life -= 0.026;
      if (rg.life <= 0) {{ rings.splice(i, 1); continue; }}
      ctx.globalAlpha = rg.life * 0.42;
      ctx.strokeStyle = rg.c;
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.arc(rg.x, rg.y, rg.r, 0, Math.PI * 2);
      ctx.stroke();
    }}

    for (let i = sparks.length - 1; i >= 0; i--) {{
      const sp = sparks[i];
      sp.x += sp.vx;
      sp.y += sp.vy;
      sp.vx *= 0.96;
      sp.vy *= 0.96;
      sp.life -= sp.decay;
      if (sp.life <= 0) {{ sparks.splice(i, 1); continue; }}
      ctx.globalAlpha = sp.life * 0.92;
      ctx.fillStyle = sp.c;
      ctx.beginPath();
      ctx.arc(sp.x, sp.y, sp.r * sp.life, 0, Math.PI * 2);
      ctx.fill();
    }}
    ctx.globalAlpha = 1;
    if (!reduced) requestAnimationFrame(drawFrame);
  }}
  if (reduced) drawFrame(0);
  else requestAnimationFrame(drawFrame);

  return {{
    shock,
    sparkle,
    tokenPulse,
    setMode: (m) => {{ mode = m; }},
  }};
}})();

let liveModels = [];
let fastModel = "";
let fastHistory = true;
let catalogRequest = null;
let catalogVersion = 0;
let catalogKnown = false;
let lastCheck = 0;
function activeModel() {{
  return sel.value === "auto"
    ? liveModels.find(m => m.recommended) || liveModels[0]
    : liveModels.find(m => m.id === sel.value);
}}
function refreshModels() {{
  if (catalogRequest) return catalogRequest;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  const optedIn = communityEl.checked;
  const version = ++catalogVersion;
  catalogRequest = fetch(optedIn ? "/v1/models?community=1" : "/v1/models", {{ cache: "no-store", signal: controller.signal }})
    .then(async r => {{
      if (!r.ok) throw new Error("Model list unavailable");
      const {{ data, community, free_auto }} = await r.json();
      if (version !== catalogVersion) return;
      fastModel = !optedIn && free_auto?.provider === "Cloudflare Workers AI" ? free_auto.model : "";
      if (optedIn && community !== true) throw new Error("Community unavailable");
      if (!Array.isArray(data)) throw new Error("Invalid model list");
      liveModels = data.filter(m => m && typeof m.id === "string" && m.id.trim() &&
        !/^(?:(?:aichat|openrouter)\/)?auto$/i.test(m.id) && m.available !== false &&
        Number.isSafeInteger(Number(m.live_workers)) && Number(m.live_workers) > 0);
      catalogKnown = true;
    }})
    .catch(() => {{ if (version === catalogVersion) {{ liveModels = []; fastModel = ""; catalogKnown = false; }} }})
    .finally(() => {{
      clearTimeout(timer);
      if (version !== catalogVersion) return;
      catalogRequest = null;
      const extra = liveModels.filter(m => Number(m.community_workers) > 0).length;
      communityState.textContent = !optedIn ? "" : !catalogKnown ? "Community unavailable. Switch off to continue."
        : extra ? extra + (extra === 1 ? " model" : " models") + " with community capacity"
        : "No community workers ready";
      lastCheck = Date.now();
      const prior = sel.value;
      sel.replaceChildren(new Option("Auto", "auto"), ...liveModels.map(m => new Option(m.id + (m.community_workers > 0 && optedIn ? " · community" : ""), m.id)));
      if (liveModels.some(m => m.id === prior)) sel.value = prior;
      updateLiveWorkerPill();
    }});
  return catalogRequest;
}}

function shortName(id) {{
  const tail = String(id || "").split("/").pop() || "Auto";
  return tail.replace(/-GGUF$/i, "").replace(/-Qwencoin$/i, "").slice(0, 20);
}}

const reducedMotion = Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
const loopState = {{
  slot: 0,
  toroSolNavSol: 0,
  hx402Mint: "{HX402_DEFAULT_MINT}",
  priceUsd: "$0.0005",
  railsLabel: "BASE+SOL",
  live402PerHr: 0,
  originsCount: 14,
  settledExt: null,
  pulseOnline: false,
  sseConnected: false,
  sseTicks: 0,
  ssePlays: 0,
}};
const odo = {{
  dispSlot: 0, startSlot: 0, targetSlot: 0,
  dispNav: 0, startNav: 0, targetNav: 0,
  disp402: 0, start402: 0, target402: 0,
  t0: 0, dur: 360, rafId: 0,
}};
let livePlayItems = [];
let pulseES = null;
let tickFlashTimer = 0;

function formatInt(n) {{
  const v = Math.floor(Number(n || 0));
  return v > 0 ? v.toLocaleString("en-US") : "";
}}
function formatAgo(sec) {{
  const s = Math.max(0, Math.floor(Number(sec || 0)));
  if (s < 60) return `${{s}}s ago`;
  if (s < 3600) return `${{Math.floor(s / 60)}}m ago`;
  return `${{Math.floor(s / 3600)}}h ago`;
}}
function normalizePriceUsd(raw) {{
  if (typeof raw === "string" && raw.trim()) return raw.trim().startsWith("$") ? raw.trim() : `$${{raw.trim()}}`;
  const num = Number(raw);
  if (Number.isFinite(num) && num > 0) return `$${{num < 0.01 ? num.toFixed(4) : num.toFixed(2)}}`;
  return "$0.0005";
}}
function paintSyncDigits(slotVal, navVal, rateVal) {{
  if (slotVal > 0 && syncSlotEl) {{
    const nextTxt = `SLOT ${{formatInt(Math.round(slotVal))}}`;
    if (syncSlotEl.textContent !== nextTxt) syncSlotEl.textContent = nextTxt;
  }}
  if (navVal > 0 && syncNavEl) {{
    const nextNav = `toroSOL ${{Number(navVal).toFixed(4)}} SOL`;
    if (syncNavEl.textContent !== nextNav) syncNavEl.textContent = nextNav;
  }}
  if (syncX402El) {{
    const ratePart = rateVal > 0 ? ` \u00b7 ${{formatInt(Math.round(rateVal))}}/hr` : "";
    const nextX4 = `x402 ${{loopState.priceUsd}} \u00b7 ${{loopState.railsLabel}}${{ratePart}}`;
    if (syncX402El.textContent !== nextX4) syncX402El.textContent = nextX4;
  }}
}}
function stepOdometer(now) {{
  const p = Math.min(1, (now - odo.t0) / odo.dur);
  const ease = 1 - Math.pow(1 - p, 3);
  odo.dispSlot = odo.startSlot + (odo.targetSlot - odo.startSlot) * ease;
  odo.dispNav = odo.startNav + (odo.targetNav - odo.startNav) * ease;
  odo.disp402 = odo.start402 + (odo.target402 - odo.start402) * ease;
  paintSyncDigits(odo.dispSlot, odo.dispNav, odo.disp402);
  if (p < 1) {{
    odo.rafId = requestAnimationFrame(stepOdometer);
  }} else {{
    odo.dispSlot = odo.targetSlot;
    odo.dispNav = odo.targetNav;
    odo.disp402 = odo.target402;
    odo.rafId = 0;
    paintSyncDigits(odo.dispSlot, odo.dispNav, odo.disp402);
  }}
}}
function rollOdometer(newSlot, newNav, newRate) {{
  const s = Number(newSlot || 0) > 0 ? Number(newSlot) : odo.targetSlot;
  const nv = Number(newNav || 0) > 0 ? Number(newNav) : odo.targetNav;
  const rt = Number(newRate || 0) > 0 ? Number(newRate) : odo.target402;
  const firstPaint = (s > 0 && odo.dispSlot === 0) || (nv > 0 && odo.dispNav === 0);
  if (reducedMotion || firstPaint) {{
    if (odo.rafId) {{ cancelAnimationFrame(odo.rafId); odo.rafId = 0; }}
    odo.dispSlot = odo.startSlot = odo.targetSlot = s;
    odo.dispNav = odo.startNav = odo.targetNav = nv;
    odo.disp402 = odo.start402 = odo.target402 = rt;
    paintSyncDigits(s, nv, rt);
    return;
  }}
  if (s === odo.targetSlot && nv === odo.targetNav && rt === odo.target402) return;
  odo.startSlot = odo.dispSlot || s;
  odo.startNav = odo.dispNav || nv;
  odo.start402 = odo.disp402 || rt;
  odo.targetSlot = s;
  odo.targetNav = nv;
  odo.target402 = rt;
  odo.t0 = performance.now();
  if (!odo.rafId) odo.rafId = requestAnimationFrame(stepOdometer);
}}
function pulseTickFeedback() {{
  if (syncSlotEl) syncSlotEl.classList.add("is-tick");
  if (syncPulseDotEl) syncPulseDotEl.classList.add("is-beat");
  if (tickFlashTimer) clearTimeout(tickFlashTimer);
  tickFlashTimer = setTimeout(() => {{
    if (syncSlotEl) syncSlotEl.classList.remove("is-tick");
    if (syncPulseDotEl) syncPulseDotEl.classList.remove("is-beat");
  }}, 220);
}}
function renderSyncBar() {{
  rollOdometer(loopState.slot, loopState.toroSolNavSol, loopState.live402PerHr);
  if (syncHx402El && loopState.hx402Mint) {{
    syncHx402El.href = `https://holosol.xyz/api/x402/t22/${{encodeURIComponent(loopState.hx402Mint)}}`;
  }}
  if (syncPulseTextEl) {{
    const cnt = Number(loopState.originsCount || 14);
    if (loopState.sseConnected && loopState.sseTicks > 0) {{
      syncPulseTextEl.textContent = `LIVE SSE \u00b7 ${{cnt}}/${{cnt}} \u00b7 500ms`;
    }} else if (loopState.sseConnected) {{
      syncPulseTextEl.textContent = `LIVE SSE \u00b7 ${{cnt}}/${{cnt}}`;
    }} else {{
      syncPulseTextEl.textContent = cnt > 0 ? `PULSE LIVE \u00b7 ${{cnt}}/${{cnt}}` : "PULSE LIVE";
    }}
  }}
  if (syncBarEl) {{
    syncBarEl.setAttribute("data-sse-state", loopState.sseConnected ? "live" : "http");
    syncBarEl.setAttribute("data-sse-ticks", String(loopState.sseTicks));
    syncBarEl.setAttribute("data-sse-plays", String(loopState.ssePlays));
  }}
}}
function normalizePlayItem(raw) {{
  if (!raw || typeof raw !== "object") return null;
  const badge = String(raw.badge || "").trim();
  const player = String(raw.player || raw.label || raw.signerShort || raw.source || "PLAYER").trim();
  const who = badge && badge.toLowerCase() !== player.toLowerCase() ? `${{badge}} ${{player}}` : player;
  const origClean = String(raw.origin || "").replace(/^https?:\/\//, "").replace(/\/.*$/, "").trim();
  const game = String(raw.game || raw.programName || origClean || "FLEET").trim();
  const rawAmt = raw.amount ? String(raw.amount).trim() : "";
  const evNum = Number(raw.evBps || 0);
  const cleanAmt = rawAmt && rawAmt !== "+0 bps" && rawAmt !== "0 bps"
    ? rawAmt
    : (evNum > 0 ? `+${{Math.round(evNum)}}bps` : String(raw.action || raw.kind || "LIVE").replace(/_/g, " ").trim());
  let agoSec = raw.agoSec;
  if ((agoSec === undefined || agoSec === null) && raw.ts) {{
    const tsMs = typeof raw.ts === "number" ? raw.ts : Date.parse(String(raw.ts));
    if (Number.isFinite(tsMs)) agoSec = Math.max(0, Math.floor((Date.now() - tsMs) / 1000));
  }}
  const ago = agoSec !== undefined && agoSec !== null ? formatAgo(agoSec) : "0s ago";
  const parts = [who, game, cleanAmt, ago].filter(Boolean);
  const sig = String(raw.txSig || raw.sig || "").trim();
  const orig = String(raw.origin || raw.solscanUrl || "").trim();
  const href = sig.length > 32
    ? `https://solscan.io/tx/${{encodeURIComponent(sig)}}`
    : (orig.startsWith("http") ? orig : (orig ? `https://${{orig}}` : "https://holosol.xyz/pulse"));
  const isOut = String(raw.source || "").toLowerCase() === "outside" || /outside/i.test(player);
  const key = sig.length > 16 ? sig : (raw.id ? `id:${{raw.id}}` : `${{who}}|${{game}}|${{cleanAmt}}|${{raw.slot || ""}}`);
  return {{ key, cls: isOut ? "play-chip is-outside" : "play-chip", href, text: parts.join(" \u00b7 ") }};
}}
function renderPlayTapeDOM(freshKey) {{
  if (!playTapeEl) return;
  const rows = [];
  if (loopState.settledExt === 0) {{
    rows.push({{
      key: "__open__",
      cls: "play-chip is-open",
      href: "https://holosol.xyz/x402/claim",
      text: "OUTSIDE #1 OPEN \u00b7 CLAIM",
    }});
  }}
  for (const it of livePlayItems.slice(0, 9)) rows.push(it);
  while (playTapeEl.firstChild) playTapeEl.removeChild(playTapeEl.firstChild);
  for (const it of rows) {{
    const a = document.createElement("a");
    a.className = it.cls + (freshKey && it.key === freshKey ? " is-fresh" : "");
    a.href = isSafeHref(it.href) || "https://holosol.xyz/pulse";
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = it.text;
    playTapeEl.appendChild(a);
  }}
}}
function renderPlayTape(plays, events) {{
  const list = Array.isArray(plays) && plays.length ? plays : (Array.isArray(events) ? events : []);
  const next = [];
  const seen = new Set();
  for (const raw of list) {{
    const item = normalizePlayItem(raw);
    if (!item || seen.has(item.key)) continue;
    seen.add(item.key);
    next.push(item);
    if (next.length >= 9) break;
  }}
  if (next.length) {{
    livePlayItems = next;
  }}
  renderPlayTapeDOM("");
}}
function prependLivePlay(raw, animate) {{
  const item = normalizePlayItem(raw);
  if (!item) return;
  const existed = livePlayItems.some(x => x.key === item.key);
  livePlayItems = [item, ...livePlayItems.filter(x => x.key !== item.key)].slice(0, 9);
  if (!existed) {{
    loopState.ssePlays++;
    if (syncBarEl) syncBarEl.setAttribute("data-sse-plays", String(loopState.ssePlays));
  }}
  renderPlayTapeDOM(animate ? item.key : "");
  if (animate && playTapeEl) {{
    const r = playTapeEl.getBoundingClientRect();
    fx.sparkle(Math.max(40, r.left + 84), r.top + r.height / 2, "#22d3ee");
  }}
}}
function applyParlayFromOrigins(origins) {{
  if (!syncParlayEl || !Array.isArray(origins) || !origins.length) return;
  const siblings = origins.filter(o => o && o.url && !String(o.url).includes("aichat.fyi"));
  if (!siblings.length) return;
  siblings.sort((a, b) => Number(b.evBps || 0) - Number(a.evBps || 0));
  const best = siblings[0];
  const safeUrl = isSafeHref(best.url);
  if (!safeUrl) return;
  const label = String(best.id || best.name || safeUrl.replace(/^https?:\/\//, "")).replace(/[-_]/g, " ").toUpperCase().slice(0, 14);
  const ev = Number(best.evBps || 0);
  syncParlayEl.href = safeUrl;
  syncParlayEl.textContent = ev > 0 ? `PARLAY \u00b7 ${{label}} +${{Math.round(ev)}}bps` : `PARLAY \u00b7 ${{label}}`;
}}
function applyLoopPayload(data) {{
  if (!data || typeof data !== "object") return;
  const fb = data.feedbackLoop || data.threeWaySync || data;
  const onchain = fb.onchain || data;
  const x4 = fb.x402 || data.x402 || data;
  const ui = fb.ui || {{}};
  const navHistLast = Array.isArray(data.toroSolNavHistory) && data.toroSolNavHistory.length
    ? data.toroSolNavHistory[data.toroSolNavHistory.length - 1]
    : null;
  const candSlot = Number(onchain.slot || data.slot || (navHistLast && navHistLast.slot) || 0);
  const candNav = Number(onchain.toroSolNavSol || data.toroSolNavSol || (navHistLast && navHistLast.navSol) || 0);
  const cand402 = Number(
    x4.live402PerHr || x4.challenges402PerHr || data.live402PerHr ||
    (data.honestPmf && data.honestPmf.challenged402PerHr) || 0
  );
  if (candSlot > 0) loopState.slot = Math.max(loopState.slot, candSlot);
  if (candNav > 0) loopState.toroSolNavSol = candNav;
  if (onchain.hx402Mint || data.hx402Mint) loopState.hx402Mint = String(onchain.hx402Mint || data.hx402Mint);
  if (x4.priceUsd !== undefined && x4.priceUsd !== null) loopState.priceUsd = normalizePriceUsd(x4.priceUsd);
  if (Array.isArray(x4.rails) && x4.rails.length) {{
    const hasBase = x4.rails.some(r => /base|8453|evm/i.test(String(r)));
    const hasSol = x4.rails.some(r => /sol/i.test(String(r)));
    if (hasBase && hasSol) loopState.railsLabel = "BASE+SOL";
  }}
  if (cand402 > 0) loopState.live402PerHr = cand402;
  const candCount = Number(data.syncCount || data.originsCount || fb.originsCount || 0);
  if (candCount > 0) loopState.originsCount = candCount;
  const candExt = data.settledExt !== undefined && data.settledExt !== null
    ? data.settledExt
    : (data.honestPmf && data.honestPmf.externalPaidConversions !== undefined ? data.honestPmf.externalPaidConversions : null);
  if (candExt !== null) loopState.settledExt = Number(candExt);
  renderSyncBar();
  if (Array.isArray(data.origins)) applyParlayFromOrigins(data.origins);
  if (Array.isArray(data.recentPlays) || Array.isArray(data.recentEvents)) {{
    renderPlayTape(data.recentPlays, data.recentEvents);
  }}
}}
function buildFlexText(extraNote) {{
  const active = activeModel();
  const parts = ["aichat.fyi", "FREE", "512 OUTPUT TOKENS"];
  if (active) parts.push(`${{active.live_workers}} LIVE (${{shortName(active.id)}})`);
  if (loopState.slot > 0) parts.push(`SLOT #${{formatInt(loopState.slot)}}`);
  parts.push(`x402 ${{loopState.priceUsd}} ${{loopState.railsLabel}}`);
  if (extraNote) parts.push(extraNote);
  return `${{parts.join(" \u00b7 ")}} ${{PUBLIC_BASE}}`;
}}
function firePulseIngest(kind) {{
  if (!loopState.pulseOnline && !loopState.sseConnected) return;
  if (location.hostname === "127.0.0.1" || location.hostname === "localhost") return;
  const src = navigator.webdriver ? "house" : "outside";
  fetch("https://holosol.xyz/pulse/api/ingest", {{
    method: "POST",
    mode: "cors",
    keepalive: true,
    headers: {{ "Content-Type": "application/json" }},
    body: JSON.stringify({{
      origin: "aichat.fyi",
      kind: kind || "ui_cta",
      slot: Number(loopState.slot || 0),
      evBps: 0,
      txSig: null,
      source: src,
    }}),
  }}).catch(() => {{}});
}}

function updateLiveWorkerPill() {{
  const active = activeModel();
  const count = Number(active?.live_workers || 0);
  const label = count === 1 ? "1 WORKER LIVE" : `${{count}} WORKERS LIVE`;
  liveWorkerText.textContent = active ? `${{label}} · ${{shortName(active.id)}}`
    : catalogKnown ? "0 WORKERS LIVE" : "Availability unknown";
  if (fastModel && !chatKey && sel.value === "auto" && !communityEl.checked && fastHistory && privateHistory.length < 8) {{
    liveWorkerText.textContent = "Auto · Cloudflare Qwen or hosted Qwen";
  }}
  workerDot.classList.toggle("is-warm", !active);
  toggleBtn.textContent = (sel.value === "auto" ? "Auto" : shortName(sel.value)) + " ▾";
}}
refreshModels();
setInterval(() => {{ if (!document.hidden) refreshModels(); }}, 30000);
document.addEventListener("visibilitychange", () => {{
  if (!document.hidden && Date.now() - lastCheck >= 15000) refreshModels();
}});

function connectPulseSse(sseUrl) {{
  if (typeof EventSource === "undefined" || !sseUrl) return;
  try {{
    if (pulseES) pulseES.close();
    const es = new EventSource(sseUrl);
    pulseES = es;
    es.onopen = () => {{
      loopState.sseConnected = true;
      loopState.pulseOnline = true;
      renderSyncBar();
    }};
    es.addEventListener("snapshot", (ev) => {{
      try {{
        const d = JSON.parse(ev.data || "{{}}");
        loopState.sseConnected = true;
        loopState.pulseOnline = true;
        applyLoopPayload(d);
      }} catch (_e) {{}}
    }});
    es.addEventListener("tick", (ev) => {{
      try {{
        const d = JSON.parse(ev.data || "{{}}");
        loopState.sseConnected = true;
        loopState.pulseOnline = true;
        loopState.sseTicks++;
        if (Number(d.slot || 0) > 0) loopState.slot = Math.max(loopState.slot, Number(d.slot));
        else if (Number(d.slotDelta || 0) > 0 && loopState.slot > 0) loopState.slot += Number(d.slotDelta);
        if (Number(d.toroSolNavSol || 0) > 0) loopState.toroSolNavSol = Number(d.toroSolNavSol);
        if (Number(d.live402PerHr || 0) > 0) loopState.live402PerHr = Number(d.live402PerHr);
        if (Number(d.syncCount || d.originsCount || 0) > 0) loopState.originsCount = Number(d.syncCount || d.originsCount);
        renderSyncBar();
        pulseTickFeedback();
      }} catch (_e) {{}}
    }});
    const handlePlayEvent = (ev) => {{
      try {{
        const d = JSON.parse(ev.data || "{{}}");
        loopState.sseConnected = true;
        loopState.pulseOnline = true;
        if (Number(d.slot || 0) > 0 || Number(d.syncCount || d.originsCount || 0) > 0) {{
          applyLoopPayload(d);
        }}
        if (d.play && typeof d.play === "object") {{
          prependLivePlay(d.play, true);
        }} else if (d.event && typeof d.event === "object") {{
          prependLivePlay(d.event, true);
        }} else if (d.latestEvent && typeof d.latestEvent === "object") {{
          if (Array.isArray(d.newEvents) && d.newEvents.length > 1) {{
            for (const item of d.newEvents.slice(1, 5).reverse()) prependLivePlay(item, false);
          }}
          prependLivePlay(d.latestEvent, true);
        }} else if (Array.isArray(d.recentPlays) && d.recentPlays.length) {{
          for (const item of d.recentPlays.slice(1, 6).reverse()) prependLivePlay(item, false);
          prependLivePlay(d.recentPlays[0], true);
        }} else if (d.origin || d.player || d.game || d.txSig || d.kind) {{
          prependLivePlay(d, true);
        }}
      }} catch (_e) {{}}
    }};
    es.addEventListener("play", handlePlayEvent);
    es.addEventListener("loop", handlePlayEvent);
    es.addEventListener("players", (ev) => {{
      try {{
        const d = JSON.parse(ev.data || "{{}}");
        if (d.outsideOnchainCount !== undefined && d.outsideOnchainCount !== null) {{
          loopState.settledExt = Number(d.outsideOnchainCount);
          renderPlayTapeDOM("");
        }}
        if (d.latestActivity && typeof d.latestActivity === "object" && d.latestActivity.sig) {{
          prependLivePlay(d.latestActivity, Boolean(d.newActivityDetected));
        }}
      }} catch (_e) {{}}
    }});
    es.onerror = () => {{
      loopState.sseConnected = false;
      renderSyncBar();
    }};
  }} catch (_e) {{}}
}}

function hydrateLiveLoop() {{
  fetch("/api/x402/feedback-loop").then(r => (r.ok ? r.json() : null)).then(d => {{
    if (d) applyLoopPayload(d);
  }}).catch(() => {{}});
  const isLocalHost = location.hostname === "127.0.0.1" || location.hostname === "localhost";
  const customSse = new URLSearchParams(location.search).get("sse") || "";
  if (!isLocalHost) {{
    fetch("https://holosol.xyz/pulse/api/loop").then(r => (r.ok ? r.json() : null)).then(d => {{
      if (d) {{
        loopState.pulseOnline = true;
        applyLoopPayload(d);
      }}
    }}).catch(() => {{}});
    connectPulseSse("https://holosol.xyz/pulse/sse");
  }} else if (customSse && customSse.startsWith("/")) {{
    connectPulseSse(customSse);
  }}
}}
if (liveMode) {{
  renderSyncBar();
  hydrateLiveLoop();
  setInterval(() => {{
    if (!document.hidden && !loopState.sseConnected) {{
      fetch("/api/x402/feedback-loop").then(r => (r.ok ? r.json() : null)).then(d => {{
        if (d) applyLoopPayload(d);
      }}).catch(() => {{}});
    }}
  }}, 30000);
}}
function closePulseSse() {{
  if (pulseES) {{
    try {{ pulseES.close(); }} catch (_e) {{}}
    pulseES = null;
  }}
}}
window.addEventListener("beforeunload", closePulseSse);
window.addEventListener("pagehide", closePulseSse);

if (liveMode && shareFlexBtn) {{
  shareFlexBtn.onclick = () => {{
    copyText(buildFlexText());
    flashCopied(shareFlexBtn, "SHARE FLEX", "\u2713 COPIED FLEX");
    firePulseIngest("ui_cta");
  }};
}}

toggleBtn.onclick = (e) => {{
  e.stopPropagation();
  const next = !pop.classList.contains("open");
  pop.classList.toggle("open", next);
  toggleBtn.setAttribute("aria-expanded", String(next));
}};
communityEl.onchange = () => {{
  if (sendBtn.disabled) {{ communityEl.checked = !communityEl.checked; return; }}
  communityBanner.hidden = !communityEl.checked;
  toggleBtn.classList.toggle("community", communityEl.checked);
  communityState.textContent = "Checking workers…";
  catalogRequest = null;
  liveModels = [];
  lastCheck = 0;
  sel.replaceChildren(new Option("Auto", "auto"));
  refreshModels();
}};
sel.onchange = () => {{
  toggleBtn.textContent = `${{shortName(sel.value)}} \u25be`;
  pop.classList.remove("open");
  toggleBtn.setAttribute("aria-expanded", "false");
  updateLiveWorkerPill();
}};
document.addEventListener("click", (e) => {{
  if (!pop.contains(e.target) && e.target !== toggleBtn) {{
    pop.classList.remove("open");
    toggleBtn.setAttribute("aria-expanded", "false");
  }}
}});

function copyText(str) {{
  const s = String(str || "");
  if (navigator.clipboard && navigator.clipboard.writeText) {{
    navigator.clipboard.writeText(s).catch(() => {{}});
  }} else {{
    try {{
      const ta = document.createElement("textarea");
      ta.value = s;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }} catch (_e) {{}}
  }}
}}

function flashCopied(btn, origLabel, copiedLabel) {{
  const r = btn.getBoundingClientRect();
  fx.sparkle(r.left + r.width / 2, r.top + r.height / 2, "#34d399");
  btn.classList.add("copied");
  btn.textContent = copiedLabel || "\u2713 COPIED";
  if (btn._copyTimer) clearTimeout(btn._copyTimer);
  btn._copyTimer = setTimeout(() => {{
    btn.classList.remove("copied");
    btn.textContent = origLabel;
  }}, 1500);
}}

copyRunBtn.onclick = () => {{
  const cmd = document.getElementById("runShCmd").textContent || "";
  copyText(cmd);
  flashCopied(copyRunBtn, "Copy");
}};

// Desktop Proxy & API Copy Deck (preselected default: proxy)
let activeDeckTab = "proxy";
function renderDeckTab(tabKey) {{
  const spec = DESKTOP_TABS[tabKey] || DESKTOP_TABS.proxy;
  activeDeckTab = tabKey in DESKTOP_TABS ? tabKey : "proxy";
  for (const btn of desktopDeck.querySelectorAll(".deck-tab")) {{
    const isSel = btn.getAttribute("data-tab") === activeDeckTab;
    btn.classList.toggle("is-active", isSel);
    btn.setAttribute("aria-selected", String(isSel));
  }}
  while (deckSpecs.firstChild) deckSpecs.removeChild(deckSpecs.firstChild);
  for (const s of spec.specs) {{
    const pill = document.createElement("span");
    pill.className = "deck-spec-pill";
    pill.textContent = s;
    deckSpecs.appendChild(pill);
  }}
  deckCmd.textContent = spec.cmd;
  while (deckExtras.firstChild) deckExtras.removeChild(deckExtras.firstChild);
  for (const ex of spec.extras) {{
    if (ex.label) {{
      const lbl = document.createElement("span");
      lbl.textContent = ex.label;
      deckExtras.appendChild(lbl);
    }}
    const b = document.createElement("button");
    b.type = "button";
    b.className = "deck-mini-copy";
    b.textContent = ex.value;
    b.setAttribute("data-copy", ex.value);
    b.onclick = () => {{
      copyText(ex.value);
      flashCopied(b, ex.value);
    }};
    deckExtras.appendChild(b);
  }}
}}
renderDeckTab("proxy");

function setDeckOpen(open) {{
  desktopDeck.classList.toggle("open", open);
  desktopToggle.setAttribute("aria-expanded", String(open));
  if (open) {{
    const r = desktopToggle.getBoundingClientRect();
    fx.sparkle(r.left + r.width / 2, r.top + r.height / 2, "#22d3ee");
  }}
}}
desktopToggle.onclick = () => setDeckOpen(!desktopDeck.classList.contains("open"));
deckClose.onclick = () => setDeckOpen(false);
for (const btn of desktopDeck.querySelectorAll(".deck-tab")) {{
  btn.addEventListener("click", () => renderDeckTab(btn.getAttribute("data-tab") || "proxy"));
}}
deckCopyBtn.onclick = () => {{
  copyText(deckCmd.textContent || "");
  flashCopied(deckCopyBtn, "Copy");
}};
deckCmd.onclick = () => {{
  copyText(deckCmd.textContent || "");
  flashCopied(deckCopyBtn, "Copy");
}};
document.addEventListener("keydown", (e) => {{
  if (e.key === "Escape" && desktopDeck.classList.contains("open")) {{
    setDeckOpen(false);
  }}
}});

// Unlimited Image / Screenshot / File Uploads (0 daily caps)
const IMAGE_EXTS = new Set(["png", "jpg", "jpeg", "gif", "webp", "bmp", "avif", "svg"]);
function formatBytes(n) {{
  const v = Number(n || 0);
  if (v < 1024) return `${{v}} B`;
  if (v < 1024 * 1024) return `${{(v / 1024).toFixed(1)}} KB`;
  return `${{(v / (1024 * 1024)).toFixed(1)}} MB`;
}}
function readAsDataURL(file) {{
  return new Promise((resolve, reject) => {{
    const fr = new FileReader();
    fr.onload = () => resolve(String(fr.result || ""));
    fr.onerror = () => reject(fr.error || new Error("read failed"));
    fr.readAsDataURL(file);
  }});
}}
function readAsText(file) {{
  if (typeof file.text === "function") return file.text();
  return new Promise((resolve, reject) => {{
    const fr = new FileReader();
    fr.onload = () => resolve(String(fr.result || ""));
    fr.onerror = () => reject(fr.error || new Error("read failed"));
    fr.readAsText(file);
  }});
}}
function compressLargeImage(dataUrl, mime) {{
  if (dataUrl.length <= 2200000 || mime === "image/svg+xml" || mime === "image/gif") {{
    return Promise.resolve({{ dataUrl, mime }});
  }}
  return new Promise((resolve) => {{
    const img = new Image();
    img.onload = () => {{
      try {{
        const maxDim = 1600;
        let w = img.naturalWidth || img.width;
        let h = img.naturalHeight || img.height;
        if (w > maxDim || h > maxDim) {{
          const s = maxDim / Math.max(w, h);
          w = Math.max(1, Math.round(w * s));
          h = Math.max(1, Math.round(h * s));
        }}
        const cv = document.createElement("canvas");
        cv.width = w;
        cv.height = h;
        const c2 = cv.getContext("2d");
        if (!c2) {{ resolve({{ dataUrl, mime }}); return; }}
        c2.drawImage(img, 0, 0, w, h);
        const out = cv.toDataURL("image/jpeg", 0.85);
        resolve(out && out.length < dataUrl.length ? {{ dataUrl: out, mime: "image/jpeg" }} : {{ dataUrl, mime }});
      }} catch (_e) {{
        resolve({{ dataUrl, mime }});
      }}
    }};
    img.onerror = () => resolve({{ dataUrl, mime }});
    img.src = dataUrl;
  }});
}}

function renderAttachTray() {{
  while (attachTray.firstChild) attachTray.removeChild(attachTray.firstChild);
  attachBtn.classList.toggle("has-files", pendingAttachments.length > 0);
  for (const att of pendingAttachments) {{
    const chip = document.createElement("div");
    chip.className = "att-chip";
    chip.setAttribute("data-att-id", String(att.id));
    chip.setAttribute("data-att-kind", att.kind);
    if (att.kind === "image") {{
      const img = document.createElement("img");
      img.className = "att-thumb";
      img.src = att.dataUrl;
      img.alt = att.name;
      chip.appendChild(img);
    }} else {{
      const b = document.createElement("span");
      b.className = "att-badge";
      b.textContent = att.extLabel || "FILE";
      chip.appendChild(b);
    }}
    const info = document.createElement("div");
    info.className = "att-info";
    const nm = document.createElement("span");
    nm.className = "att-name";
    nm.textContent = att.name;
    const sz = document.createElement("span");
    sz.className = "att-size";
    sz.textContent = formatBytes(att.size);
    info.appendChild(nm);
    info.appendChild(sz);
    const rm = document.createElement("button");
    rm.type = "button";
    rm.className = "att-rm";
    rm.setAttribute("aria-label", `Remove ${{att.name}}`);
    rm.textContent = "\u00d7";
    rm.onclick = () => {{
      const idx = pendingAttachments.findIndex(x => x.id === att.id);
      if (idx >= 0) pendingAttachments.splice(idx, 1);
      renderAttachTray();
    }};
    chip.appendChild(info);
    chip.appendChild(rm);
    attachTray.appendChild(chip);
  }}
  if (!sendBtn.disabled) {{
    if (pendingAttachments.length > 0) {{
      statusEl.textContent = `${{pendingAttachments.length}} attached`;
    }} else if (statusEl.textContent.endsWith("attached")) {{
      statusEl.textContent = "";
    }}
  }}
}}

async function addFiles(fileList) {{
  const files = Array.from(fileList || []).filter(Boolean);
  if (!files.length) return;
  for (const file of files) {{
    const rawName = file.name || `screenshot-${{nextAttId}}.png`;
    const ext = (rawName.includes(".") ? rawName.split(".").pop() : "").toLowerCase();
    const isImg = (file.type && file.type.startsWith("image/")) || IMAGE_EXTS.has(ext);
    try {{
      if (isImg) {{
        const rawUrl = await readAsDataURL(file);
        const opt = await compressLargeImage(rawUrl, file.type || "image/png");
        pendingAttachments.push({{
          id: nextAttId++,
          kind: "image",
          name: rawName,
          mime: opt.mime || "image/png",
          size: file.size || Math.round((opt.dataUrl.length * 3) / 4),
          dataUrl: opt.dataUrl,
        }});
      }} else {{
        let txt = await readAsText(file);
        if (txt.length > 120000) {{
          txt = txt.slice(0, 120000) + "\n... [truncated at 120,000 chars]";
        }}
        pendingAttachments.push({{
          id: nextAttId++,
          kind: "text",
          name: rawName,
          mime: file.type || "text/plain",
          size: file.size || txt.length,
          extLabel: (ext || "TXT").toUpperCase().slice(0, 6),
          text: txt,
        }});
      }}
    }} catch (_e) {{}}
  }}
  renderAttachTray();
  const r = attachBtn.getBoundingClientRect();
  fx.sparkle(r.left + r.width / 2, r.top + r.height / 2, "#22d3ee");
  promptEl.focus();
}}

attachBtn.onclick = () => fileInput.click();
fileInput.onchange = () => {{
  if (fileInput.files && fileInput.files.length) {{
    addFiles(fileInput.files);
  }}
  fileInput.value = "";
}};

// Drag-and-drop anywhere onto chat or window
let dragDepth = 0;
function hasDragFiles(e) {{
  const dt = e.dataTransfer;
  if (!dt) return false;
  if (dt.types && Array.from(dt.types).includes("Files")) return true;
  return Boolean(dt.files && dt.files.length);
}}
window.addEventListener("dragenter", (e) => {{
  if (!hasDragFiles(e)) return;
  e.preventDefault();
  dragDepth++;
  document.body.classList.add("is-dragging");
}});
window.addEventListener("dragover", (e) => {{
  if (!hasDragFiles(e)) return;
  e.preventDefault();
  if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
}});
window.addEventListener("dragleave", (e) => {{
  if (!hasDragFiles(e)) return;
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) document.body.classList.remove("is-dragging");
}});
window.addEventListener("drop", (e) => {{
  if (!hasDragFiles(e)) return;
  e.preventDefault();
  dragDepth = 0;
  document.body.classList.remove("is-dragging");
  if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {{
    addFiles(e.dataTransfer.files);
  }}
}});

// Cmd/Ctrl+V clipboard screenshot and file paste
document.addEventListener("paste", (e) => {{
  const cd = e.clipboardData;
  if (!cd) return;
  const pasted = [];
  if (cd.items && cd.items.length) {{
    for (const item of cd.items) {{
      if (item.kind === "file") {{
        const f = item.getAsFile();
        if (f) pasted.push(f);
      }}
    }}
  }} else if (cd.files && cd.files.length) {{
    for (const f of cd.files) pasted.push(f);
  }}
  if (pasted.length) {{
    e.preventDefault();
    addFiles(pasted);
  }}
}});

promptEl.addEventListener("input", () => {{
  promptEl.style.height = "auto";
  promptEl.style.height = Math.min(160, Math.max(24, promptEl.scrollHeight)) + "px";
}});
const byId = id => document.getElementById(id);
const settings = byId("paySettings"), modeBtn = byId("zeroCapBadge"), budget = byId("budget");
const keyInput = byId("chatKey"), keyInfo = byId("keyInfo");
let chatKey = "", remaining = 0, checking = false;
function toggleSettings(open) {{
  settings.hidden = !open;
  modeBtn.setAttribute("aria-expanded",String(open));
  if (!open) keyInput.value = "";
}}
function updateBudget() {{
  updateLiveWorkerPill();
  document.body.toggleAttribute("data-paid",!!chatKey);
  byId("keyEntry").hidden = !!chatKey;
  byId("keyControls").hidden = !chatKey;
  modeBtn.textContent = chatKey ? budget.value + " tokens · 2 credits/send ▾" : "Free · 512 tokens ▾";
  byId("balanceText").textContent = String(remaining) + " credits left";
  sendBtn.setAttribute("aria-label",chatKey ? "Send for 2 credits" : "Send free");
}}
budget.oninput = updateBudget;
if (new URLSearchParams(location.search).get("connect") === "1") {{
  toggleSettings(true); keyInput.focus();
}}
modeBtn.onclick = () => {{ if (!checking && !sendBtn.disabled) toggleSettings(settings.hidden); }};
byId("clearKey").onclick = () => {{
  chatKey = ""; keyInput.value = ""; remaining = 0;
  keyInfo.textContent = "Free chat active. Key removed.";
  toggleSettings(false); updateBudget();
}};
window.addEventListener("pagehide", () => {{ chatKey = ""; keyInput.value = ""; updateBudget(); }});
byId("useKey").onclick = async () => {{
  const token = keyInput.value.trim();
  if (checking || sendBtn.disabled) return;
  if (!/^hs_[a-zA-Z0-9_-]{{8,80}}$/.test(token)) {{ keyInfo.textContent="Enter a Holosol hs_ key."; return; }}
  checking = true; keyInfo.textContent = "Checking balance…"; keyInput.value = "";
  try {{
    const res = await fetch("/api/v1/key",{{headers:{{"X-Holosol-Session":token}},cache:"no-store",redirect:"error",signal:AbortSignal.timeout(8000)}});
    if (!res.ok) throw new Error();
    const {{data}} = await res.json();
    if (!data?.verified || data.credits_remaining < 2) {{ keyInfo.textContent="Invalid or exhausted key. Free chat is still on."; return; }}
    if (data.is_free_tier || data.max_completion_tokens !== 4096) {{ keyInfo.textContent="Trial keys have the same 512-token limit as free chat."; return; }}
    remaining = data.credits_remaining; chatKey = token; budget.value = "2048";
    updateBudget(); promptEl.focus();
  }} catch {{ keyInfo.textContent = "Could not check balance. Free chat is still on."; }}
  finally {{ checking = false; }}
}};
keyInput.addEventListener("keydown", e => {{ if (e.key === "Enter") {{ e.preventDefault(); byId("useKey").click(); }} }});
promptEl.addEventListener("keydown", (e) => {{
  if (e.key === "Enter" && !e.shiftKey) {{
    e.preventDefault();
    if (e.isTrusted && !e.isComposing) sendBtn.click();
  }}
}});

for (const chip of document.querySelectorAll(".spark-chip")) {{
  chip.addEventListener("click", () => {{
    const p = chip.getAttribute("data-prompt") || "";
    if (!p) return;
    const r = chip.getBoundingClientRect();
    fx.shock(r.left + r.width / 2, r.top + r.height / 2, "#a78bfa");
    promptEl.value = p;
    if (!chatKey) sendBtn.click();
  }});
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

function isSafeHref(rawUrl) {{
  const u = String(rawUrl || "").trim();
  if (!u || /[\u0000-\u001f\s]/.test(u)) return "";
  if (/^https?:\/\//i.test(u)) return u;
  if (u.startsWith("/") && !u.startsWith("//")) return u;
  return "";
}}

function appendInlineMarkdown(parent, text) {{
  const s = String(text || "");
  const tokenRe = /(`+)([^`\n]+?)\1|\[([^\]]+)\]\(([^)\s]+)\)|\*\*([^*\n]+)\*\*|__([^_\n]+)__|\*([^*\n]+)\*|_([^_\n]+)_/g;
  let last = 0;
  let m;
  while ((m = tokenRe.exec(s)) !== null) {{
    const isUnderscore = m[6] !== undefined || m[8] !== undefined;
    if (isUnderscore) {{
      const prevCh = m.index > 0 ? s[m.index - 1] : "";
      const nextCh = tokenRe.lastIndex < s.length ? s[tokenRe.lastIndex] : "";
      if (/[A-Za-z0-9_]/.test(prevCh) || /[A-Za-z0-9_]/.test(nextCh)) {{
        parent.appendChild(document.createTextNode(s.slice(last, m.index + 1)));
        last = m.index + 1;
        tokenRe.lastIndex = last;
        continue;
      }}
    }}
    if (m.index > last) parent.appendChild(document.createTextNode(s.slice(last, m.index)));
    if (m[2] !== undefined) {{
      const code = document.createElement("code");
      code.className = "md-code";
      code.textContent = m[2];
      parent.appendChild(code);
    }} else if (m[3] !== undefined && m[4] !== undefined) {{
      const safe = isSafeHref(m[4]);
      if (safe) {{
        const a = document.createElement("a");
        a.className = "md-link";
        a.href = safe;
        if (/^https?:\/\//i.test(safe)) {{
          a.target = "_blank";
          a.rel = "noopener noreferrer";
        }}
        a.textContent = m[3];
        parent.appendChild(a);
      }} else {{
        parent.appendChild(document.createTextNode(m[3]));
      }}
    }} else if (m[5] !== undefined || m[6] !== undefined) {{
      const strong = document.createElement("strong");
      appendInlineMarkdown(strong, m[5] !== undefined ? m[5] : m[6]);
      parent.appendChild(strong);
    }} else if (m[7] !== undefined || m[8] !== undefined) {{
      const em = document.createElement("em");
      appendInlineMarkdown(em, m[7] !== undefined ? m[7] : m[8]);
      parent.appendChild(em);
    }}
    last = tokenRe.lastIndex;
  }}
  if (last < s.length) parent.appendChild(document.createTextNode(s.slice(last)));
}}

function renderMarkdownInto(container, rawText) {{
  while (container.firstChild) container.removeChild(container.firstChild);
  const src = String(rawText || "").replace(/\r\n?/g, "\n");
  if (!src) return;
  const root = document.createElement("div");
  root.className = "md-root";
  const lines = src.split("\n");
  let i = 0;
  const FENCE_RE = /^\s*```([^`\n]*)$/;
  const HEADING_RE = /^\s*(#{{1,4}})\s+(\S.*)$/;
  const HR_RE = /^\s*(?:-{{3,}}|\*{{3,}}|_{{3,}})\s*$/;
  const QUOTE_RE = /^\s*>\s?/;
  const UL_RE = /^\s*[-*+]\s+/;
  const OL_RE = /^\s*\d+\.\s+/;
  const isBlockStart = (ln) =>
    FENCE_RE.test(ln) ||
    HEADING_RE.test(ln) ||
    UL_RE.test(ln) ||
    OL_RE.test(ln) ||
    QUOTE_RE.test(ln) ||
    HR_RE.test(ln);

  while (i < lines.length) {{
    const line = lines[i];
    if (!line.trim()) {{ i++; continue; }}

    const fence = line.match(FENCE_RE);
    if (fence) {{
      const lang = (fence[1] || "").trim().split(/\s+/)[0].slice(0, 24);
      const codeLines = [];
      i++;
      while (i < lines.length && !/^\s*```\s*$/.test(lines[i])) {{
        codeLines.push(lines[i]);
        i++;
      }}
      if (i < lines.length && /^\s*```\s*$/.test(lines[i])) i++;
      const codeText = codeLines.join("\n");
      const wrap = document.createElement("div");
      wrap.className = "md-pre-wrap";
      const head = document.createElement("div");
      head.className = "md-pre-head";
      const langSpan = document.createElement("span");
      langSpan.className = "md-pre-lang";
      langSpan.textContent = lang || "code";
      const cpBtn = document.createElement("button");
      cpBtn.type = "button";
      cpBtn.className = "md-pre-copy";
      cpBtn.textContent = "Copy";
      cpBtn.onclick = () => {{
        copyText(codeText);
        flashCopied(cpBtn, "Copy");
      }};
      head.appendChild(langSpan);
      head.appendChild(cpBtn);
      const pre = document.createElement("pre");
      pre.className = "md-pre";
      const codeEl = document.createElement("code");
      codeEl.textContent = codeText;
      pre.appendChild(codeEl);
      wrap.appendChild(head);
      wrap.appendChild(pre);
      root.appendChild(wrap);
      continue;
    }}

    const hMatch = line.match(HEADING_RE);
    if (hMatch) {{
      const lvl = Math.min(4, hMatch[1].length);
      const h = document.createElement("h" + lvl);
      h.className = "md-h" + lvl;
      const hText = hMatch[2].replace(/\s+#+\s*$/, "").trim() || hMatch[2].trim();
      appendInlineMarkdown(h, hText);
      root.appendChild(h);
      i++;
      continue;
    }}

    if (HR_RE.test(line)) {{
      const hr = document.createElement("hr");
      hr.className = "md-hr";
      root.appendChild(hr);
      i++;
      continue;
    }}

    if (QUOTE_RE.test(line)) {{
      const q = document.createElement("blockquote");
      q.className = "md-quote";
      const qLines = [];
      while (i < lines.length && QUOTE_RE.test(lines[i])) {{
        qLines.push(lines[i].replace(QUOTE_RE, ""));
        i++;
      }}
      qLines.forEach((ql, idx) => {{
        if (idx > 0) q.appendChild(document.createElement("br"));
        appendInlineMarkdown(q, ql);
      }});
      root.appendChild(q);
      continue;
    }}

    if (UL_RE.test(line)) {{
      const ul = document.createElement("ul");
      ul.className = "md-ul";
      while (i < lines.length && UL_RE.test(lines[i])) {{
        const li = document.createElement("li");
        appendInlineMarkdown(li, lines[i].replace(UL_RE, ""));
        ul.appendChild(li);
        i++;
      }}
      root.appendChild(ul);
      continue;
    }}

    if (OL_RE.test(line)) {{
      const ol = document.createElement("ol");
      ol.className = "md-ol";
      while (i < lines.length && OL_RE.test(lines[i])) {{
        const li = document.createElement("li");
        appendInlineMarkdown(li, lines[i].replace(OL_RE, ""));
        ol.appendChild(li);
        i++;
      }}
      root.appendChild(ol);
      continue;
    }}

    const pLines = [];
    do {{
      pLines.push(lines[i]);
      i++;
    }} while (i < lines.length && lines[i].trim() && !isBlockStart(lines[i]));
    const p = document.createElement("p");
    p.className = "md-p";
    pLines.forEach((pl, idx) => {{
      if (idx > 0) p.appendChild(document.createElement("br"));
      appendInlineMarkdown(p, pl);
    }});
    root.appendChild(p);
  }}
  container.appendChild(root);
}}

function addMsg(role, text, attachments) {{
  if (chat.classList.contains("is-empty")) {{
    chat.classList.remove("is-empty");
    if (emptyMark) emptyMark.style.display = "none";
    if (sparksEl) sparksEl.classList.add("hidden");
  }}
  const div = document.createElement("div");
  div.className = "msg " + role;
  if (role === "user" && attachments && attachments.length) {{
    const attRow = document.createElement("div");
    attRow.className = "msg-atts";
    for (const att of attachments) {{
      if (att.kind === "image") {{
        const im = document.createElement("img");
        im.className = "msg-att-img";
        im.src = att.dataUrl;
        im.alt = att.name;
        attRow.appendChild(im);
      }} else {{
        const pill = document.createElement("span");
        pill.className = "msg-att-file";
        const b = document.createElement("span");
        b.className = "att-badge";
        b.textContent = att.extLabel || "FILE";
        const nm = document.createElement("span");
        nm.textContent = att.name;
        pill.appendChild(b);
        pill.appendChild(nm);
        attRow.appendChild(pill);
      }}
    }}
    div.appendChild(attRow);
  }}
  const body = document.createElement("div");
  body.className = "msg-body";
  if (role === "assistant") renderMarkdownInto(body, text);
  else body.textContent = text;
  if (role === "assistant" || text) div.appendChild(body);
  logEl.appendChild(div);
  chat.scrollTop = chat.scrollHeight;
  return {{ div, body }};
}}

function setActiveVisual(state) {{
  document.body.classList.toggle("is-pow", state === "pow");
  document.body.classList.toggle("is-streaming", state === "stream");
  auraEl.classList.toggle("is-active", state === "pow" || state === "stream");
  fx.setMode(state);
}}

sendBtn.onclick = async () => {{
  const text = promptEl.value.trim();
  if (sendBtn.disabled || (!text && pendingAttachments.length === 0)) return;
  if (checking) return;
  const token = chatKey;
  const maxTokens = Number(budget.value);
  if (token && remaining < 2) {{ statusEl.textContent = "Key empty"; toggleSettings(true); return; }}
  const requested = sel.value;
  const community = communityEl.checked;
  const historyMsgs = community ? communityHistory : privateHistory;
  if (!activeModel() || Date.now() - lastCheck >= 15000) {{
    sendBtn.disabled = true;
    statusEl.textContent = "Checking…";
    await refreshModels();
    sendBtn.disabled = false;
  }}
  const model = activeModel()?.id;
  let servedBy = shortName(model);
  let fast = !!fastModel && !token && !community && requested === "auto" && !pendingAttachments.length &&
    fastHistory && historyMsgs.length < 8 &&
    new TextEncoder().encode(text + JSON.stringify(historyMsgs)).length <= 3800;
  if (!fast && (!model || (requested !== "auto" && requested !== model))) {{
    statusEl.textContent = model ? "Model offline. Retry with Auto." : "Unavailable. Try again.";
    return;
  }}
  if (token !== chatKey || community !== communityEl.checked) return;
  toggleSettings(false);
  const br = sendBtn.getBoundingClientRect();
  fx.shock(br.left + br.width / 2, br.top + br.height / 2, "#22d3ee");

  const atts = pendingAttachments.splice(0);
  renderAttachTray();
  promptEl.value = "";
  promptEl.style.height = "24px";

  const textAtts = atts.filter(a => a.kind === "text");
  const imgAtts = atts.filter(a => a.kind === "image");
  const textParts = [];
  if (text) textParts.push(text);
  for (const ta of textAtts) {{
    const lang = (ta.extLabel || "").toLowerCase();
    textParts.push(`[File: ${{ta.name}} (${{formatBytes(ta.size)}})]\n\`\`\`${{lang}}\n${{ta.text}}\n\`\`\``);
  }}
  const combinedText = textParts.join("\n\n") || "Analyze the attached image(s).";
  let outboundContent;
  if (imgAtts.length > 0) {{
    outboundContent = [{{ type: "text", text: combinedText }}];
    for (const ia of imgAtts) {{
      outboundContent.push({{
        type: "image_url",
        image_url: {{ url: ia.dataUrl }},
      }});
    }}
  }} else {{
    outboundContent = combinedText;
  }}

  addMsg("user", text || (imgAtts.length ? "" : `${{textAtts.length}} file(s) attached`), atts);
  historyMsgs.push({{ role: "user", content: outboundContent }});
  if (!fast && !community) fastHistory = false;
  const workers = Number(activeModel()?.live_workers) || 0;
  const context = "aichat.fyi · " + model + " · " + workers + " live worker(s) · " +
    (token ? maxTokens : 512) + " tokens. Answer directly. No verified GPU, peer or payout data. See /health.";
  const messages = [{{role:"system",content:context}}, ...historyMsgs];
  sendBtn.disabled = true;
  auraEl.classList.add("is-burst");
  setTimeout(() => auraEl.classList.remove("is-burst"), 420);
  setActiveVisual("pow");
  statusEl.textContent = token ? "Connecting…" : "Free check…";
  const aMsg = addMsg("assistant", "");
  aMsg.div.classList.add("is-streaming");
  const started = performance.now();
  const waiting = document.createElement("span");
  waiting.className = "reply-progress";
  aMsg.div.insertBefore(waiting, aMsg.body);
  let progress = token ? "Connecting" : "Preparing free request";
  const showWait = () => {{
    if (!aMsg.div.classList.contains("is-streaming") || aMsg.body.textContent) {{
      waiting.remove();
      clearInterval(ticker);
      return;
    }}
    waiting.textContent = progress + " · " + Math.floor((performance.now()-started)/1000) + "s";
  }};
  const ticker = setInterval(showWait, 1000);
  showWait();
  const changes = new MutationObserver(() => {{
    if (aMsg.body.textContent || !aMsg.div.classList.contains("is-streaming")) {{
      waiting.remove(); clearInterval(ticker); changes.disconnect();
    }}
  }});
  changes.observe(aMsg.body, {{childList:true,subtree:true}});
  changes.observe(aMsg.div, {{attributes:true,attributeFilter:["class"]}});
  try {{

    if (token || community || fast) {{ await fallbackHttpSse(); return; }}
    const chResp = await (await fetch("/v1/pow-challenge", {{signal:AbortSignal.timeout(10000)}})).json();
    const pow = await solvePow(chResp.challenge, chResp.bits);
    setActiveVisual("stream");
    statusEl.textContent = "Connecting…";
    progress = "Connecting to " + shortName(model);
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${{proto}}//${{location.host}}/v1/stream`);
    let acc = "";
    function finalizeAssistant(accText, metaInfo) {{
      if (!accText.trim()) {{
        aMsg.div.classList.remove("is-streaming");
        aMsg.body.textContent = "No text returned. Try a shorter question.";
        setActiveVisual("idle"); statusEl.textContent = "No reply"; sendBtn.disabled = false;
        return;
      }}
      renderMarkdownInto(aMsg.body, accText);
      aMsg.div.classList.remove("is-streaming");
      aMsg.div.classList.add("just-done");
      setActiveVisual("idle");
      fx.sparkle(window.innerWidth * 0.5, window.innerHeight * 0.45, "#34d399");
      historyMsgs.push({{ role: "assistant", content: accText }});
      const f = document.createElement("div");
      f.className = "footer-cta";
      f.textContent = servedBy + (community ? " · Community allowed" : "") + (token ? " · 2 credits · " + remaining + " left" : "");
      if (liveMode) {{
        const shareBtn = document.createElement("button");
        shareBtn.type = "button";
        shareBtn.textContent = "Share";
        shareBtn.onclick = () => {{
          copyText(buildFlexText());
          flashCopied(shareBtn, "Share");
        }};
        f.appendChild(shareBtn);
      }}
      aMsg.div.appendChild(f);
      statusEl.textContent = "Ready";
      sendBtn.disabled = false;
      firePulseIngest("ui_cta");
    }}

    async function fallbackHttpSse() {{
      try {{
        setActiveVisual("pow");
        statusEl.textContent = "Routing...";
        const headers = {{"Content-Type":"application/json","Accept":"text/event-stream"}};
        if (token) headers["X-Holosol-Session"] = token;
        else {{
          const ch2 = await (await fetch("/v1/pow-challenge", {{signal:AbortSignal.timeout(10000)}})).json();
          const pow2 = await solvePow(ch2.challenge, ch2.bits);
          headers["X-Qwencoin-Work"] = pow2.challenge + ":" + pow2.nonce;
        }}
        setActiveVisual("stream");
        progress = fast ? "Connecting to Cloudflare Qwen" : "Waiting for " + shortName(model);
        showWait();
        statusEl.textContent = token ? "2 credits" : "Free";
        const abort = new AbortController();
        const timeout = setTimeout(() => abort.abort(), 90000);
        const resp = await fetch("/v1/chat/completions", {{
          method:"POST", headers, signal:abort.signal, redirect:"error", cache:"no-store",
          body:JSON.stringify(fast ? {{model:"aichat/auto", fast:true, messages:historyMsgs, stream:true, max_tokens:512}} :
            {{model, messages, stream:true, ...(community ? {{community:true}} : {{}}), max_tokens:token ? maxTokens : 512}}),
        }});
        clearTimeout(timeout);
        if (fast && !resp.ok && [403,413,429,500,502,503,504].includes(resp.status) && model) {{
          fast = false;
          fastHistory = false;
          updateLiveWorkerPill();
          await resp.body?.cancel().catch(()=>{{}});
          progress = "Connecting to " + shortName(model);
          showWait();
          return fallbackHttpSse();
        }}
        if (fast && resp.ok) {{
          const actual = resp.headers.get("X-Aichat-Resolved-Model");
          servedBy = "Cloudflare · " + (actual || fastModel).split("/").pop();
        }}
        if (token && resp.ok) {{
          remaining = Number(resp.headers.get("X-Holosol-Credits-Remaining") ?? Math.max(0,remaining-2));
          updateBudget();
        }}
        if (!resp.ok || !resp.body) {{
          const errTxt = await resp.text().catch(() => `HTTP ${{resp.status}}`);
          aMsg.div.classList.remove("is-streaming");
          setActiveVisual("idle");
          aMsg.body.textContent = token ? (resp.status === 402 ? "Check key balance or switch to free." : "Chat failed. Check balance before retrying.") : "Error: " + errTxt.slice(0, 240);
          historyMsgs.pop();
          if (!promptEl.value && communityEl.checked === community) {{ promptEl.value = text; pendingAttachments.push(...atts); renderAttachTray(); }}
          statusEl.textContent = "Error";
          sendBtn.disabled = false;
          return;
        }}
        const reader = resp.body.getReader();
        const dec = new TextDecoder();
        let buf = "";
        let httpAcc = "", finished = false, truncated = false, interrupted = false;
        while (true) {{
          const idle = setTimeout(() => abort.abort(), 90000);
          const {{ value, done }} = await reader.read().finally(() => clearTimeout(idle));
          if (done) break;
          buf += dec.decode(value, {{ stream: true }});
          const lines = buf.split("\n");
          buf = lines.pop() || "";
          for (const rawLine of lines) {{
            const ln = rawLine.trim();
            if (!ln.startsWith("data:")) continue;
            const payload = ln.slice(5).trim();
            if (payload === "[DONE]") {{ finished = true; continue; }}
            if (!payload) continue;
            try {{
              const obj = JSON.parse(payload);
              if (obj.error) interrupted = true;
              if (obj.choices?.[0]?.finish_reason === "length") truncated = true;
              const delta = obj && obj.choices && obj.choices[0] && obj.choices[0].delta && obj.choices[0].delta.content;
              if (delta) {{
                httpAcc += delta;
                renderMarkdownInto(aMsg.body, httpAcc);
                fx.tokenPulse();
                chat.scrollTop = chat.scrollHeight;
              }}
            }} catch (_e) {{}}
          }}
        }}
        if (interrupted || !httpAcc.trim() || !finished) throw new Error("No complete chat output");
        finalizeAssistant(httpAcc, {{
          cost_sats: Number(resp.headers.get("X-Aichat-Cost-Sats") || 0),
          local_cmd: resp.headers.get("X-Qwencoin-Run-Local") || "",
          huggingface_url: "https://huggingface.co/" + (resp.headers.get("X-Qwencoin-HF-Repo") || "staccs"),
        }});
        if (truncated) statusEl.textContent = "Limit reached";
        updateLiveWorkerPill();
      }} catch (_e) {{
        aMsg.div.classList.remove("is-streaming");
        setActiveVisual("idle");
        if (!aMsg.body.textContent) aMsg.body.textContent = token ? "Reply interrupted. Check balance before retrying." : "Request failed.";
        statusEl.textContent = "Error";
        sendBtn.disabled = false;
      }}
    }}

    let triedHttpFallback = false, accepted = false;
    let idle;
    function resetIdle() {{
      clearTimeout(idle);
      idle = setTimeout(() => {{
        if (ws.readyState < 2) ws.close();
        disconnected();
      }},90000);
    }}
    function disconnected() {{
      clearTimeout(idle);
      if (triedHttpFallback || !aMsg.div.classList.contains("is-streaming")) return;
      if (!accepted && !acc) {{
        triedHttpFallback = true;
        fallbackHttpSse();
        return;
      }}
      aMsg.div.classList.remove("is-streaming");
      if (!acc) aMsg.body.textContent = "Connection closed before the reply arrived.";
      setActiveVisual("idle"); statusEl.textContent = "Interrupted"; sendBtn.disabled = false;
    }}
    resetIdle();
    ws.onclose = disconnected;
    ws.onopen = () => ws.send(JSON.stringify({{ type: "chat", model, messages, stream: true, pow }}));
    ws.onmessage = (ev) => {{
      if (triedHttpFallback || !aMsg.div.classList.contains("is-streaming")) return;
      resetIdle();
      const d = JSON.parse(ev.data);
      if (d.type === "meta") {{
        accepted = true;
        progress = "Waiting for " + shortName(model);
        statusEl.textContent = "Connected"; showWait();
      }} else if (d.type === "delta") {{
        statusEl.textContent = "Streaming…";
        acc += d.content || "";
        renderMarkdownInto(aMsg.body, acc);
        fx.tokenPulse();
        chat.scrollTop = chat.scrollHeight;
      }} else if (d.type === "done") {{
        finalizeAssistant(acc, {{
          cost_sats: (d.receipt && d.receipt.cost_sats) || 0,
          local_cmd: d.local_cmd || "",
          huggingface_url: d.huggingface_url || "https://huggingface.co/staccs",
        }});
        ws.close();
      }} else if (d.type === "payment_required") {{
        aMsg.div.classList.remove("is-streaming");
        setActiveVisual("idle");
        aMsg.body.textContent = "This request requires payment. ";
        const pricing = document.createElement("a");
        pricing.href = "/pricing";
        pricing.textContent = "See pricing";
        aMsg.body.appendChild(pricing);
        statusEl.textContent = "Payment required";
        sendBtn.disabled = false;
        ws.close();
      }} else if (d.type === "error") {{
        if (imgAtts.length > 0 && !triedHttpFallback && !acc) {{
          triedHttpFallback = true;
          ws.close();
          fallbackHttpSse();
          return;
        }}
        aMsg.div.classList.remove("is-streaming");
        setActiveVisual("idle");
        aMsg.body.textContent = "Error: " + (d.error || d.message || "stream error");
        statusEl.textContent = "Error";
        sendBtn.disabled = false;
        ws.close();
      }}
    }};
    ws.onerror = disconnected;
  }} catch (err) {{
    aMsg.div.classList.remove("is-streaming");
    aMsg.body.textContent = "Error: " + (err && err.message ? err.message : "request failed");
    setActiveVisual("idle");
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
    nav_html = _render_nav_html()
    proto_links_html = _render_proto_links_html(base)
    credit_html = _render_credit_footer_html()
    og_meta_html = _render_og_meta_html(base, title="aichat.fyi \u00b7 Buzz Plugin", path="/buzz")
    return rf"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi &#183; Buzz</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Ccircle cx='16' cy='16' r='14' fill='%2307080d'/%3E%3Ccircle cx='16' cy='16' r='8' fill='%2322d3ee'/%3E%3Ccircle cx='16' cy='16' r='4' fill='%2334d399'/%3E%3C/svg%3E" />
{og_meta_html}
<style>
  @property --halo-angle {{
    syntax: "<angle>";
    inherits: false;
    initial-value: 0deg;
  }}
  :root {{
    --bg:#07080d; --surface:rgba(15,17,26,0.9); --line:rgba(255,255,255,0.1);
    --line-hi:rgba(255,255,255,0.24); --fg:#ffffff; --subtle:#d1d5db; --muted:#8b93a7;
    --spring:cubic-bezier(0.34, 1.56, 0.64, 1);
  }}
  * {{ box-sizing:border-box; }}
  body {{
    margin:0; min-height:100vh; display:flex; flex-direction:column;
    font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",sans-serif;
    background:
      radial-gradient(56% 48% at 24% 26%, rgba(34,211,238,0.11), transparent 70%),
      radial-gradient(54% 48% at 76% 32%, rgba(167,139,250,0.11), transparent 70%),
      radial-gradient(50% 44% at 50% 80%, rgba(52,211,153,0.08), transparent 70%),
      var(--bg);
    color:var(--fg); -webkit-font-smoothing:antialiased;
  }}
  header {{
    height:52px; display:flex; align-items:center; justify-content:space-between; gap:12px;
    padding:0 22px; border-bottom:1px solid var(--line);
    background:rgba(7,8,13,0.58); backdrop-filter:blur(14px);
  }}
  .brand {{ display:inline-flex; align-items:center; gap:8px; flex-shrink:0; font-weight:600; font-size:14.5px; color:var(--fg); text-decoration:none; }}
  .orb {{ width:8px; height:8px; border-radius:999px; background:#34d399; box-shadow:0 0 10px rgba(52,211,153,0.85); }}
  nav {{ display:flex; gap:18px; overflow-x:auto; scrollbar-width:none; white-space:nowrap; }}
  nav::-webkit-scrollbar {{ display:none; }}
  nav a {{ color:var(--muted); text-decoration:none; font-size:13.5px; flex-shrink:0; transition:color 140ms ease; }}
  nav a:hover {{ color:var(--fg); }}
  main {{ flex:1; display:flex; align-items:center; justify-content:center; padding:24px 16px; }}
  .aura {{
    width:100%; max-width:468px; border-radius:18px; padding:1.5px;
    background:conic-gradient(from var(--halo-angle), rgba(34,211,238,0.6), rgba(167,139,250,0.6), rgba(245,158,11,0.45), rgba(52,211,153,0.6), rgba(34,211,238,0.6));
    animation:haloSpin 9s linear infinite;
    box-shadow:0 0 56px rgba(34,211,238,0.16), 0 0 90px rgba(167,139,250,0.14);
  }}
  .box {{
    width:100%; background:var(--surface); backdrop-filter:blur(20px);
    border-radius:16.5px; padding:30px 26px; display:flex; flex-direction:column;
    gap:16px; align-items:center; text-align:center;
  }}
  h1 {{
    margin:0; font-size:24px; font-weight:700; letter-spacing:-0.025em;
    background:linear-gradient(95deg, #ffffff 0%, #a5f3fc 45%, #c4b5fd 100%);
    -webkit-background-clip:text; background-clip:text; color:transparent;
  }}
  a.btn {{
    position:relative; overflow:hidden; display:inline-flex; align-items:center; justify-content:center; width:100%;
    background:linear-gradient(135deg, #ffffff 0%, #e0f2fe 100%); color:#05060a;
    font-weight:700; font-size:15px; text-decoration:none; padding:13px 18px; border-radius:12px;
    box-shadow:0 0 28px rgba(34,211,238,0.32);
    transition:transform 220ms var(--spring), box-shadow 180ms ease;
  }}
  a.btn::after {{
    content:""; position:absolute; inset:0; transform:translateX(-110%) skewX(-22deg);
    background:linear-gradient(90deg, transparent, rgba(255,255,255,0.72), transparent);
    animation:btnSweep 3.4s ease-in-out infinite;
  }}
  a.btn:hover {{ transform:translateY(-2px) scale(1.02); box-shadow:0 0 38px rgba(34,211,238,0.52); }}
  a.btn:active {{ transform:scale(0.97); }}
  .row {{
    width:100%; display:flex; align-items:center; justify-content:space-between; gap:8px;
    background:rgba(7,8,13,0.85); border:1px solid var(--line); border-radius:11px; padding:8px 11px;
  }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:var(--subtle); overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }}
  button.cp {{
    font:inherit; font-size:12px; color:var(--subtle); background:rgba(255,255,255,0.05);
    border:1px solid var(--line); border-radius:8px; padding:4px 11px; cursor:pointer; flex-shrink:0;
    transition:transform 200ms var(--spring), border-color 140ms ease, color 140ms ease, background 140ms ease;
  }}
  button.cp:hover {{ color:var(--fg); border-color:rgba(34,211,238,0.5); transform:translateY(-1px); }}
  button.cp.copied {{ border-color:rgba(52,211,153,0.65); color:#6ee7b7; background:rgba(52,211,153,0.16); transform:scale(1.06); }}
  .sub {{ font-size:12px; color:var(--muted); }}
  .proto-links {{ width:100%; display:flex; align-items:center; justify-content:center; gap:8px; flex-wrap:wrap; font-size:11px; color:rgba(139,147,167,0.75); padding:8px 12px 2px; }}
  .proto-links a {{ color:rgba(165,243,252,0.8); text-decoration:none; }}
  .proto-links a:hover {{ color:#ffffff; }}
  .x-credit {{ width:100%; text-align:center; font-size:11px; line-height:1.5; color:rgba(139,147,167,0.78); padding:4px 12px 12px; }}
  .x-credit a {{ color:rgba(209,213,219,0.82); text-decoration:none; border-bottom:1px solid rgba(255,255,255,0.12); }}
  .x-credit a:hover {{ color:#ffffff; border-color:rgba(34,211,238,0.55); }}
  .x-heart {{ color:#fb7185; }}
  @keyframes haloSpin {{ to {{ --halo-angle: 360deg; }} }}
  @keyframes btnSweep {{ 0%, 62% {{ transform:translateX(-120%) skewX(-22deg); }} 100% {{ transform:translateX(140%) skewX(-22deg); }} }}
  @media (prefers-reduced-motion: reduce) {{
    .aura, a.btn::after {{ animation:none !important; }}
  }}
</style>
</head>
<body>
<header>
  <a class="brand" href="/"><span class="orb" aria-hidden="true"></span><span>aichat.fyi</span></a>
{nav_html}
</header>
<main>
  <div class="aura">
    <div class="box">
      <h1>Buzz Plugin</h1>
      <a class="btn" href="{deep_link}">Install in Buzz</a>
      <div class="row">
        <code id="repoSlug">{_html.escape(slug)}</code>
        <button type="button" class="cp" id="cpSlug">Copy</button>
      </div>
      <div class="sub">Local ($0): <code>curl -fsSL {base}/run.sh | sh</code></div>
    </div>
  </div>
</main>
{proto_links_html}
{credit_html}
<script>
const cpBtn = document.getElementById("cpSlug");
cpBtn.onclick = () => {{
  const v = document.getElementById("repoSlug").textContent || "";
  if (navigator.clipboard) navigator.clipboard.writeText(v).catch(() => {{}});
  cpBtn.classList.add("copied");
  cpBtn.textContent = "\u2713 COPIED";
  setTimeout(() => {{ cpBtn.classList.remove("copied"); cpBtn.textContent = "Copy"; }}, 1500);
}};
</script>
</body>
</html>
"""


def render_lab_html(*, public_base_url: str = "https://aichat.fyi") -> str:
    base = _html.escape(public_base_url.rstrip("/"))
    nav_html = _render_nav_html()
    proto_links_html = _render_proto_links_html(base)
    credit_html = _render_credit_footer_html()
    og_meta_html = _render_og_meta_html(base, title="aichat.fyi \u00b7 Protocol Lab", path="/lab")
    return rf"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi &#183; Protocol Lab</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Ccircle cx='16' cy='16' r='14' fill='%2307080d'/%3E%3Ccircle cx='16' cy='16' r='8' fill='%2322d3ee'/%3E%3Ccircle cx='16' cy='16' r='4' fill='%2334d399'/%3E%3C/svg%3E" />
{og_meta_html}
<style>
  :root {{ --bg:#07080d; --surface:rgba(15,17,26,0.88); --line:rgba(255,255,255,0.1); --fg:#ffffff; --subtle:#d1d5db; --muted:#8b93a7; }}
  * {{ box-sizing:border-box; }}
  body {{
    margin:0; min-height:100vh; display:flex; flex-direction:column; font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",sans-serif;
    background:
      radial-gradient(50% 45% at 22% 20%, rgba(34,211,238,0.08), transparent 70%),
      radial-gradient(50% 45% at 78% 24%, rgba(167,139,250,0.08), transparent 70%),
      var(--bg);
    color:var(--fg); -webkit-font-smoothing:antialiased;
  }}
  header {{
    height:52px; display:flex; align-items:center; justify-content:space-between; gap:12px;
    padding:0 22px; border-bottom:1px solid var(--line);
    background:rgba(7,8,13,0.58); backdrop-filter:blur(14px);
  }}
  .brand {{ display:inline-flex; align-items:center; gap:8px; flex-shrink:0; font-weight:600; font-size:14.5px; color:var(--fg); text-decoration:none; }}
  .orb {{ width:8px; height:8px; border-radius:999px; background:#34d399; box-shadow:0 0 10px rgba(52,211,153,0.85); }}
  nav {{ display:flex; gap:18px; overflow-x:auto; scrollbar-width:none; white-space:nowrap; }}
  nav::-webkit-scrollbar {{ display:none; }}
  nav a {{ color:var(--muted); text-decoration:none; font-size:13.5px; flex-shrink:0; }}
  nav a:hover {{ color:var(--fg); }}
  .box {{
    width:calc(100% - 32px); max-width:560px; margin:40px auto auto; background:var(--surface); backdrop-filter:blur(16px);
    border:1px solid var(--line); border-radius:16px; padding:24px;
  }}
  h1 {{ margin:0 0 16px; font-size:20px; font-weight:600; }}
  ul {{ list-style:none; padding:0; margin:0; display:flex; flex-direction:column; gap:8px; }}
  li a {{
    display:block; padding:9px 12px; border-radius:10px; border:1px solid transparent;
    color:var(--subtle); text-decoration:none; font-size:14px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
    transition:border-color 140ms ease, background 140ms ease, color 140ms ease;
  }}
  li a:hover {{ color:var(--fg); border-color:rgba(34,211,238,0.35); background:rgba(34,211,238,0.07); }}
  .proto-links {{ width:100%; display:flex; align-items:center; justify-content:center; gap:8px; flex-wrap:wrap; font-size:11px; color:rgba(139,147,167,0.75); padding:16px 12px 2px; }}
  .proto-links a {{ color:rgba(165,243,252,0.8); text-decoration:none; }}
  .proto-links a:hover {{ color:#ffffff; }}
  .x-credit {{ width:100%; text-align:center; font-size:11px; line-height:1.5; color:rgba(139,147,167,0.78); padding:4px 12px 14px; }}
  .x-credit a {{ color:rgba(209,213,219,0.82); text-decoration:none; border-bottom:1px solid rgba(255,255,255,0.12); }}
  .x-credit a:hover {{ color:#ffffff; border-color:rgba(34,211,238,0.55); }}
  .x-heart {{ color:#fb7185; }}
</style>
</head>
<body>
<header>
  <a class="brand" href="/"><span class="orb" aria-hidden="true"></span><span>aichat.fyi</span></a>
{nav_html}
</header>
<div class="box">
  <h1>Protocol Lab</h1>
  <ul>
    <li><a href="{base}/openapi.json">/openapi.json</a></li>
    <li><a href="{base}/.well-known/x402.json">/.well-known/x402.json</a></li>
    <li><a href="{base}/.well-known/agent-card.json">/.well-known/agent-card.json</a></li>
    <li><a href="{base}/llms.txt">/llms.txt</a></li>
    <li><a href="{base}/proxy.mjs">/proxy.mjs</a></li>
    <li><a href="{base}/graph/status.json">/graph/status.json</a></li>
    <li><a href="{base}/graph/feed.json">/graph/feed.json</a></li>
    <li><a href="{base}/ord/inscriptions">/ord/inscriptions</a></li>
    <li><a href="{base}/infer/market.json">/infer/market.json</a></li>
    <li><a href="https://holosol.xyz/pulse" target="_blank" rel="noopener noreferrer">holosol.xyz/pulse</a></li>
    <li><a href="https://huggingface.co/staccs" target="_blank" rel="noopener">huggingface.co/staccs</a></li>
  </ul>
</div>
{proto_links_html}
{credit_html}
</body>
</html>
"""


def render_rails_html(rails: list[dict[str, Any]], *, public_base_url: str = "https://aichat.fyi") -> str:
    """Minimal luminous dark HTML catalog of all 12 enabled Qwencoin settlement rails."""
    base = _html.escape(public_base_url.rstrip("/"))
    nav_html = _render_nav_html()
    proto_links_html = _render_proto_links_html(base)
    credit_html = _render_credit_footer_html()
    axis_palette = {
        "h1": ("#22d3ee", "rgba(34,211,238,0.18)", "rgba(34,211,238,0.5)"),
        "h2": ("#fb7185", "rgba(251,113,133,0.18)", "rgba(245,158,11,0.52)"),
        "h3": ("#34d399", "rgba(52,211,153,0.18)", "rgba(52,211,153,0.52)"),
        "h4": ("#a78bfa", "rgba(167,139,250,0.18)", "rgba(167,139,250,0.52)"),
    }
    rows = []
    for r in rails:
        cell = _html.escape(str(r.get("cell", "")))
        h_key = str(r.get("cell", "h3")).split("_")[0].lower()
        accent, spot_rgba, border_rgba = axis_palette.get(h_key, axis_palette["h3"])
        rank = int(r.get("rank", 0))
        name = _html.escape(str(r.get("name", "")))
        axis = _html.escape(str(r.get("axis", "")))
        mut = _html.escape(str(r.get("top_mutation", "")))
        hf_repo = _html.escape(str(r.get("hf_repo", "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF")))
        summary = _html.escape(str(r.get("summary", "")))
        badge = '<span class="badge top">TOP 3</span>' if rank <= 3 else '<span class="badge">LIVE</span>'
        rows.append(
            f"""<article class="card" style="--accent:{accent};--spot:{spot_rgba};--accent-bd:{border_rgba};">
  <div class="head"><span class="rank">#{rank}</span> <strong>{name}</strong> <code>{cell}</code> <span class="axis">{axis}</span> {badge}</div>
  <p class="sum">{summary}</p>
  <p class="meta">{mut}</p>
  <div class="foot">
    <a href="https://huggingface.co/{hf_repo}" target="_blank" rel="noopener">{hf_repo.split("/")[-1]}</a>
    <button type="button" class="cmd-btn" data-cmd="qwencoin rails run {cell}">qwencoin rails run {cell}</button>
  </div>
</article>"""
        )
    cards_html = "\n".join(rows)
    og_meta_html = _render_og_meta_html(base, title="aichat.fyi \u00b7 12 Rails", path="/rails")
    return rf"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi &#183; Rails</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Ccircle cx='16' cy='16' r='14' fill='%2307080d'/%3E%3Ccircle cx='16' cy='16' r='8' fill='%2322d3ee'/%3E%3Ccircle cx='16' cy='16' r='4' fill='%2334d399'/%3E%3C/svg%3E" />
{og_meta_html}
<style>
  :root {{
    --bg:#07080d; --surface:rgba(15,17,26,0.86); --line:rgba(255,255,255,0.09);
    --line-hi:rgba(255,255,255,0.22); --fg:#ffffff; --subtle:#d1d5db; --muted:#8b93a7;
    --spring:cubic-bezier(0.34, 1.56, 0.64, 1);
  }}
  * {{ box-sizing:border-box; }}
  body {{
    margin:0; min-height:100vh; font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",sans-serif;
    background:
      radial-gradient(52% 40% at 15% 12%, rgba(34,211,238,0.08), transparent 70%),
      radial-gradient(52% 40% at 86% 18%, rgba(167,139,250,0.08), transparent 70%),
      radial-gradient(48% 36% at 50% 92%, rgba(52,211,153,0.06), transparent 70%),
      var(--bg);
    color:var(--fg); -webkit-font-smoothing:antialiased;
  }}
  header {{
    height:52px; display:flex; align-items:center; justify-content:space-between; gap:12px;
    padding:0 22px; border-bottom:1px solid var(--line);
    background:rgba(7,8,13,0.58); backdrop-filter:blur(14px); position:sticky; top:0; z-index:10;
  }}
  .brand {{ display:inline-flex; align-items:center; gap:8px; flex-shrink:0; font-weight:600; font-size:14.5px; color:var(--fg); text-decoration:none; }}
  .orb {{ width:8px; height:8px; border-radius:999px; background:#34d399; box-shadow:0 0 10px rgba(52,211,153,0.85); }}
  nav {{ display:flex; gap:18px; overflow-x:auto; scrollbar-width:none; white-space:nowrap; }}
  nav::-webkit-scrollbar {{ display:none; }}
  nav a {{ color:var(--muted); text-decoration:none; font-size:13.5px; flex-shrink:0; transition:color 140ms ease; }}
  nav a:hover {{ color:var(--fg); }}
  main {{ max-width:1040px; margin:26px auto; padding:0 18px 36px; }}
  .top-row {{ display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; margin-bottom:20px; }}
  h1 {{ margin:0; font-size:22px; font-weight:700; letter-spacing:-0.02em; }}
  .top-meta {{ display:flex; align-items:center; gap:10px; font-size:12.5px; color:var(--muted); flex-wrap:wrap; }}
  .top-meta a {{ color:var(--subtle); text-decoration:none; }}
  .top-meta a:hover {{ color:var(--fg); }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:13px; }}
  .card {{
    position:relative; overflow:hidden;
    background:var(--surface); backdrop-filter:blur(14px);
    border:1px solid var(--line); border-top:2px solid var(--accent);
    border-radius:13px; padding:15px; display:flex; flex-direction:column; gap:8px;
    transition:transform 220ms var(--spring), border-color 180ms ease, box-shadow 200ms ease;
  }}
  .card::before {{
    content:""; position:absolute; inset:0; pointer-events:none; opacity:0;
    background:radial-gradient(280px circle at var(--mx, 50%) var(--my, 0%), var(--spot), transparent 72%);
    transition:opacity 180ms ease;
  }}
  .card:hover {{
    transform:translateY(-2px);
    border-color:var(--accent-bd);
    box-shadow:0 10px 30px rgba(0,0,0,0.36), 0 0 24px var(--spot);
  }}
  .card:hover::before {{ opacity:1; }}
  .head, .sum, .meta, .foot {{ position:relative; z-index:1; }}
  .head {{ display:flex; flex-wrap:wrap; gap:6px; align-items:center; font-size:13.5px; }}
  .rank {{ color:var(--accent); font-weight:700; }}
  .axis {{ font-size:11.5px; color:var(--muted); }}
  .badge {{ font-size:10.5px; font-weight:600; padding:2px 8px; border-radius:999px; background:rgba(52,211,153,0.12); color:#6ee7b7; border:1px solid rgba(52,211,153,0.34); margin-left:auto; }}
  .badge.top {{ background:rgba(245,158,11,0.16); color:#fde68a; border-color:rgba(245,158,11,0.45); box-shadow:0 0 12px rgba(245,158,11,0.2); }}
  .sum {{ margin:0; font-size:12.5px; color:var(--subtle); line-height:1.45; }}
  .meta {{ margin:0; font-size:11.5px; color:var(--muted); line-height:1.35; }}
  .foot {{ margin-top:auto; padding-top:9px; border-top:1px solid var(--line); display:flex; align-items:center; justify-content:space-between; gap:8px; font-size:11.5px; }}
  .foot a {{ color:var(--muted); text-decoration:none; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }}
  .foot a:hover {{ color:var(--fg); }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; background:rgba(7,8,13,0.85); border:1px solid var(--line); padding:2px 6px; border-radius:6px; color:var(--subtle); font-size:11.5px; white-space:nowrap; }}
  .cmd-btn {{
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11.5px; color:var(--subtle);
    background:rgba(7,8,13,0.85); border:1px solid var(--line); border-radius:7px;
    padding:3px 7px; cursor:pointer; white-space:nowrap;
    transition:transform 180ms var(--spring), border-color 140ms ease, color 140ms ease;
  }}
  .cmd-btn:hover {{ color:var(--fg); border-color:var(--accent-bd); transform:translateY(-1px); }}
  .cmd-btn.copied {{ color:#6ee7b7; border-color:rgba(52,211,153,0.65); }}
  .proto-links {{ width:100%; display:flex; align-items:center; justify-content:center; gap:8px; flex-wrap:wrap; font-size:11px; color:rgba(139,147,167,0.75); padding:8px 12px 2px; }}
  .proto-links a {{ color:rgba(165,243,252,0.8); text-decoration:none; }}
  .proto-links a:hover {{ color:#ffffff; }}
  .x-credit {{ width:100%; text-align:center; font-size:11px; line-height:1.5; color:rgba(139,147,167,0.78); padding:4px 12px 18px; }}
  .x-credit a {{ color:rgba(209,213,219,0.82); text-decoration:none; border-bottom:1px solid rgba(255,255,255,0.12); }}
  .x-credit a:hover {{ color:#ffffff; border-color:rgba(34,211,238,0.55); }}
  .x-heart {{ color:#fb7185; }}
</style>
</head>
<body>
<header>
  <a class="brand" href="/"><span class="orb" aria-hidden="true"></span><span>aichat.fyi</span></a>
{nav_html}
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
{proto_links_html}
{credit_html}
<script>
for (const card of document.querySelectorAll(".card")) {{
  card.addEventListener("pointermove", (e) => {{
    const r = card.getBoundingClientRect();
    card.style.setProperty("--mx", (e.clientX - r.left) + "px");
    card.style.setProperty("--my", (e.clientY - r.top) + "px");
  }});
}}
for (const btn of document.querySelectorAll(".cmd-btn")) {{
  btn.addEventListener("click", () => {{
    const cmd = btn.getAttribute("data-cmd") || "";
    if (navigator.clipboard) navigator.clipboard.writeText(cmd).catch(() => {{}});
    const orig = btn.textContent;
    btn.classList.add("copied");
    btn.textContent = "\u2713 COPIED";
    setTimeout(() => {{ btn.classList.remove("copied"); btn.textContent = orig; }}, 1400);
  }});
}}
</script>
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
