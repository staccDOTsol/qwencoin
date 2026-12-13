"""Minimal kinetic instant chat (/), 1-click Buzz install (/buzz), 12 rails (/rails), and /lab HTML surfaces."""
from __future__ import annotations

import html as _html
import json
import os
import re as _re
import urllib.parse as _urlparse
from typing import Any


DEFAULT_HYPE_URL = "https://noflowers.fyi"
DEFAULT_HYPE_LABEL = "No Flowers"
DEFAULT_HYPE_CA = "0xF761f24d99Df4717DE6ba8d5543b39440a6B726b"
DEFAULT_HYPE_MARKET_URL = "https://montramarkets.xyz/token/0xf761f24d99df4717de6ba8d5543b39440a6b726b"


def resolve_hype_link(
    hype_url: str | None = None,
    hype_label: str | None = None,
) -> tuple[str, str] | None:
    """Resolve bidirectional Elysium/HYPE pitch link (`AICHAT_HYPE_URL` + `AICHAT_HYPE_LABEL`).

    Defaults to No Flowers (`https://noflowers.fyi`). Set `AICHAT_HYPE_URL=""` or `"off"` to disable.
    Strictly requires `https://` with a valid host and zero control/HTML/whitespace chars.
    Returns `(url, label)` or `None` when disabled or invalid.
    """
    if hype_url is None:
        raw_u = os.environ["AICHAT_HYPE_URL"] if "AICHAT_HYPE_URL" in os.environ else DEFAULT_HYPE_URL
    else:
        raw_u = hype_url
    u = str(raw_u or "").strip()
    if not u or u.lower() in ("off", "none", "0") or _re.search(r'[\x00-\x1f\x7f\s<>"\']', u):
        return None
    try:
        parsed = _urlparse.urlsplit(u)
    except ValueError:
        return None
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        return None
    if hype_label is None:
        raw_l = os.environ.get("AICHAT_HYPE_LABEL", "")
    else:
        raw_l = hype_label
    lbl = str(raw_l or "").replace("\u2014", "-").replace("\u2013", "-").strip()[:24] or DEFAULT_HYPE_LABEL
    return u, lbl


def _hype_nav_html(hype_url: str | None = None, hype_label: str | None = None) -> str:
    pair = resolve_hype_link(hype_url, hype_label)
    if pair is None:
        return ""
    u, lbl = pair
    return f'\n    <a href="{_html.escape(u, quote=True)}" target="_blank" rel="noopener noreferrer">{_html.escape(lbl)}</a>'

CREDITS_CSS = (
    "  .x-credit { width:100%; text-align:center; font-size:11px; line-height:1.5; "
    "color:rgba(139,147,167,0.78); padding:4px 12px 2px; position:relative; z-index:2; }\n"
    "  .x-credit a { color:rgba(209,213,219,0.82); text-decoration:none; border-bottom:1px solid rgba(255,255,255,0.12); transition:color 140ms ease, border-color 140ms ease; }\n"
    "  .x-credit a:hover { color:#ffffff; border-color:rgba(34,211,238,0.55); }\n"
    "  .x-heart { color:#fb7185; text-shadow:0 0 8px rgba(251,113,133,0.45); }"
)

CREDITS_HTML = (
    '<footer class="x-credit">Made with <span class="x-heart" title="love">&#9829;</span> by '
    '<a href="https://x.com/staccoverflow" target="_blank" rel="noopener noreferrer">x.com/staccoverflow</a>. '
    'Inspired by the <a href="https://stateofintent.github.io/epistemic-happ/" target="_blank" rel="noopener noreferrer">Epistemic Resonance hApp</a> '
    '(<a href="https://github.com/StateofIntent/epistemic-happ" target="_blank" rel="noopener noreferrer">code</a>, '
    '<a href="https://stateofintent.github.io/epistemic-happ/" target="_blank" rel="noopener noreferrer">app</a>, '
    '<a href="https://stateofintent.github.io/specification-map/" target="_blank" rel="noopener noreferrer">biology</a>) and by '
    '<a href="https://ipipublishing.org/index.php/ipil/article/view/177" target="_blank" rel="noopener noreferrer">Bryce Weiner\'s holography papers</a>. '
    'Powered by <a href="https://bitcoin.org/" target="_blank" rel="noopener noreferrer">Bitcoin</a>.</footer>'
)


def render_home_html(
    models: list[dict[str, Any]],
    *,
    public_base_url: str = "https://aichat.fyi",
    hype_url: str | None = None,
    hype_label: str | None = None,
) -> str:
    models_json = json.dumps(models, ensure_ascii=False)
    base = _html.escape(public_base_url.rstrip("/"))
    run_cmd = f"curl -fsSL {base}/run.sh | sh"
    hype_nav = _hype_nav_html(hype_url, hype_label)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi</title>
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
    --cyan:#22d3ee; --violet:#a78bfa; --amber:#f59e0b; --emerald:#34d399;
    --spring:cubic-bezier(0.34, 1.56, 0.64, 1);
  }}
  * {{ box-sizing:border-box; }}
  html, body {{
    height:100%; margin:0; background:var(--bg); color:var(--fg);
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
    height:52px; flex-shrink:0; display:flex; align-items:center; justify-content:space-between;
    padding:0 22px; border-bottom:1px solid var(--line);
    background:rgba(7,8,13,0.58); backdrop-filter:blur(14px);
  }}
  .brand {{
    display:inline-flex; align-items:center; gap:8px;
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
  nav {{ display:flex; align-items:center; gap:20px; }}
  nav a {{ color:var(--muted); text-decoration:none; font-size:13.5px; transition:color 140ms ease, text-shadow 140ms ease; }}
  nav a:hover {{ color:var(--fg); text-shadow:0 0 14px rgba(34,211,238,0.45); }}

  main {{
    flex:1; min-height:0; display:flex; flex-direction:column; align-items:center;
    width:100%; max-width:756px; margin:0 auto; padding:0 18px 20px;
  }}
  #chat {{
    flex:1; width:100%; min-height:0; overflow-y:auto; padding:28px 4px 16px;
    display:flex; flex-direction:column;
  }}
  #chat.is-empty {{ justify-content:center; align-items:center; }}

  .hero-mark {{
    display:flex; flex-direction:column; align-items:center; gap:14px; user-select:none;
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
    align-self:flex-end; max-width:82%;
    background:linear-gradient(180deg, rgba(36,40,56,0.92), rgba(24,27,39,0.92));
    color:var(--fg); padding:10px 16px; border-radius:18px;
    border:1px solid rgba(255,255,255,0.12);
    box-shadow:0 6px 24px rgba(0,0,0,0.28);
  }}
  .msg.user .msg-body {{ white-space:pre-wrap; }}
  .msg.assistant {{
    align-self:flex-start; width:100%; color:#f3f4f6;
    padding:4px 2px; border-radius:12px; transition:background 420ms ease;
  }}
  .msg.assistant.just-done {{
    animation:doneFlash 720ms ease-out;
  }}
  .msg-body {{ white-space:normal; }}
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
  @media (max-width: 600px) {{
    header {{ padding:0 14px; }}
    nav {{ gap:13px; }}
    main {{ padding:0 12px 14px; }}
    .msg {{ font-size:14.5px; }}
    .md-pre {{ font-size:12px; padding:10px 11px; }}
  }}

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
  .footer-cta button.copied, .copy-btn.copied {{
    border-color:rgba(52,211,153,0.65); color:#6ee7b7; background:rgba(52,211,153,0.14);
    transform:scale(1.06);
  }}

  .dock {{ width:100%; flex-shrink:0; display:flex; flex-direction:column; gap:10px; padding-top:4px; }}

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
    padding:6px 13px; cursor:pointer; display:inline-flex; align-items:center; gap:7px;
    transition:transform 220ms var(--spring), border-color 160ms ease, color 160ms ease, box-shadow 180ms ease;
  }}
  .spark-chip:hover {{
    transform:translateY(-2px) scale(1.03); color:var(--fg);
    border-color:rgba(34,211,238,0.48);
    box-shadow:0 6px 20px rgba(34,211,238,0.16);
  }}
  .spark-chip:active {{ transform:scale(0.95); }}
  .spark-dot {{ width:6px; height:6px; border-radius:999px; flex-shrink:0; }}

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
    border-radius:18.5px; padding:13px 15px 10px;
    display:flex; flex-direction:column; gap:9px;
  }}
  textarea#prompt {{
    width:100%; border:none; outline:none; resize:none; background:transparent;
    color:var(--fg); font:inherit; font-size:15.5px; line-height:1.5;
    min-height:24px; max-height:180px; padding:0;
  }}
  textarea#prompt::placeholder {{ color:var(--muted); }}
  .composer-foot {{ display:flex; align-items:center; justify-content:space-between; gap:10px; }}
  .foot-left {{ display:flex; align-items:center; gap:8px; position:relative; min-width:0; }}
  .auto-pill {{
    height:26px; padding:0 10px; border-radius:999px; border:1px solid var(--line);
    background:rgba(255,255,255,0.03); color:var(--muted); font:inherit; font-size:12px;
    cursor:pointer; display:inline-flex; align-items:center; gap:5px;
    transition:color 140ms ease, border-color 140ms ease;
  }}
  .auto-pill:hover {{ color:var(--fg); border-color:var(--line-hi); }}
  .model-pop {{
    position:absolute; bottom:34px; left:0; z-index:20;
    background:rgba(16,18,28,0.96); backdrop-filter:blur(16px);
    border:1px solid var(--line-hi); border-radius:12px;
    padding:8px; box-shadow:0 16px 40px rgba(0,0,0,0.58); display:none;
  }}
  .model-pop.open {{ display:block; }}
  select#model {{
    font:inherit; font-size:12.5px; color:var(--fg); background:#090b12;
    border:1px solid var(--line); border-radius:8px; padding:6px 8px; max-width:340px;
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

  .local-strip {{
    width:100%; display:flex; align-items:center; justify-content:center; gap:8px; flex-wrap:wrap;
    padding:7px 12px 2px; border-top:1px solid var(--line); font-size:12.5px; color:var(--muted);
  }}
  .local-strip code {{
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px;
    color:var(--subtle); background:rgba(16,18,28,0.78); border:1px solid var(--line);
    padding:3px 9px; border-radius:8px;
  }}
  .copy-btn {{
    font:inherit; font-size:12px; color:var(--subtle); background:rgba(18,20,30,0.82);
    border:1px solid var(--line); border-radius:8px; padding:3px 10px; cursor:pointer;
    transition:transform 200ms var(--spring), color 140ms ease, border-color 140ms ease, background 140ms ease;
  }}
  .copy-btn:hover {{ color:var(--fg); border-color:rgba(34,211,238,0.45); transform:translateY(-1px); }}
  .copy-btn:active {{ transform:scale(0.94); }}

  @keyframes haloSpin {{ to {{ --halo-angle: 360deg; }} }}
  @keyframes shimmerText {{ 0% {{ background-position: 0% 50%; }} 100% {{ background-position: 240% 50%; }} }}
  @keyframes orbPulse {{ 0%, 100% {{ transform:scale(1); opacity:0.92; }} 50% {{ transform:scale(1.18); opacity:1; }} }}
  @keyframes orbFast {{ 0%, 100% {{ transform:scale(0.92); opacity:0.8; }} 50% {{ transform:scale(1.28); opacity:1; }} }}
  @keyframes caretBlink {{ 0%, 49% {{ opacity:1; }} 50%, 100% {{ opacity:0.15; }} }}
  @keyframes msgIn {{ from {{ opacity:0; transform:translateY(8px) scale(0.985); }} to {{ opacity:1; transform:translateY(0) scale(1); }} }}
  @keyframes doneFlash {{
    0% {{ background:rgba(52,211,153,0.14); }}
    100% {{ background:transparent; }}
  }}
  @media (prefers-reduced-motion: reduce) {{
    .composer-aura, .empty-mark, .orb, .hero-orb-core, .msg {{ animation:none !important; }}
  }}
{CREDITS_CSS}
</style>
</head>
<body>
<div class="bg-aurora"></div>
<canvas id="fx"></canvas>
<header>
  <a class="brand" href="/"><span class="orb" aria-hidden="true"></span><span>aichat.fyi</span></a>
  <nav>
    <a href="https://huggingface.co/staccs" target="_blank" rel="noopener">Models</a>
    <a href="/buzz">Buzz</a>
    <a href="/rails">Rails</a>
    <a href="/lab">Lab</a>{hype_nav}
  </nav>
</header>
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
    <div class="composer-aura" id="composerAura">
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
    </div>
    <div class="local-strip">
      <span>Run locally ($0):</span>
      <code id="runShCmd">{run_cmd}</code>
      <button type="button" class="copy-btn" id="copyRunSh">Copy</button>
    </div>
    {CREDITS_HTML}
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
const sparksEl = document.getElementById("sparks");
const auraEl = document.getElementById("composerAura");
const promptEl = document.getElementById("prompt");
const statusEl = document.getElementById("status");
const sendBtn = document.getElementById("send");
const copyRunBtn = document.getElementById("copyRunSh");
const historyMsgs = [];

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

    // Subtle constellation mesh filaments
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

    // Expanding shockwave rings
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

    // Radiant spark particles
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

const preferredModel =
  (MODELS.slice().reverse().find(m => Number(m.live_workers || 0) > 0) ||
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
  toggleBtn.textContent = `${{shortName(sel.value)}} \\u25be`;
  pop.classList.remove("open");
  toggleBtn.setAttribute("aria-expanded", "false");
}};
document.addEventListener("click", (e) => {{
  if (!pop.contains(e.target) && e.target !== toggleBtn) {{
    pop.classList.remove("open");
    toggleBtn.setAttribute("aria-expanded", "false");
  }}
}});

function flashCopied(btn, origLabel) {{
  const r = btn.getBoundingClientRect();
  fx.sparkle(r.left + r.width / 2, r.top + r.height / 2, "#34d399");
  btn.classList.add("copied");
  btn.textContent = "\u2713 Copied";
  setTimeout(() => {{
    btn.classList.remove("copied");
    btn.textContent = origLabel;
  }}, 1500);
}}

copyRunBtn.onclick = () => {{
  const cmd = document.getElementById("runShCmd").textContent || "";
  if (navigator.clipboard) navigator.clipboard.writeText(cmd).catch(() => {{}});
  flashCopied(copyRunBtn, "Copy");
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

for (const chip of document.querySelectorAll(".spark-chip")) {{
  chip.addEventListener("click", () => {{
    const p = chip.getAttribute("data-prompt") || "";
    if (!p) return;
    const r = chip.getBoundingClientRect();
    fx.shock(r.left + r.width / 2, r.top + r.height / 2, "#a78bfa");
    promptEl.value = p;
    sendBtn.click();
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
  if (!u || /[\\u0000-\\u001f\\s]/.test(u)) return "";
  if (/^https?:\\/\\//i.test(u)) return u;
  if (u.startsWith("/") && !u.startsWith("//")) return u;
  return "";
}}

function appendInlineMarkdown(parent, text) {{
  const s = String(text || "");
  const tokenRe = /(`+)([^`\\n]+?)\\1|\\[([^\\]]+)\\]\\(([^)\\s]+)\\)|\\*\\*([^*\\n]+)\\*\\*|__([^_\\n]+)__|\\*([^*\\n]+)\\*|_([^_\\n]+)_/g;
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
        if (/^https?:\\/\\//i.test(safe)) {{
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
  const src = String(rawText || "").replace(/\\r\\n?/g, "\\n");
  if (!src) return;
  const root = document.createElement("div");
  root.className = "md-root";
  const lines = src.split("\\n");
  let i = 0;
  const FENCE_RE = /^\\s*```([^`\\n]*)$/;
  const HEADING_RE = /^\\s*(#{{1,4}})\\s+(\\S.*)$/;
  const HR_RE = /^\\s*(?:---+|\\*\\*\\*+|___+)\\s*$/;
  const QUOTE_RE = /^\\s*>\\s?/;
  const UL_RE = /^\\s*[-*+]\\s+/;
  const OL_RE = /^\\s*\\d+\\.\\s+/;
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
      const lang = (fence[1] || "").trim().split(/\\s+/)[0].slice(0, 24);
      const codeLines = [];
      i++;
      while (i < lines.length && !/^\\s*```\\s*$/.test(lines[i])) {{
        codeLines.push(lines[i]);
        i++;
      }}
      if (i < lines.length && /^\\s*```\\s*$/.test(lines[i])) i++;
      const codeText = codeLines.join("\\n");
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
        if (navigator.clipboard) navigator.clipboard.writeText(codeText).catch(() => {{}});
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
      const hText = hMatch[2].replace(/\\s+#+\\s*$/, "").trim() || hMatch[2].trim();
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

function addMsg(role, text) {{
  if (chat.classList.contains("is-empty")) {{
    chat.classList.remove("is-empty");
    if (emptyMark) emptyMark.style.display = "none";
    if (sparksEl) sparksEl.classList.add("hidden");
  }}
  const div = document.createElement("div");
  div.className = "msg " + role;
  const body = document.createElement("div");
  body.className = "msg-body";
  if (role === "assistant") renderMarkdownInto(body, text);
  else body.textContent = text;
  div.appendChild(body);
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
  if (!text) return;
  const br = sendBtn.getBoundingClientRect();
  fx.shock(br.left + br.width / 2, br.top + br.height / 2, "#22d3ee");

  promptEl.value = "";
  promptEl.style.height = "24px";
  addMsg("user", text);
  historyMsgs.push({{ role: "user", content: text }});
  const model = sel.value || preferredModel;
  sendBtn.disabled = true;
  setActiveVisual("pow");
  statusEl.textContent = "Working...";
  try {{
    const chResp = await (await fetch("/v1/pow-challenge")).json();
    const pow = await solvePow(chResp.challenge, chResp.bits);
    setActiveVisual("stream");
    statusEl.textContent = "Streaming...";
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${{proto}}//${{location.host}}/v1/stream`);
    const aMsg = addMsg("assistant", "");
    aMsg.div.classList.add("is-streaming");
    let acc = "";
    ws.onopen = () => ws.send(JSON.stringify({{ type: "chat", model, messages: historyMsgs, stream: true, pow }}));
    ws.onmessage = (ev) => {{
      const d = JSON.parse(ev.data);
      if (d.type === "delta") {{
        acc += d.content || "";
        renderMarkdownInto(aMsg.body, acc);
        fx.tokenPulse();
        chat.scrollTop = chat.scrollHeight;
      }} else if (d.type === "done") {{
        renderMarkdownInto(aMsg.body, acc);
        aMsg.div.classList.remove("is-streaming");
        aMsg.div.classList.add("just-done");
        setActiveVisual("idle");
        fx.sparkle(window.innerWidth * 0.5, window.innerHeight * 0.45, "#34d399");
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
          flashCopied(cpBtn, "Copy uvx");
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
        aMsg.div.classList.remove("is-streaming");
        setActiveVisual("idle");
        const amt = d.amount_sats || (d.invoice && d.invoice.amount_sats) || 25;
        const bolt11 = d.bolt11 || (d.invoice && d.invoice.bolt11) || "";
        aMsg.body.textContent = `${{amt}} sats (${{bolt11}}) or run locally: ${{d.local_cmd || "uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run"}}`;
        statusEl.textContent = "Payment required";
        sendBtn.disabled = false;
        ws.close();
      }} else if (d.type === "error") {{
        aMsg.div.classList.remove("is-streaming");
        setActiveVisual("idle");
        aMsg.body.textContent = "Error: " + (d.error || d.message || "stream error");
        statusEl.textContent = "Error";
        sendBtn.disabled = false;
        ws.close();
      }}
    }};
    ws.onerror = () => {{
      aMsg.div.classList.remove("is-streaming");
      setActiveVisual("idle");
      statusEl.textContent = "Error";
      sendBtn.disabled = false;
    }};
  }} catch (err) {{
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
    hype_url: str | None = None,
    hype_label: str | None = None,
) -> str:
    deep_link = f"buzz://plugin-install?repository={repo_url}&ref=main"
    slug = repo_url.replace("https://github.com/", "").strip("/")
    base = _html.escape(public_base_url.rstrip("/"))
    hype_nav = _hype_nav_html(hype_url, hype_label)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi · Buzz</title>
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
    height:52px; display:flex; align-items:center; justify-content:space-between;
    padding:0 22px; border-bottom:1px solid var(--line);
    background:rgba(7,8,13,0.58); backdrop-filter:blur(14px);
  }}
  .brand {{ display:inline-flex; align-items:center; gap:8px; font-weight:600; font-size:14.5px; color:var(--fg); text-decoration:none; }}
  .orb {{ width:8px; height:8px; border-radius:999px; background:#34d399; box-shadow:0 0 10px rgba(52,211,153,0.85); }}
  nav {{ display:flex; gap:20px; }}
  nav a {{ color:var(--muted); text-decoration:none; font-size:13.5px; transition:color 140ms ease; }}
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
  @keyframes haloSpin {{ to {{ --halo-angle: 360deg; }} }}
  @keyframes btnSweep {{ 0%, 62% {{ transform:translateX(-120%) skewX(-22deg); }} 100% {{ transform:translateX(140%) skewX(-22deg); }} }}
  @media (prefers-reduced-motion: reduce) {{
    .aura, a.btn::after {{ animation:none !important; }}
  }}
{CREDITS_CSS}
</style>
</head>
<body>
<header>
  <a class="brand" href="/"><span class="orb" aria-hidden="true"></span><span>aichat.fyi</span></a>
  <nav>
    <a href="https://huggingface.co/staccs" target="_blank" rel="noopener">Models</a>
    <a href="/buzz">Buzz</a>
    <a href="/rails">Rails</a>
    <a href="/lab">Lab</a>{hype_nav}
  </nav>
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
{CREDITS_HTML}
<script>
const cpBtn = document.getElementById("cpSlug");
cpBtn.onclick = () => {{
  const v = document.getElementById("repoSlug").textContent || "";
  if (navigator.clipboard) navigator.clipboard.writeText(v).catch(() => {{}});
  cpBtn.classList.add("copied");
  cpBtn.textContent = "\u2713 Copied";
  setTimeout(() => {{ cpBtn.classList.remove("copied"); cpBtn.textContent = "Copy"; }}, 1500);
}};
</script>
</body>
</html>
"""


def render_lab_html(
    *,
    public_base_url: str = "https://aichat.fyi",
    hype_url: str | None = None,
    hype_label: str | None = None,
) -> str:
    base = _html.escape(public_base_url.rstrip("/"))
    hype_nav = _hype_nav_html(hype_url, hype_label)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi · Protocol Lab</title>
<style>
  :root {{ --bg:#07080d; --surface:rgba(15,17,26,0.88); --line:rgba(255,255,255,0.1); --fg:#ffffff; --subtle:#d1d5db; --muted:#8b93a7; }}
  * {{ box-sizing:border-box; }}
  body {{
    margin:0; min-height:100vh; font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",sans-serif;
    background:
      radial-gradient(50% 45% at 22% 20%, rgba(34,211,238,0.08), transparent 70%),
      radial-gradient(50% 45% at 78% 24%, rgba(167,139,250,0.08), transparent 70%),
      var(--bg);
    color:var(--fg); -webkit-font-smoothing:antialiased;
  }}
  header {{
    height:52px; display:flex; align-items:center; justify-content:space-between;
    padding:0 22px; border-bottom:1px solid var(--line);
    background:rgba(7,8,13,0.58); backdrop-filter:blur(14px);
  }}
  .brand {{ display:inline-flex; align-items:center; gap:8px; font-weight:600; font-size:14.5px; color:var(--fg); text-decoration:none; }}
  .orb {{ width:8px; height:8px; border-radius:999px; background:#34d399; box-shadow:0 0 10px rgba(52,211,153,0.85); }}
  nav {{ display:flex; gap:20px; }}
  nav a {{ color:var(--muted); text-decoration:none; font-size:13.5px; }}
  nav a:hover {{ color:var(--fg); }}
  .box {{
    max-width:560px; margin:48px auto; background:var(--surface); backdrop-filter:blur(16px);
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
{CREDITS_CSS}
</style>
</head>
<body>
<header>
  <a class="brand" href="/"><span class="orb" aria-hidden="true"></span><span>aichat.fyi</span></a>
  <nav>
    <a href="https://huggingface.co/staccs" target="_blank" rel="noopener">Models</a>
    <a href="/buzz">Buzz</a>
    <a href="/rails">Rails</a>
    <a href="/lab">Lab</a>{hype_nav}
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
{CREDITS_HTML}
</body>
</html>
"""


def render_rails_html(
    rails: list[dict[str, Any]],
    *,
    public_base_url: str = "https://aichat.fyi",
    hype_url: str | None = None,
    hype_label: str | None = None,
) -> str:
    """Minimal luminous dark HTML catalog of all 12 enabled Qwencoin settlement rails."""
    base = _html.escape(public_base_url.rstrip("/"))
    hype_nav = _hype_nav_html(hype_url, hype_label)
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
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi · Rails</title>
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
    height:52px; display:flex; align-items:center; justify-content:space-between;
    padding:0 22px; border-bottom:1px solid var(--line);
    background:rgba(7,8,13,0.58); backdrop-filter:blur(14px); position:sticky; top:0; z-index:10;
  }}
  .brand {{ display:inline-flex; align-items:center; gap:8px; font-weight:600; font-size:14.5px; color:var(--fg); text-decoration:none; }}
  .orb {{ width:8px; height:8px; border-radius:999px; background:#34d399; box-shadow:0 0 10px rgba(52,211,153,0.85); }}
  nav {{ display:flex; gap:20px; }}
  nav a {{ color:var(--muted); text-decoration:none; font-size:13.5px; transition:color 140ms ease; }}
  nav a:hover {{ color:var(--fg); }}
  main {{ max-width:1040px; margin:26px auto; padding:0 18px 52px; }}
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
{CREDITS_CSS}
</style>
</head>
<body>
<header>
  <a class="brand" href="/"><span class="orb" aria-hidden="true"></span><span>aichat.fyi</span></a>
  <nav>
    <a href="https://huggingface.co/staccs" target="_blank" rel="noopener">Models</a>
    <a href="/buzz">Buzz</a>
    <a href="/rails">Rails</a>
    <a href="/lab">Lab</a>{hype_nav}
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
{CREDITS_HTML}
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
    btn.textContent = "\u2713 Copied";
    setTimeout(() => {{ btn.classList.remove("copied"); btn.textContent = orig; }}, 1400);
  }});
}}
</script>
</body>
</html>
"""


def render_run_sh() -> str:
    """Serve canonical POSIX run.sh v2 directly from inside tools/hosted_gateway (survives tools/*-only syncs)."""
    return """#!/usr/bin/env sh
# Cross-platform POSIX bootstrapper v2 for Qwencoin local runner, zero-redownload bridge,
# GGUF circuit proxy, seed resilience auditor, and preflight Node Doctor.
#
# Usage:
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- --join
#   curl -fsSL https://aichat.fyi/run.sh | sh
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- --reuse-local-gguf
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- --doctor
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- --join-worker
#   curl -fsSL https://aichat.fyi/run.sh | sh -s -- verify staccs/Qwen4-35B-A3B-Uncensored-GGUF-Qwencoin
set -eu

QWENCOIN_GIT_URL="${QWENCOIN_GIT_URL:-git+https://github.com/staccDOTsol/qwencoin}"
QWENCOIN_TAR_URL="${QWENCOIN_TAR_URL:-https://github.com/staccDOTsol/qwencoin/archive/refs/heads/main.tar.gz}"

say() {
  printf "[qwencoin] %s\\n" "$*"
}

resolve_pkg() {
  if [ -n "${QWENCOIN_PKG:-}" ]; then
    printf "%s" "${QWENCOIN_PKG}"
    return 0
  fi
  if command -v git >/dev/null 2>&1; then
    printf "%s" "${QWENCOIN_GIT_URL}"
  else
    printf "%s" "${QWENCOIN_TAR_URL}"
  fi
}

install_uv_if_missing() {
  if command -v uvx >/dev/null 2>&1; then
    return 0
  fi
  if command -v curl >/dev/null 2>&1; then
    say "Installing uv bootstrapper (https://astral.sh/uv/install.sh)..."
    curl -LsSf https://astral.sh/uv/install.sh | sh
  elif command -v wget >/dev/null 2>&1; then
    say "Installing uv bootstrapper via wget (https://astral.sh/uv/install.sh)..."
    wget -qO- https://astral.sh/uv/install.sh | sh
  else
    say "ERROR: install uv (https://docs.astral.sh/uv/) or Python 3.10+ first."
    return 1
  fi
  PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"
  export PATH
  command -v uvx >/dev/null 2>&1
}

exec_qwencoin() {
  _pkg="$(resolve_pkg)"
  if command -v uvx >/dev/null 2>&1; then
    say "Launching via uvx (${_pkg})..."
    case "${_pkg}" in
      git+*|https://*|http://*|/*|./*)
        exec uvx --from "${_pkg}" qwencoin "$@"
        ;;
      *)
        exec uvx "${_pkg}" "$@"
        ;;
    esac
  fi

  if command -v python3 >/dev/null 2>&1; then
    if python3 -c "import qwencoin_runner" >/dev/null 2>&1; then
      say "Launching local python3 -m qwencoin_runner.cli..."
      exec python3 -m qwencoin_runner.cli "$@"
    fi
  fi

  if install_uv_if_missing; then
    case "${_pkg}" in
      git+*|https://*|http://*|/*|./*)
        exec uvx --from "${_pkg}" qwencoin "$@"
        ;;
      *)
        exec uvx "${_pkg}" "$@"
        ;;
    esac
  fi

  say "ERROR: uvx not found on PATH after install. Open a new shell and run: uvx --from ${_pkg} qwencoin $*"
  exit 1
}

FIRST_ARG="${1:-}"
case "${FIRST_ARG}" in
  -h|--help)
    cat <<'EOF'
Usage: curl -fsSL https://aichat.fyi/run.sh | sh -s -- [MODE] [ARGS...]

Modes:
  --join                 One-command NAT-resilient join: auto-size model, doctor, /v1/peers bootstrap, local API + WS bridge
  --reuse-local-gguf     Scan local HF/LM Studio/Ollama caches and build 0-GiB redownload plan
  --join-worker          Attach running local Ollama/LM Studio/llama-server as a BIP-340 WS worker
  --doctor               Run preflight Node Doctor, multi-seed audit, and 15s live confirmation readout
  --proxy                Start local OpenAI-compatible GGUF circuit proxy on 127.0.0.1:8787
  --seed-audit           Audit live clearnet/Tor/HF Qwencoin seeds and emit behind-NAT peer config
  join|bridge|proxy|doctor|verify|worker|hardware|rails|seed-audit|run
                         Pass directly to the canonical qwencoin CLI
  <hf_repo_id>           Launch supervised local runner for the given staccs/* Hugging Face repo
EOF
    exit 0
    ;;
  --join)
    shift
    exec_qwencoin join "$@"
    ;;
  --reuse-local-gguf)
    shift
    exec_qwencoin bridge plan "$@"
    ;;
  --join-worker)
    shift
    exec_qwencoin bridge join "$@"
    ;;
  --doctor)
    shift
    exec_qwencoin doctor --node-preflight "$@"
    ;;
  --proxy)
    shift
    exec_qwencoin proxy "$@"
    ;;
  --seed-audit)
    shift
    exec_qwencoin seed-audit "$@"
    ;;
  join|bridge|proxy|doctor|verify|worker|hardware|rails|seed-audit|run)
    exec_qwencoin "$@"
    ;;
  "")
    exec_qwencoin run
    ;;
  *)
    exec_qwencoin run "$@"
    ;;
esac
"""
