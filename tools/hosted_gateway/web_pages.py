"""Minimal kinetic instant chat (/), 1-click Buzz install (/buzz), 12 rails (/rails), and /lab HTML surfaces."""
from __future__ import annotations

import datetime as _datetime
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
    margin-top:9px; display:flex; align-items:center; gap:7px; flex-wrap:wrap;
    font-size:12px; color:var(--muted);
  }}
  .stat-pill {{
    display:inline-flex; align-items:center; gap:4px;
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11px; font-weight:600;
    color:#a5f3fc; background:rgba(34,211,238,0.08); border:1px solid rgba(34,211,238,0.22);
    border-radius:999px; padding:2px 8px; white-space:nowrap;
  }}
  .stat-pill.sats {{ color:#6ee7b7; background:rgba(52,211,153,0.09); border-color:rgba(52,211,153,0.26); }}
  .footer-cta button, .footer-cta a {{
    font:inherit; font-size:11.5px; color:var(--subtle); background:rgba(255,255,255,0.03);
    border:1px solid var(--line); border-radius:999px; padding:3px 10px;
    text-decoration:none; cursor:pointer;
    transition:transform 180ms var(--spring), border-color 140ms ease, color 140ms ease, background 140ms ease;
  }}
  .footer-cta button.proof-btn {{
    color:#05060a; font-weight:650;
    background:linear-gradient(135deg, #6ee7b7 0%, #67e8f9 100%);
    border-color:rgba(110,231,183,0.75);
    box-shadow:0 0 14px rgba(52,211,153,0.25);
  }}
  .footer-cta button.proof-btn:hover {{
    color:#05060a; background:linear-gradient(135deg, #a7f3d0 0%, #a5f3fc 100%);
    box-shadow:0 0 22px rgba(34,211,238,0.45);
  }}
  .footer-cta button:hover, .footer-cta a:hover {{
    transform:translateY(-1px); border-color:rgba(34,211,238,0.5); color:var(--fg); background:rgba(34,211,238,0.08);
  }}
  .footer-cta button.copied, .copy-btn.copied {{
    border-color:rgba(52,211,153,0.65); color:#6ee7b7; background:rgba(52,211,153,0.14);
    transform:scale(1.06);
  }}
  .recovery-bar {{
    margin-top:9px; display:flex; align-items:center; gap:8px; flex-wrap:wrap;
    padding:7px 10px; border-radius:11px;
    background:rgba(245,158,11,0.08); border:1px solid rgba(245,158,11,0.34);
    font-size:12px; color:#fde68a;
  }}
  .recovery-bar button, .recovery-bar a {{
    font:inherit; font-size:11.5px; border-radius:999px; padding:4px 11px;
    text-decoration:none; cursor:pointer;
    transition:transform 180ms var(--spring), border-color 140ms ease, background 140ms ease;
  }}
  .recovery-bar button.run-local-cta {{
    background:linear-gradient(135deg, #ffffff 0%, #fde68a 100%); color:#05060a;
    border:none; font-weight:700; box-shadow:0 0 16px rgba(245,158,11,0.3);
  }}
  .recovery-bar button.run-local-cta:hover {{ transform:translateY(-1px) scale(1.03); }}
  .recovery-bar button.retry-btn, .recovery-bar a {{
    color:#f3f4f6; background:rgba(255,255,255,0.06); border:1px solid rgba(255,255,255,0.18);
  }}
  .recovery-bar button.copied {{
    background:rgba(52,211,153,0.2); color:#6ee7b7; border:1px solid rgba(52,211,153,0.65);
  }}

  /* Compact mid-stream verifiable circuit proof pills */
  .proof-tray {{
    display:flex; flex-direction:column; gap:6px; margin-bottom:8px;
  }}
  .proof-item {{
    display:flex; flex-direction:column; align-items:flex-start; gap:5px;
    animation:msgIn 200ms var(--spring) both;
  }}
  .proof-pill {{
    font:inherit; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
    font-size:11.5px; line-height:1.2; padding:4px 10px; border-radius:999px;
    display:inline-flex; align-items:center; gap:6px; cursor:pointer;
    border:1px solid rgba(52,211,153,0.42); background:rgba(52,211,153,0.10); color:#a7f3d0;
    box-shadow:0 0 16px rgba(52,211,153,0.12);
    transition:transform 180ms var(--spring), border-color 140ms ease, background 140ms ease;
  }}
  .proof-pill:hover {{
    transform:translateY(-1px); border-color:rgba(52,211,153,0.72); background:rgba(52,211,153,0.16);
  }}
  .proof-pill.is-failed {{
    border-color:rgba(245,158,11,0.48); background:rgba(245,158,11,0.10); color:#fde68a;
    box-shadow:0 0 14px rgba(245,158,11,0.12);
  }}
  .proof-pill .proof-hash {{ opacity:0.78; font-size:11px; }}
  .proof-pill .proof-ms {{ opacity:0.68; font-size:10.5px; }}
  .proof-detail {{
    display:none; width:100%; max-width:680px; border-radius:10px;
    background:rgba(10,12,19,0.94); border:1px solid rgba(255,255,255,0.12);
    padding:9px 11px; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
    font-size:11.5px; line-height:1.45; color:#d1d5db;
  }}
  .proof-detail.open {{ display:flex; flex-direction:column; gap:6px; }}
  .proof-detail-head {{
    display:flex; align-items:center; justify-content:space-between; gap:8px; color:var(--muted); font-size:11px;
  }}
  .proof-detail pre {{
    margin:0; white-space:pre-wrap; word-break:break-all; color:#e5e7eb; max-height:180px; overflow-y:auto;
  }}
  .proof-copy {{
    font:inherit; font-size:10.5px; color:var(--subtle); background:rgba(255,255,255,0.04);
    border:1px solid var(--line); border-radius:6px; padding:2px 7px; cursor:pointer;
  }}
  .proof-copy:hover {{ color:#ffffff; border-color:rgba(34,211,238,0.5); }}
  .proof-copy.copied {{ color:#6ee7b7; border-color:rgba(52,211,153,0.65); }}

  .dock {{ width:100%; flex-shrink:0; display:flex; flex-direction:column; gap:8px; padding-top:4px; }}

  /* Compact live fleet capacity heatbar (shows exact live workers per model so 0-worker tiers never trap users) */
  .fleet-bar {{
    width:100%; display:flex; align-items:center; justify-content:center; gap:6px; flex-wrap:wrap;
  }}
  .fleet-pill {{
    font:inherit; font-size:11.5px; color:var(--subtle);
    background:rgba(15,18,28,0.8); border:1px solid var(--line); border-radius:999px;
    padding:4px 10px; cursor:pointer; display:inline-flex; align-items:center; gap:6px;
    transition:transform 180ms var(--spring), border-color 140ms ease, background 140ms ease, color 140ms ease;
  }}
  .fleet-pill:hover {{ transform:translateY(-1px); border-color:rgba(34,211,238,0.45); color:var(--fg); }}
  .fleet-pill.is-active {{
    border-color:rgba(52,211,153,0.62); color:#ffffff; background:rgba(52,211,153,0.11);
    box-shadow:0 0 16px rgba(52,211,153,0.16);
  }}
  .fleet-pill.is-dead {{ opacity:0.52; border-style:dashed; }}
  .fleet-pill.is-dead:hover {{ opacity:0.86; border-color:rgba(245,158,11,0.5); }}
  .fleet-cnt {{
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:10.5px; font-weight:700;
    padding:1px 6px; border-radius:999px;
  }}
  .fleet-cnt.live {{ color:#6ee7b7; background:rgba(52,211,153,0.16); }}
  .fleet-cnt.zero {{ color:#9ca3af; background:rgba(255,255,255,0.06); }}
  .fleet-heat {{
    width:24px; height:4px; border-radius:999px; background:rgba(255,255,255,0.08); overflow:hidden; display:inline-block;
  }}
  .fleet-fill {{
    display:block; height:100%; border-radius:999px;
    background:linear-gradient(90deg, #34d399, #22d3ee); transition:width 260ms ease;
  }}
  .offline-note {{
    display:none; align-items:center; justify-content:center; gap:8px; flex-wrap:wrap;
    font-size:11.5px; color:#fde68a; background:rgba(245,158,11,0.08);
    border:1px solid rgba(245,158,11,0.28); border-radius:10px; padding:5px 10px;
  }}
  .offline-note.open {{ display:flex; }}
  .offline-note button {{
    font:inherit; font-size:11px; font-weight:650; color:#05060a;
    background:#fde68a; border:none; border-radius:999px; padding:2px 9px; cursor:pointer;
  }}

  /* Live Armed / 0ms ready PoW pre-solver pill */
  .pow-pill {{
    height:24px; padding:0 9px; border-radius:999px;
    border:1px solid rgba(255,255,255,0.1); background:rgba(255,255,255,0.03);
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11px; font-weight:600;
    color:var(--muted); display:inline-flex; align-items:center; gap:6px; white-space:nowrap;
    transition:border-color 180ms ease, color 180ms ease, background 180ms ease;
  }}
  .pow-dot {{ width:7px; height:7px; border-radius:999px; background:var(--amber); flex-shrink:0; }}
  .pow-pill.is-arming .pow-dot {{ background:var(--amber); box-shadow:0 0 9px rgba(245,158,11,0.9); animation:orbFast 0.7s ease-in-out infinite; }}
  .pow-pill.is-armed {{ color:#6ee7b7; border-color:rgba(52,211,153,0.42); background:rgba(52,211,153,0.09); }}
  .pow-pill.is-armed .pow-dot {{ background:#34d399; box-shadow:0 0 10px rgba(52,211,153,0.95); }}
  .pow-pill.is-stream {{ color:#67e8f9; border-color:rgba(34,211,238,0.45); background:rgba(34,211,238,0.09); }}
  .pow-pill.is-stream .pow-dot {{ background:#22d3ee; box-shadow:0 0 10px rgba(34,211,238,0.95); animation:orbFast 0.75s ease-in-out infinite; }}
  .pow-pill.is-retry {{ color:#fde68a; border-color:rgba(245,158,11,0.48); background:rgba(245,158,11,0.11); }}
  .pow-pill.is-retry .pow-dot {{ background:#f59e0b; box-shadow:0 0 10px rgba(245,158,11,0.95); animation:orbFast 0.55s ease-in-out infinite; }}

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
    <div class="fleet-bar" id="fleetBar" aria-label="Live fleet capacity"></div>
    <div class="offline-note" id="offlineNote"></div>
    <div class="composer-aura" id="composerAura">
      <div class="composer-box">
        <textarea id="prompt" rows="1" placeholder="Message aichat.fyi" autofocus></textarea>
        <div class="composer-foot">
          <div class="foot-left">
            <button type="button" class="auto-pill" id="modelToggle" aria-expanded="false">Auto &#9662;</button>
            <div class="model-pop" id="modelPop">
              <select id="model" aria-label="Model"></select>
            </div>
            <span class="pow-pill is-arming" id="powPill" data-role="powBadge" title="Background PoW pre-solver"><span class="pow-dot"></span><span id="powText">Arming...</span></span>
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

let liveModels = Array.isArray(MODELS) ? MODELS.slice() : [];
const fleetBarEl = document.getElementById("fleetBar");
const offlineNoteEl = document.getElementById("offlineNote");
const powPillEl = document.getElementById("powPill");
const powTextEl = document.getElementById("powText");
const powBadgeEl = document.getElementById("powBadge") || powPillEl;
let activeBusy = false;

function shortName(id) {{
  const tail = String(id || "").split("/").pop() || "Auto";
  return tail.replace(/-GGUF$/i, "").replace(/-Qwencoin$/i, "").slice(0, 18);
}}

function pickBestLiveModel(models) {{
  const live = models.filter(m => Number(m.live_workers || 0) > 0);
  if (live.length) return live[0].id;
  const fallback = models.find(m => m.id === "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF") || models[0];
  return (fallback && fallback.id) || "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF";
}}

let preferredModel = pickBestLiveModel(liveModels);

function getModelSpec(modelId) {{
  return liveModels.find(m => m.id === modelId) || liveModels[0] || {{
    id: modelId || preferredModel,
    local_cmd: "uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run",
    huggingface_url: "https://huggingface.co/staccs",
    live_workers: 0,
  }};
}}

function showOfflineDisclosure(spec) {{
  if (!offlineNoteEl) return;
  while (offlineNoteEl.firstChild) offlineNoteEl.removeChild(offlineNoteEl.firstChild);
  const txt = document.createElement("span");
  txt.textContent = `${{shortName(spec.id)}} has 0 live workers right now. Run locally ($0):`;
  const btn = document.createElement("button");
  btn.type = "button";
  btn.textContent = "Copy Run Local";
  btn.onclick = () => {{
    if (navigator.clipboard) navigator.clipboard.writeText(spec.local_cmd || "").catch(() => {{}});
    flashCopied(btn, "Copy Run Local");
  }};
  offlineNoteEl.appendChild(txt);
  offlineNoteEl.appendChild(btn);
  offlineNoteEl.classList.add("open");
}}

function hideOfflineDisclosure() {{
  if (offlineNoteEl) offlineNoteEl.classList.remove("open");
}}

function renderFleetControls(keepSelection) {{
  const prev = keepSelection ? sel.value : preferredModel;
  preferredModel = pickBestLiveModel(liveModels);
  let targetId = prev;
  const prevSpec = liveModels.find(m => m.id === prev);
  if (!prevSpec || (Number(prevSpec.live_workers || 0) === 0 && liveModels.some(m => Number(m.live_workers || 0) > 0))) {{
    targetId = preferredModel;
  }}

  while (sel.firstChild) sel.removeChild(sel.firstChild);
  for (const m of liveModels) {{
    const opt = document.createElement("option");
    opt.value = m.id;
    const lw = Number(m.live_workers || 0);
    opt.textContent = `${{m.id}} (${{lw}} live)`;
    if (m.id === targetId) opt.selected = true;
    sel.appendChild(opt);
  }}
  toggleBtn.textContent = `${{shortName(sel.value)}} \\u25be`;

  if (!fleetBarEl) return;
  while (fleetBarEl.firstChild) fleetBarEl.removeChild(fleetBarEl.firstChild);
  const maxW = Math.max(1, ...liveModels.map(m => Number(m.live_workers || 0)));
  for (const m of liveModels) {{
    const lw = Number(m.live_workers || 0);
    const pill = document.createElement("button");
    pill.type = "button";
    pill.className = "fleet-pill" + (m.id === sel.value ? " is-active" : "") + (lw === 0 ? " is-dead" : "");
    pill.title = lw > 0 ? `${{m.id}}: ${{lw}} live worker(s)` : `${{m.id}}: 0 workers online (click for Run Local command)`;

    const nameSpan = document.createElement("span");
    nameSpan.textContent = shortName(m.id);

    const cntSpan = document.createElement("span");
    cntSpan.className = "fleet-cnt " + (lw > 0 ? "live" : "zero");
    cntSpan.textContent = lw > 0 ? `${{lw}} live` : "0";

    const heat = document.createElement("span");
    heat.className = "fleet-heat";
    const fill = document.createElement("span");
    fill.className = "fleet-fill";
    fill.style.width = lw > 0 ? `${{Math.max(22, Math.round((lw / maxW) * 100))}}%` : "0%";
    heat.appendChild(fill);

    pill.appendChild(nameSpan);
    pill.appendChild(cntSpan);
    pill.appendChild(heat);
    pill.onclick = () => {{
      if (lw === 0) {{
        showOfflineDisclosure(m);
        return;
      }}
      hideOfflineDisclosure();
      sel.value = m.id;
      toggleBtn.textContent = `${{shortName(m.id)}} \\u25be`;
      renderFleetControls(true);
    }};
    fleetBarEl.appendChild(pill);
  }}
}}

renderFleetControls(false);

async function refreshFleetCapacity() {{
  try {{
    const resp = await fetch("/v1/models", {{ cache: "no-store" }});
    if (!resp.ok) return;
    const payload = await resp.json();
    if (payload && Array.isArray(payload.data) && payload.data.length) {{
      const prevSel = sel.value;
      liveModels = payload.data;
      if (!activeBusy) {{
        renderFleetControls(true);
        if (sel.value !== prevSel && statusEl && !statusEl.textContent) {{
          statusEl.textContent = `Switched to ${{shortName(sel.value)}} (live)`;
        }}
      }}
    }}
  }} catch (_e) {{}}
}}
setInterval(refreshFleetCapacity, 15000);

toggleBtn.onclick = (e) => {{
  e.stopPropagation();
  const next = !pop.classList.contains("open");
  pop.classList.toggle("open", next);
  toggleBtn.setAttribute("aria-expanded", String(next));
}};
sel.onchange = () => {{
  const sp = getModelSpec(sel.value);
  if (Number(sp.live_workers || 0) === 0 && liveModels.some(m => Number(m.live_workers || 0) > 0)) {{
    showOfflineDisclosure(sp);
  }} else {{
    hideOfflineDisclosure();
  }}
  toggleBtn.textContent = `${{shortName(sel.value)}} \\u25be`;
  pop.classList.remove("open");
  toggleBtn.setAttribute("aria-expanded", "false");
  renderFleetControls(true);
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
function yieldIdleSlice() {{
  return new Promise((resolve) => {{
    if (typeof requestIdleCallback === "function") {{
      requestIdleCallback(() => resolve(), {{ timeout: 32 }});
    }} else {{
      setTimeout(resolve, 0);
    }}
  }});
}}
async function solvePowIdle(ch, bits) {{
  for (let n = 0; n < 500000; n++) {{
    const h = await sha256Hex(`${{ch}}:${{n}}`);
    if (leadingZeroBitsHex(h) >= bits) return {{ challenge: ch, nonce: String(n), digest: h, bits }};
    if ((n & 127) === 127) await yieldIdleSlice();
  }}
  throw new Error("PoW budget exceeded");
}}
let powWorker = null;
function ensurePowWorker() {{
  if (powWorker) return powWorker;
  if (typeof Worker !== "function" || typeof Blob !== "function" || typeof URL === "undefined") return null;
  try {{
    const src = [
      "async function sha256Hex(s){{const b=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s));return Array.from(new Uint8Array(b)).map(x=>x.toString(16).padStart(2,'0')).join('');}}",
      "function lz(h){{let b=0;for(const c of h){{const v=parseInt(c,16);if(v===0)b+=4;else{{b+=4-v.toString(2).length;break;}}}}return b;}}",
      "self.onmessage=async(e)=>{{const{{id,ch,bits}}=e.data;try{{for(let n=0;n<500000;n++){{const h=await sha256Hex(ch+':'+n);if(lz(h)>=bits){{self.postMessage({{id,ok:true,pow:{{challenge:ch,nonce:String(n),digest:h,bits}}}});return;}}}}self.postMessage({{id,ok:false,err:'PoW budget exceeded'}});}}catch(err){{self.postMessage({{id,ok:false,err:String(err)}});}}}};",
    ].join("\\n");
    const blob = new Blob([src], {{ type: "application/javascript" }});
    const url = URL.createObjectURL(blob);
    powWorker = new Worker(url);
    URL.revokeObjectURL(url);
    return powWorker;
  }} catch (_e) {{
    return null;
  }}
}}
function solvePow(ch, bits) {{
  const w = ensurePowWorker();
  if (!w) return solvePowIdle(ch, bits);
  return new Promise((resolve, reject) => {{
    const id = Math.random().toString(36).slice(2);
    const onMsg = (ev) => {{
      if (!ev.data || ev.data.id !== id) return;
      w.removeEventListener("message", onMsg);
      w.removeEventListener("error", onErr);
      if (ev.data.ok) resolve(ev.data.pow);
      else solvePowIdle(ch, bits).then(resolve, reject);
    }};
    const onErr = () => {{
      w.removeEventListener("message", onMsg);
      w.removeEventListener("error", onErr);
      powWorker = null;
      solvePowIdle(ch, bits).then(resolve, reject);
    }};
    w.addEventListener("message", onMsg);
    w.addEventListener("error", onErr);
    w.postMessage({{ id, ch, bits }});
  }});
}}

const powState = {{
  stamp: null,
  expiresAt: 0,
  bits: 0,
  inflight: null,
  refreshTimer: null,
}};

function setPowHud(mode, text, title) {{
  if (!powPillEl || !powTextEl) return;
  powPillEl.className = "pow-pill is-" + mode;
  powTextEl.textContent = text;
  if (title) powPillEl.title = title;
}}

function hasFreshPreSolvedPow() {{
  return Boolean(powState.stamp && (powState.expiresAt - 6) > (Date.now() / 1000));
}}

function armPowInBackground() {{
  if (hasFreshPreSolvedPow()) {{
    if (!activeBusy) setPowHud("armed", "Armed \\u00b7 0ms ready", `Pre-solved ${{powState.bits}}-bit PoW ready`);
    return Promise.resolve(powState.stamp);
  }}
  if (powState.inflight) return powState.inflight;
  if (!activeBusy) setPowHud("arming", "Arming...", "Pre-solving PoW in background");
  const p = (async () => {{
    try {{
      const chResp = await (await fetch("/v1/pow-challenge", {{ cache: "no-store" }})).json();
      const solved = await solvePow(chResp.challenge, chResp.bits);
      powState.stamp = solved;
      powState.expiresAt = Number(chResp.expires_at || (Math.floor(Date.now() / 1000) + 240));
      powState.bits = Number(chResp.bits || 12);
      if (!activeBusy) setPowHud("armed", "Armed \\u00b7 0ms ready", `Pre-solved ${{powState.bits}}-bit PoW ready (0ms send)`);
      if (powState.refreshTimer) clearTimeout(powState.refreshTimer);
      const msUntilRefresh = Math.max(15000, (powState.expiresAt - (Date.now() / 1000) - 25) * 1000);
      powState.refreshTimer = setTimeout(() => {{
        powState.stamp = null;
        armPowInBackground();
      }}, msUntilRefresh);
      return solved;
    }} catch (_e) {{
      if (!activeBusy) setPowHud("arming", "Standby", "Will solve PoW on send");
      return null;
    }} finally {{
      powState.inflight = null;
    }}
  }})();
  powState.inflight = p;
  return p;
}}

async function consumeReadyPow() {{
  if (hasFreshPreSolvedPow()) {{
    const s = powState.stamp;
    powState.stamp = null;
    powState.expiresAt = 0;
    setTimeout(() => armPowInBackground(), 80);
    return {{ pow: s, prewarmed: true }};
  }}
  const waited = await armPowInBackground();
  if (waited && powState.stamp === waited) {{
    powState.stamp = null;
    powState.expiresAt = 0;
    setTimeout(() => armPowInBackground(), 80);
    return {{ pow: waited, prewarmed: false }};
  }}
  const chResp = await (await fetch("/v1/pow-challenge", {{ cache: "no-store" }})).json();
  const solved = await solvePow(chResp.challenge, chResp.bits);
  setTimeout(() => armPowInBackground(), 80);
  return {{ pow: solved, prewarmed: false }};
}}

armPowInBackground();
const SHA256_K = [
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
];
function sha256SyncBytes(bytes) {{
  const l = bytes.length;
  const bitLenHi = Math.floor((l * 8) / 4294967296);
  const bitLenLo = (l * 8) >>> 0;
  const padLen = ((l + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(padLen);
  buf.set(bytes, 0);
  buf[l] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, bitLenHi, false);
  dv.setUint32(padLen - 4, bitLenLo, false);
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Int32Array(64);
  for (let off = 0; off < padLen; off += 64) {{
    for (let i = 0; i < 16; i++) w[i] = dv.getInt32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {{
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }}
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {{
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ ((~e) & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0;
      d = c; c = b; b = a; a = (t1 + t2) | 0;
    }}
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
  }}
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0 >>> 0, false); odv.setUint32(4, h1 >>> 0, false);
  odv.setUint32(8, h2 >>> 0, false); odv.setUint32(12, h3 >>> 0, false);
  odv.setUint32(16, h4 >>> 0, false); odv.setUint32(20, h5 >>> 0, false);
  odv.setUint32(24, h6 >>> 0, false); odv.setUint32(28, h7 >>> 0, false);
  return out;
}}
function bytesToHex(u8) {{
  let s = "";
  for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, "0");
  return s;
}}
function leadingZeroBitsBytes(u8) {{
  let bits = 0;
  for (let i = 0; i < u8.length; i++) {{
    const b = u8[i];
    if (b === 0) {{ bits += 8; }}
    else {{ bits += Math.clz32(b) - 24; break; }}
  }}
  return bits;
}}
function sha256HexSync(str) {{
  return bytesToHex(sha256SyncBytes(new TextEncoder().encode(String(str || ""))));
}}

const POW_WORKER_SRC = [
  "const SHA256_K = " + JSON.stringify(SHA256_K) + ";",
  sha256SyncBytes.toString(),
  bytesToHex.toString(),
  leadingZeroBitsBytes.toString(),
  "const enc = new TextEncoder();",
  "self.onmessage = function(ev) {{",
  "  const d = ev.data || {{}};",
  "  const ch = String(d.challenge || '');",
  "  const bits = Number(d.bits || 12);",
  "  const maxIters = Number(d.maxIters || 2000000);",
  "  const prefix = ch + ':';",
  "  for (let n = 0; n < maxIters; n++) {{",
  "    const dig = sha256SyncBytes(enc.encode(prefix + n));",
  "    if (leadingZeroBitsBytes(dig) >= bits) {{",
  "      self.postMessage({{ id: d.id, ok: true, challenge: ch, nonce: String(n), digest: bytesToHex(dig), bits }});",
  "      return;",
  "    }}",
  "  }}",
  "  self.postMessage({{ id: d.id, ok: false, error: 'PoW budget exceeded' }});",
  "}};",
].join("\\n");

let powCache = null;
let powInFlight = null;
let powSyncWorker = null;
let powSyncWorkerDisabled = false;
let powSeq = 0;
const powPending = new Map();

function getPowWorker() {{
  if (powSyncWorkerDisabled || typeof Worker === "undefined" || typeof Blob === "undefined" || typeof URL === "undefined") {{
    return null;
  }}
  if (powSyncWorker) return powSyncWorker;
  try {{
    const blob = new Blob([POW_WORKER_SRC], {{ type: "application/javascript" }});
    const url = URL.createObjectURL(blob);
    const w = new Worker(url);
    URL.revokeObjectURL(url);
    w.onmessage = (ev) => {{
      const msg = ev.data || {{}};
      const p = powPending.get(msg.id);
      if (!p) return;
      powPending.delete(msg.id);
      if (msg.ok) p.resolve({{ challenge: msg.challenge, nonce: msg.nonce, digest: msg.digest, bits: msg.bits, via: "worker" }});
      else p.reject(new Error(msg.error || "worker_pow_failed"));
    }};
    w.onerror = () => {{
      powSyncWorkerDisabled = true;
      powSyncWorker = null;
      for (const [k, p] of powPending.entries()) {{
        powPending.delete(k);
        p.reject(new Error("worker_error"));
      }}
    }};
    powSyncWorker = w;
    return w;
  }} catch (_e) {{
    powSyncWorkerDisabled = true;
    return null;
  }}
}}

async function solvePowMainThread(ch, bits) {{
  const enc = new TextEncoder();
  const prefix = `${{ch}}:`;
  const slice = 2048;
  for (let n = 0; n < 2000000; ) {{
    const end = Math.min(2000000, n + slice);
    for (; n < end; n++) {{
      const dig = sha256SyncBytes(enc.encode(prefix + n));
      if (leadingZeroBitsBytes(dig) >= bits) {{
        return {{ challenge: ch, nonce: String(n), digest: bytesToHex(dig), bits, via: "main-thread" }};
      }}
    }}
    await new Promise(r => setTimeout(r, 0));
  }}
  throw new Error("PoW budget exceeded");
}}

async function solvePowSyncWorker(ch, bits) {{
  const w = getPowWorker();
  if (w) {{
    try {{
      const id = ++powSeq;
      return await new Promise((resolve, reject) => {{
        powPending.set(id, {{ resolve, reject }});
        w.postMessage({{ id, challenge: ch, bits, maxIters: 2000000 }});
      }});
    }} catch (_e) {{
      // Graceful fallback to chunked main-thread solver
    }}
  }}
  return solvePowMainThread(ch, bits);
}}

function isPowFresh(stamp) {{
  if (!stamp || !stamp.challenge || stamp.nonce === undefined) return false;
  const expMs = Number(stamp.expires_at || 0) * 1000;
  return !expMs || (expMs - Date.now()) > 15000;
}}

function setPowBadge(cls, text, title) {{
  if (!powBadgeEl) return;
  powBadgeEl.className = "pow-pill " + cls;
  powBadgeEl.textContent = text;
  if (title) powBadgeEl.title = title;
}}

async function warmPow(force) {{
  if (!force && isPowFresh(powCache)) return powCache;
  if (powInFlight) return powInFlight;
  setPowBadge("warming", "PoW...", "Pre-warming micro-PoW in background Web Worker");
  powInFlight = (async () => {{
    try {{
      const resp = await fetch("/v1/pow-challenge", {{ cache: "no-store" }});
      if (!resp.ok) throw new Error("pow_challenge_http_" + resp.status);
      const chResp = await resp.json();
      const t0 = performance.now();
      const solved = await solvePowSyncWorker(chResp.challenge, Number(chResp.bits || 12));
      const solvedMs = Math.max(1, Math.round(performance.now() - t0));
      const stamp = {{
        challenge: solved.challenge,
        nonce: solved.nonce,
        digest: solved.digest,
        bits: Number(chResp.bits || 12),
        expires_at: Number(chResp.expires_at || 0),
        solved_ms: solvedMs,
        via: solved.via || "worker",
      }};
      powCache = stamp;
      setPowBadge(
        "ready",
        `0ms PoW`,
        `${{stamp.bits}}-bit stamp pre-warmed in ${{solvedMs}}ms (${{stamp.via}}) - ready for instant send`
      );
      return stamp;
    }} catch (_err) {{
      setPowBadge("warming", "PoW standby", "Will solve PoW on send");
      return null;
    }} finally {{
      powInFlight = null;
    }}
  }})();
  return powInFlight;
}}

async function acquirePowStamp() {{
  if (isPowFresh(powCache)) {{
    const hit = powCache;
    powCache = null;
    setTimeout(() => {{ warmPow(true); }}, 0);
    return {{ stamp: hit, waitMs: 0, prewarmed: true }};
  }}
  const t0 = performance.now();
  const hit = await warmPow(true);
  if (!hit) throw new Error("PoW challenge unavailable");
  powCache = null;
  setTimeout(() => {{ warmPow(true); }}, 0);
  return {{ stamp: hit, waitMs: Math.max(0, Math.round(performance.now() - t0)), prewarmed: false }};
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
  return {{ div, body, proofTray: null }};
}}

function appendToolProofPill(msgObj, proof) {{
  if (!msgObj || !msgObj.div || !proof) return null;
  if (!msgObj.proofTray) {{
    const tray = document.createElement("div");
    tray.className = "proof-tray";
    msgObj.div.insertBefore(tray, msgObj.body);
    msgObj.proofTray = tray;
  }}
  const ok = Boolean(proof.verified);
  const rail = String(proof.rail || "circuit");
  const ms = Number(proof.elapsed_ms || 0);
  const msText = Number.isFinite(ms) ? `${{ms.toFixed(ms < 10 ? 1 : 0)}}ms` : "";
  const fullHash = String(proof.proof_hash || "");
  const shortHash = fullHash ? fullHash.slice(0, 10) : "";

  const item = document.createElement("div");
  item.className = "proof-item";

  const pill = document.createElement("button");
  pill.type = "button";
  pill.className = "proof-pill " + (ok ? "is-verified" : "is-failed");
  pill.setAttribute("aria-expanded", "false");

  const mark = document.createElement("span");
  mark.textContent = ok ? "\\u2713" : "\\u2717";
  const railSpan = document.createElement("span");
  railSpan.textContent = rail;
  pill.appendChild(mark);
  pill.appendChild(railSpan);
  if (msText) {{
    const msSpan = document.createElement("span");
    msSpan.className = "proof-ms";
    msSpan.textContent = msText;
    pill.appendChild(msSpan);
  }}
  if (shortHash) {{
    const hashSpan = document.createElement("span");
    hashSpan.className = "proof-hash";
    hashSpan.textContent = shortHash;
    pill.appendChild(hashSpan);
  }}

  const detail = document.createElement("div");
  detail.className = "proof-detail";
  const head = document.createElement("div");
  head.className = "proof-detail-head";
  const headLbl = document.createElement("span");
  headLbl.textContent = (ok ? "verified proof" : "unverified proof") + (fullHash ? ` \\u00b7 ${{fullHash.slice(0, 16)}}...` : "");
  const cpBtn = document.createElement("button");
  cpBtn.type = "button";
  cpBtn.className = "proof-copy";
  cpBtn.textContent = "Copy hash";
  cpBtn.onclick = (e) => {{
    e.stopPropagation();
    if (navigator.clipboard && fullHash) navigator.clipboard.writeText(fullHash).catch(() => {{}});
    flashCopied(cpBtn, "Copy hash");
  }};
  head.appendChild(headLbl);
  head.appendChild(cpBtn);
  const pre = document.createElement("pre");
  const detailObj = {{
    rail,
    verified: ok,
    elapsed_ms: ms,
    proof_hash: fullHash,
    input: proof.input,
    output: proof.output,
  }};
  if (proof.error) detailObj.error = proof.error;
  pre.textContent = JSON.stringify(detailObj, null, 2);
  detail.appendChild(head);
  detail.appendChild(pre);

  pill.onclick = () => {{
    const next = !detail.classList.contains("open");
    detail.classList.toggle("open", next);
    pill.setAttribute("aria-expanded", String(next));
  }};

  item.appendChild(pill);
  item.appendChild(detail);
  msgObj.proofTray.appendChild(item);
  chat.scrollTop = chat.scrollHeight;
  return item;
}}

function setActiveVisual(state) {{
  document.body.classList.toggle("is-pow", state === "pow");
  document.body.classList.toggle("is-streaming", state === "stream");
  auraEl.classList.toggle("is-active", state === "pow" || state === "stream");
  fx.setMode(state);
}}

function appendRecoveryBar(aMsg, info) {{
  const old = aMsg.div.querySelector(".recovery-bar");
  if (old) old.remove();
  const bar = document.createElement("div");
  bar.className = "recovery-bar";

  const msgSpan = document.createElement("span");
  msgSpan.textContent = info.label || "Worker dropped mid-stream";
  bar.appendChild(msgSpan);

  const localCmd = info.localCmd || getModelSpec(info.model).local_cmd || "uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run";
  const localBtn = document.createElement("button");
  localBtn.type = "button";
  localBtn.className = "run-local-cta";
  localBtn.textContent = "Run Local ($0)";
  localBtn.title = localCmd;
  localBtn.onclick = () => {{
    if (navigator.clipboard) navigator.clipboard.writeText(localCmd).catch(() => {{}});
    flashCopied(localBtn, "Run Local ($0)");
  }};
  bar.appendChild(localBtn);

  if (typeof info.onRetry === "function") {{
    const retryBtn = document.createElement("button");
    retryBtn.type = "button";
    retryBtn.className = "retry-btn";
    retryBtn.textContent = "Retry";
    retryBtn.onclick = () => {{
      bar.remove();
      info.onRetry();
    }};
    bar.appendChild(retryBtn);
  }}

  const hfLink = document.createElement("a");
  hfLink.href = info.hfUrl || getModelSpec(info.model).huggingface_url || "https://huggingface.co/staccs";
  hfLink.target = "_blank";
  hfLink.rel = "noopener";
  hfLink.textContent = "HF Weights";
  bar.appendChild(hfLink);

  aMsg.div.appendChild(bar);
  chat.scrollTop = chat.scrollHeight;
}}

function appendProofFooter(aMsg, d, clientStats) {{
  const old = aMsg.div.querySelector(".recovery-bar");
  if (old) old.remove();
  const f = document.createElement("div");
  f.className = "footer-cta";
  const rcpt = d.receipt || {{}};
  const workerId = String(d.worker_id || rcpt.worker_id || "");
  const sats = Number(rcpt.cost_sats || 0);
  const ttftMs = Number(rcpt.ttft_ms != null ? rcpt.ttft_ms : (d.ttft_ms != null ? d.ttft_ms : clientStats.ttftMs));
  const tokS = Number(rcpt.tok_s != null ? rcpt.tok_s : (d.tok_s != null ? d.tok_s : clientStats.tokS));

  if (workerId) {{
    const s0 = document.createElement("span");
    s0.className = "stat-pill";
    s0.textContent = workerId;
    f.appendChild(s0);
  }}
  if (Number.isFinite(ttftMs)) {{
    const s1 = document.createElement("span");
    s1.className = "stat-pill";
    s1.textContent = `${{Math.max(0, Math.round(ttftMs))}}ms TTFT`;
    f.appendChild(s1);
  }}
  if (Number.isFinite(tokS) && tokS > 0) {{
    const s2 = document.createElement("span");
    s2.className = "stat-pill";
    s2.textContent = `${{tokS.toFixed(1)}} tok/s`;
    f.appendChild(s2);
  }}
  const s3 = document.createElement("span");
  s3.className = "stat-pill sats";
  s3.textContent = `${{sats}} sats`;
  f.appendChild(s3);

  const token = String(d.receipt_token || rcpt.token || "");
  const proofUrl = token ? `${{location.origin}}/v/${{token}}` : String(d.proof_url || rcpt.proof_url || "");
  const shareUrl = String(d.receipt_url || rcpt.receipt_url || (rcpt.receipt_id ? `${{location.origin}}/r/${{rcpt.receipt_id}}` : "") || proofUrl);
  if (shareUrl) {{
    const shareBtn = document.createElement("button");
    shareBtn.type = "button";
    shareBtn.className = "proof-btn";
    shareBtn.textContent = "Share Proof";
    shareBtn.title = "Copy signed receipt card link";
    shareBtn.onclick = () => {{
      if (navigator.clipboard) navigator.clipboard.writeText(shareUrl).catch(() => {{}});
      flashCopied(shareBtn, "Share Proof");
    }};
    f.appendChild(shareBtn);
  }}
  if (proofUrl) {{
    const proofBtn = document.createElement("button");
    proofBtn.type = "button";
    proofBtn.className = shareUrl ? "" : "proof-btn";
    proofBtn.textContent = "Copy Proof URL";
    proofBtn.title = "Copy stateless BIP-340 signed proof link";
    proofBtn.onclick = () => {{
      if (navigator.clipboard) navigator.clipboard.writeText(proofUrl).catch(() => {{}});
      flashCopied(proofBtn, "Copy Proof URL");
    }};
    f.appendChild(proofBtn);

    const vLink = document.createElement("a");
    vLink.href = token ? `/v/${{token}}` : proofUrl;
    vLink.target = "_blank";
    vLink.rel = "noopener";
    vLink.textContent = "Verify";
    f.appendChild(vLink);
  }}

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
  f.appendChild(cpBtn);
  f.appendChild(hfLink);
  aMsg.div.appendChild(f);
}}

async function runStreamTurn(model, aMsg) {{
  activeBusy = true;
  sendBtn.disabled = true;
  const spec = getModelSpec(model);
  const startWall = performance.now();
  let firstTokAt = 0;
  let chunkCount = 0;
  let acc = "";
  let streamId = "";
  let resumeToken = "";
  let lastSeq = 0;
  let localCmd = spec.local_cmd || "";
  let hfUrl = spec.huggingface_url || "https://huggingface.co/staccs";
  let finished = false;
  let resumeAttempts = 0;
  const MAX_RESUMES = 2;

  function finishTurn() {{
    activeBusy = false;
    aMsg.div.classList.remove("is-streaming");
    setActiveVisual("idle");
    sendBtn.disabled = false;
    if (hasFreshPreSolvedPow()) setPowHud("armed", "Armed \\u00b7 0ms ready", "Pre-solved PoW ready");
    else armPowInBackground();
  }}

  try {{
    const preReady = hasFreshPreSolvedPow();
    if (!preReady) {{
      setActiveVisual("pow");
      setPowHud("arming", "Solving PoW...", "Solving micro-PoW");
      statusEl.textContent = "Solving PoW...";
    }}
    const {{ pow, prewarmed }} = await consumeReadyPow();
    setActiveVisual("stream");
    setPowHud("stream", prewarmed ? "0ms launch" : "Streaming", "Live WebSocket stream");
    statusEl.textContent = prewarmed ? "0ms launch" : "Streaming...";
    aMsg.div.classList.add("is-streaming");

    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${{proto}}//${{location.host}}/v1/stream`;

    function openSocket(isResume) {{
      const ws = new WebSocket(wsUrl);
      let settledThisSocket = false;

      ws.onopen = () => {{
        if (isResume && streamId) {{
          ws.send(JSON.stringify({{
            type: "resume",
            stream_id: streamId,
            last_seq: lastSeq,
            resume_token: resumeToken,
          }}));
        }} else {{
          ws.send(JSON.stringify({{ type: "chat", model, messages: historyMsgs, stream: true, verify_rails: true, pow }}));
        }}
      }};

      ws.onmessage = (ev) => {{
        let d;
        try {{ d = JSON.parse(ev.data); }} catch (_e) {{ return; }}
        if (d.type === "meta" || d.type === "resumed") {{
          if (d.stream_id) streamId = String(d.stream_id);
          if (d.resume_token) resumeToken = String(d.resume_token);
          if (d.local_cmd) localCmd = String(d.local_cmd);
          if (d.huggingface_url) hfUrl = String(d.huggingface_url);
          if (d.type === "resumed") {{
            setPowHud("stream", `Resumed @ #${{lastSeq}}`, "Resumed dropped stream cleanly");
            statusEl.textContent = `Resumed from #${{lastSeq}}`;
          }}
        }} else if (d.type === "delta") {{
          if (typeof d.seq === "number") {{
            if (d.seq <= lastSeq) return;
            lastSeq = d.seq;
          }}
          const piece = String(d.content || "");
          if (piece && !firstTokAt) firstTokAt = performance.now();
          chunkCount += 1;
          acc += piece;
          renderMarkdownInto(aMsg.body, acc);
          fx.tokenPulse();
          const ttft = firstTokAt ? Math.round(firstTokAt - startWall) : 0;
          const elapsedS = Math.max(0.05, (performance.now() - (firstTokAt || startWall)) / 1000);
          const estTps = (chunkCount / elapsedS).toFixed(1);
          setPowHud("stream", `${{ttft}}ms \\u00b7 ${{estTps}} tok/s`, "Live stream telemetry");
          chat.scrollTop = chat.scrollHeight;
        }} else if (d.type === "tool_proof") {{
          appendToolProofPill(aMsg, d);
          statusEl.textContent = (d.verified ? "Verified " : "Checked ") + String(d.rail || "rail");
          fx.sparkle(window.innerWidth * 0.5, window.innerHeight * 0.42, d.verified ? "#34d399" : "#f59e0b");
        }} else if (d.type === "done") {{
          finished = true;
          settledThisSocket = true;
          renderMarkdownInto(aMsg.body, acc);
          aMsg.div.classList.add("just-done");
          fx.sparkle(window.innerWidth * 0.5, window.innerHeight * 0.45, "#34d399");
          historyMsgs.push({{ role: "assistant", content: acc }});
          const ttftMs = firstTokAt ? Math.round(firstTokAt - startWall) : 0;
          const totalS = Math.max(0.05, (performance.now() - startWall) / 1000);
          appendProofFooter(aMsg, d, {{ ttftMs, tokS: chunkCount / totalS }});
          statusEl.textContent = "Verified";
          finishTurn();
          ws.close();
        }} else if (d.type === "payment_required") {{
          finished = true;
          settledThisSocket = true;
          const amt = d.amount_sats || (d.invoice && d.invoice.amount_sats) || 25;
          const bolt11 = d.bolt11 || (d.invoice && d.invoice.bolt11) || "";
          aMsg.body.textContent = `${{amt}} sats (${{bolt11}}) or run locally: ${{d.local_cmd || localCmd}}`;
          appendRecoveryBar(aMsg, {{
            label: `${{amt}} sats required or run free locally`,
            model,
            localCmd: d.local_cmd || localCmd,
            hfUrl: d.huggingface_url || hfUrl,
          }});
          statusEl.textContent = "Payment required";
          finishTurn();
          ws.close();
        }} else if (d.type === "resume_unavailable" || d.type === "error") {{
          finished = true;
          settledThisSocket = true;
          const errMsg = d.error || d.message || d.reason || "worker_disconnected";
          if (!acc) aMsg.body.textContent = "Stream interrupted: " + errMsg;
          else renderMarkdownInto(aMsg.body, acc);
          appendRecoveryBar(aMsg, {{
            label: lastSeq > 0 ? `Worker dropped at #${{lastSeq}} (${{errMsg}})` : `Worker unavailable (${{errMsg}})`,
            model,
            localCmd: d.local_cmd || localCmd,
            hfUrl: d.huggingface_url || hfUrl,
            onRetry: () => {{
              if (!acc) aMsg.body.textContent = "";
              runStreamTurn(model, aMsg);
            }},
          }});
          statusEl.textContent = "Worker dropped";
          finishTurn();
          ws.close();
        }}
      }};

      const handleDrop = () => {{
        if (finished || settledThisSocket) return;
        settledThisSocket = true;
        if (streamId && resumeAttempts < MAX_RESUMES) {{
          resumeAttempts += 1;
          const delayMs = resumeAttempts === 1 ? 350 : 900;
          setPowHud("retry", `Resuming ${{resumeAttempts}}/${{MAX_RESUMES}}...`, "Socket dropped; resuming from last seq");
          statusEl.textContent = `Reconnecting @ #${{lastSeq}}...`;
          setTimeout(() => {{
            if (!finished) openSocket(true);
          }}, delayMs);
          return;
        }}
        finished = true;
        if (!acc) aMsg.body.textContent = "Connection dropped before completion.";
        appendRecoveryBar(aMsg, {{
          label: lastSeq > 0 ? `Socket dropped at #${{lastSeq}}` : "Connection dropped",
          model,
          localCmd,
          hfUrl,
          onRetry: () => runStreamTurn(model, aMsg),
        }});
        statusEl.textContent = "Disconnected";
        finishTurn();
      }};

      ws.onerror = handleDrop;
      ws.onclose = handleDrop;
    }}

    openSocket(false);
  }} catch (err) {{
    appendRecoveryBar(aMsg, {{
      label: "Stream error: " + String(err && err.message || err || "failed"),
      model,
      localCmd,
      hfUrl,
      onRetry: () => runStreamTurn(model, aMsg),
    }});
    statusEl.textContent = "Error";
    finishTurn();
  }}
}}

sendBtn.onclick = async () => {{
  const text = promptEl.value.trim();
  if (!text || activeBusy) return;
  const br = sendBtn.getBoundingClientRect();
  fx.shock(br.left + br.width / 2, br.top + br.height / 2, "#22d3ee");

  promptEl.value = "";
  promptEl.style.height = "24px";
  addMsg("user", text);
  historyMsgs.push({{ role: "user", content: text }});
  const model = sel.value || preferredModel;
  const aMsg = addMsg("assistant", "");
  await runStreamTurn(model, aMsg);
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


def render_verify_html(
    verification: dict[str, Any],
    *,
    token: str = "",
    public_base_url: str = "https://aichat.fyi",
    local_cmd: str = "",
    huggingface_url: str = "",
    hype_url: str | None = None,
    hype_label: str | None = None,
) -> str:
    """Stateless BIP-340 Schnorr proof verification card for `GET /v/<signed_token>`."""
    base = _html.escape(public_base_url.rstrip("/"))
    hype_nav = _hype_nav_html(hype_url, hype_label)
    valid = bool(verification.get("valid"))
    gw_match = bool(verification.get("gateway_match"))
    reason = str(verification.get("reason") or ("ok" if valid else "invalid"))
    claims = verification.get("claims") if isinstance(verification.get("claims"), dict) else {}

    model = str(claims.get("model") or "unknown")
    worker_id = str(claims.get("worker_id") or "unknown")
    rail = str(claims.get("rail") or "unknown")
    receipt_id = str(claims.get("receipt_id") or "none")
    prompt_sha = str(claims.get("prompt_sha256") or "")
    output_sha = str(claims.get("output_sha256") or "")
    gateway_pk = str(claims.get("gateway_pubkey") or "")
    sig_hex = str(verification.get("signature") or "")
    ttft_ms = int(claims.get("ttft_ms") or 0)
    tok_s = float(claims.get("tok_s") or 0.0)
    cost_sats = int(claims.get("cost_sats") or 0)
    prompt_toks = int(claims.get("prompt_tokens") or 0)
    comp_toks = int(claims.get("completion_tokens") or 0)
    ts_val = int(claims.get("ts") or 0)

    eff_local = local_cmd or (
        f"uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run {model}"
        if model != "unknown"
        else "uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run"
    )
    eff_hf = huggingface_url or (
        f"https://huggingface.co/{model}" if "/" in model else "https://huggingface.co/staccs"
    )
    safe_tok = _urlparse.quote(str(token or ""), safe="._-")
    proof_url = f"{public_base_url.rstrip('/')}/v/{safe_tok}" if safe_tok else public_base_url.rstrip("/")
    curl_cmd = (
        f"curl -s -X POST {public_base_url.rstrip('/')}/v1/receipts/verify "
        f"-H 'Content-Type: application/json' "
        f"-d '{{\"token\":\"{safe_tok}\"}}'"
    )

    badge_cls = "verdict ok" if valid else "verdict bad"
    badge_txt = "VERIFIED · BIP-340 SCHNORR" if valid else f"INVALID PROOF · {reason}"
    gw_note = "Gateway pubkey matched (stateless, zero DB)" if (valid and gw_match) else f"Check failed: {reason}"

    def _js_safe(v: Any) -> str:
        return (
            json.dumps(v, ensure_ascii=False)
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("&", "\\u0026")
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029")
        )

    safe_output_sha_js = _js_safe(output_sha.lower())
    safe_proof_url_js = _js_safe(proof_url)
    safe_local_cmd_js = _js_safe(eff_local)
    safe_curl_cmd_js = _js_safe(curl_cmd)
    safe_ts_js = _js_safe(ts_val)

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>aichat.fyi · Proof Verification</title>
<style>
  :root {{
    --bg:#07080d; --surface:rgba(15,17,26,0.92); --line:rgba(255,255,255,0.1);
    --line-hi:rgba(255,255,255,0.22); --fg:#ffffff; --subtle:#d1d5db; --muted:#8b93a7;
    --cyan:#22d3ee; --emerald:#34d399; --rose:#fb7185; --amber:#f59e0b;
    --spring:cubic-bezier(0.34, 1.56, 0.64, 1);
  }}
  * {{ box-sizing:border-box; }}
  body {{
    margin:0; min-height:100vh; display:flex; flex-direction:column;
    font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",sans-serif;
    background:
      radial-gradient(54% 46% at 18% 18%, rgba(52,211,153,0.1), transparent 70%),
      radial-gradient(54% 46% at 84% 20%, rgba(34,211,238,0.1), transparent 70%),
      var(--bg);
    color:var(--fg); -webkit-font-smoothing:antialiased;
  }}
  header {{
    height:52px; display:flex; align-items:center; justify-content:space-between;
    padding:0 22px; border-bottom:1px solid var(--line);
    background:rgba(7,8,13,0.62); backdrop-filter:blur(14px);
  }}
  .brand {{ display:inline-flex; align-items:center; gap:8px; font-weight:600; font-size:14.5px; color:var(--fg); text-decoration:none; }}
  .orb {{ width:8px; height:8px; border-radius:999px; background:#34d399; box-shadow:0 0 10px rgba(52,211,153,0.85); }}
  nav {{ display:flex; gap:20px; }}
  nav a {{ color:var(--muted); text-decoration:none; font-size:13.5px; }}
  nav a:hover {{ color:var(--fg); }}
  main {{ flex:1; width:100%; max-width:740px; margin:24px auto; padding:0 16px 36px; display:flex; flex-direction:column; gap:14px; }}
  .card {{
    background:var(--surface); backdrop-filter:blur(18px);
    border:1px solid var(--line); border-radius:18px; padding:22px;
    box-shadow:0 16px 48px rgba(0,0,0,0.42); display:flex; flex-direction:column; gap:16px;
  }}
  .top {{ display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; }}
  .verdict {{
    display:inline-flex; align-items:center; gap:8px;
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; font-weight:700;
    padding:6px 13px; border-radius:999px; letter-spacing:0.03em;
  }}
  .verdict.ok {{ color:#6ee7b7; background:rgba(52,211,153,0.14); border:1px solid rgba(52,211,153,0.5); box-shadow:0 0 22px rgba(52,211,153,0.22); }}
  .verdict.bad {{ color:#fda4af; background:rgba(251,113,133,0.14); border:1px solid rgba(251,113,133,0.5); }}
  .vdot {{ width:8px; height:8px; border-radius:999px; background:currentColor; box-shadow:0 0 10px currentColor; }}
  .sub-note {{ font-size:12px; color:var(--muted); }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(135px, 1fr)); gap:10px; }}
  .kpi {{
    background:rgba(7,8,13,0.75); border:1px solid var(--line); border-radius:12px; padding:11px 13px;
    display:flex; flex-direction:column; gap:3px;
  }}
  .kpi .lbl {{ font-size:11px; text-transform:uppercase; letter-spacing:0.05em; color:var(--muted); }}
  .kpi .val {{ font-size:20px; font-weight:700; letter-spacing:-0.02em; color:#ffffff; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }}
  .kpi .val.em {{ color:#6ee7b7; }}
  .kpi .val.cy {{ color:#67e8f9; }}
  .meta-pills {{ display:flex; flex-wrap:wrap; gap:7px; }}
  .pill {{
    font-size:12px; color:var(--subtle); background:rgba(255,255,255,0.04);
    border:1px solid var(--line); border-radius:999px; padding:4px 10px;
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
  }}
  .hashes {{ display:flex; flex-direction:column; gap:7px; }}
  .hrow {{
    display:flex; align-items:center; justify-content:space-between; gap:10px;
    background:rgba(7,8,13,0.78); border:1px solid var(--line); border-radius:10px; padding:8px 11px;
  }}
  .hrow .hk {{ font-size:11.5px; color:var(--muted); flex-shrink:0; min-width:118px; }}
  .hrow code {{
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11.5px; color:#a5f3fc;
    overflow:hidden; text-overflow:ellipsis; white-space:nowrap; min-width:0; flex:1;
  }}
  .checker {{
    background:rgba(7,8,13,0.65); border:1px solid var(--line); border-radius:12px; padding:12px;
    display:flex; flex-direction:column; gap:8px;
  }}
  .checker-head {{ display:flex; align-items:center; justify-content:space-between; gap:8px; font-size:12px; color:var(--subtle); }}
  textarea#checkOut {{
    width:100%; min-height:58px; resize:vertical; background:rgba(15,17,26,0.9);
    border:1px solid var(--line); border-radius:9px; padding:8px 10px;
    color:var(--fg); font:inherit; font-size:13px; outline:none;
  }}
  textarea#checkOut:focus {{ border-color:rgba(34,211,238,0.5); }}
  .chk-badge {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11.5px; font-weight:700; color:var(--muted); }}
  .chk-badge.match {{ color:#6ee7b7; }}
  .chk-badge.miss {{ color:#fda4af; }}
  .cta-row {{ display:flex; align-items:center; gap:9px; flex-wrap:wrap; }}
  .cta-primary {{
    display:inline-flex; align-items:center; justify-content:center;
    background:linear-gradient(135deg, #ffffff 0%, #e0f2fe 100%); color:#05060a;
    font-weight:700; font-size:13.5px; text-decoration:none; padding:9px 16px; border-radius:999px;
    box-shadow:0 0 20px rgba(34,211,238,0.28);
    transition:transform 180ms var(--spring);
  }}
  .cta-primary:hover {{ transform:translateY(-1px) scale(1.02); }}
  .cta-btn, .cta-link {{
    font:inherit; font-size:12.5px; color:var(--subtle); background:rgba(255,255,255,0.04);
    border:1px solid var(--line); border-radius:999px; padding:8px 13px;
    cursor:pointer; text-decoration:none;
    transition:border-color 140ms ease, color 140ms ease, transform 180ms var(--spring);
  }}
  .cta-btn:hover, .cta-link:hover {{ color:#ffffff; border-color:rgba(34,211,238,0.5); transform:translateY(-1px); }}
  .cta-btn.copied {{ color:#6ee7b7; border-color:rgba(52,211,153,0.65); background:rgba(52,211,153,0.14); }}
  .disclosure {{ font-size:11.5px; color:var(--muted); line-height:1.45; }}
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
  <section class="card">
    <div class="top">
      <span class="{badge_cls}"><span class="vdot"></span><span>{_html.escape(badge_txt)}</span></span>
      <span class="sub-note">{_html.escape(gw_note)}</span>
    </div>
    <div class="kpis">
      <div class="kpi"><span class="lbl">TTFT</span><span class="val cy">{ttft_ms} ms</span></div>
      <div class="kpi"><span class="lbl">Speed</span><span class="val em">{tok_s:.1f} tok/s</span></div>
      <div class="kpi"><span class="lbl">Cost</span><span class="val">{cost_sats} sats</span></div>
      <div class="kpi"><span class="lbl">Tokens</span><span class="val">{comp_toks} / {prompt_toks}</span></div>
    </div>
    <div class="meta-pills">
      <span class="pill">model: {_html.escape(model)}</span>
      <span class="pill">worker: {_html.escape(worker_id)}</span>
      <span class="pill">rail: {_html.escape(rail)}</span>
      <span class="pill">id: {_html.escape(receipt_id)}</span>
      <span class="pill" id="tsPill">ts: {ts_val}</span>
    </div>
    <div class="hashes">
      <div class="hrow"><span class="hk">Prompt SHA-256</span><code>{_html.escape(prompt_sha or "n/a")}</code></div>
      <div class="hrow"><span class="hk">Output SHA-256</span><code>{_html.escape(output_sha or "n/a")}</code></div>
      <div class="hrow"><span class="hk">Gateway Pubkey</span><code>{_html.escape(gateway_pk or "n/a")}</code></div>
      <div class="hrow"><span class="hk">BIP-340 Sig</span><code>{_html.escape(sig_hex or "n/a")}</code></div>
    </div>
    <div class="checker">
      <div class="checker-head">
        <span>Offline Output Hash Check (WebCrypto SHA-256 in browser)</span>
        <span class="chk-badge" id="chkStatus">Paste output text to verify</span>
      </div>
      <textarea id="checkOut" placeholder="Paste reply text to verify SHA-256 matches Output SHA-256 locally..."></textarea>
    </div>
    <div class="cta-row">
      <a class="cta-primary" href="/">Chat on aichat.fyi</a>
      <button type="button" class="cta-btn" id="cpProof">Copy Proof URL</button>
      <button type="button" class="cta-btn" id="cpLocal">Run Local ($0)</button>
      <button type="button" class="cta-btn" id="cpCurl">Copy Offline Verify curl</button>
      <a class="cta-link" href="{_html.escape(eff_hf, quote=True)}" target="_blank" rel="noopener">HF Weights</a>
      <a class="cta-link" href="{base}/v1/receipts/pubkey" target="_blank" rel="noopener">Pubkey JSON</a>
    </div>
    <div class="disclosure">Stateless proof token: signed with gateway BIP-340 secp256k1 key, stored nowhere on server, verifiable offline and across restarts. Proves gateway telemetry &amp; content hashes, not remote hardware attestation.</div>
  </section>
</main>
{CREDITS_HTML}
<script>
const EXPECTED_OUTPUT_SHA = {safe_output_sha_js};
const PROOF_URL = {safe_proof_url_js};
const LOCAL_CMD = {safe_local_cmd_js};
const CURL_CMD = {safe_curl_cmd_js};
const TS_VAL = {safe_ts_js};

const tsEl = document.getElementById("tsPill");
if (tsEl && TS_VAL > 0) {{
  try {{ tsEl.textContent = "utc: " + new Date(TS_VAL * 1000).toISOString().replace(".000Z", "Z"); }} catch (_e) {{}}
}}

function bindCopy(id, val, label) {{
  const btn = document.getElementById(id);
  if (!btn) return;
  btn.onclick = () => {{
    if (navigator.clipboard) navigator.clipboard.writeText(val).catch(() => {{}});
    btn.classList.add("copied");
    btn.textContent = "\\u2713 Copied";
    setTimeout(() => {{ btn.classList.remove("copied"); btn.textContent = label; }}, 1400);
  }};
}}
bindCopy("cpProof", PROOF_URL, "Copy Proof URL");
bindCopy("cpLocal", LOCAL_CMD, "Run Local ($0)");
bindCopy("cpCurl", CURL_CMD, "Copy Offline Verify curl");

const chkInput = document.getElementById("checkOut");
const chkStatus = document.getElementById("chkStatus");
if (chkInput && chkStatus && EXPECTED_OUTPUT_SHA) {{
  chkInput.addEventListener("input", async () => {{
    const txt = chkInput.value;
    if (!txt) {{
      chkStatus.className = "chk-badge";
      chkStatus.textContent = "Paste output text to verify";
      return;
    }}
    try {{
      const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(txt));
      const hex = Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
      if (hex === EXPECTED_OUTPUT_SHA) {{
        chkStatus.className = "chk-badge match";
        chkStatus.textContent = "SHA-256 MATCH \\u2713";
      }} else {{
        chkStatus.className = "chk-badge miss";
        chkStatus.textContent = "MISMATCH (" + hex.slice(0, 12) + "...)";
      }}
    }} catch (_e) {{
      chkStatus.className = "chk-badge";
      chkStatus.textContent = "WebCrypto unavailable";
    }}
  }});
}}
</script>
</body>
</html>
"""


def _safe_json_for_script(obj: Any) -> str:
    return (
        json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_receipt_html(
    receipt: dict[str, Any] | None,
    verification: dict[str, Any] | None,
    *,
    public_base_url: str = "https://aichat.fyi",
    missing_id: str = "",
    hype_url: str | None = None,
    hype_label: str | None = None,
) -> str:
    """Clean, OG-tagged cryptographic completion receipt verification card for GET /r/<receipt_id>."""
    base = public_base_url.rstrip("/")
    base_esc = _html.escape(base, quote=True)
    hype_nav = _hype_nav_html(hype_url, hype_label)

    if receipt is None:
        miss_esc = _html.escape(str(missing_id or "unknown"), quote=True)
        return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Receipt Not Found · aichat.fyi</title>
<meta property="og:type" content="website" />
<meta property="og:site_name" content="aichat.fyi" />
<meta property="og:title" content="Receipt Not Found · aichat.fyi" />
<meta property="og:description" content="No completion receipt found for {miss_esc}." />
<style>
  :root {{ --bg:#07080d; --surface:rgba(15,17,26,0.9); --line:rgba(255,255,255,0.1); --fg:#ffffff; --muted:#8b93a7; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; min-height:100vh; display:flex; flex-direction:column; background:var(--bg); color:var(--fg); font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",sans-serif; }}
  header {{ height:52px; display:flex; align-items:center; justify-content:space-between; padding:0 22px; border-bottom:1px solid var(--line); background:rgba(7,8,13,0.65); }}
  .brand {{ display:inline-flex; align-items:center; gap:8px; font-weight:600; font-size:14.5px; color:var(--fg); text-decoration:none; }}
  .orb {{ width:8px; height:8px; border-radius:999px; background:#34d399; box-shadow:0 0 10px rgba(52,211,153,0.85); }}
  nav {{ display:flex; gap:20px; }}
  nav a {{ color:var(--muted); text-decoration:none; font-size:13.5px; }}
  nav a:hover {{ color:var(--fg); }}
  main {{ flex:1; display:flex; align-items:center; justify-content:center; padding:24px 16px; }}
  .card {{ max-width:460px; width:100%; background:var(--surface); border:1px solid var(--line); border-radius:16px; padding:26px; text-align:center; display:flex; flex-direction:column; gap:14px; }}
  h1 {{ margin:0; font-size:20px; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:#fda4af; background:rgba(251,113,133,0.1); border:1px solid rgba(251,113,133,0.3); padding:3px 8px; border-radius:8px; }}
  a.cta {{ display:inline-flex; align-items:center; justify-content:center; padding:11px 16px; border-radius:11px; background:#ffffff; color:#05060a; font-weight:700; text-decoration:none; font-size:14px; }}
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
  <section class="card">
    <h1>Receipt Not Found</h1>
    <div><code>{miss_esc}</code></div>
    <a class="cta" href="/">Chat on aichat.fyi</a>
  </section>
</main>
{CREDITS_HTML}
</body>
</html>
"""

    rid = str(receipt.get("receipt_id") or "")
    rid_esc = _html.escape(rid, quote=True)
    model = str(receipt.get("model") or "")
    short_model = model.split("/")[-1].replace("-GGUF", "").replace("-Qwencoin", "")
    short_model_esc = _html.escape(short_model or model, quote=True)
    hf_repo = str(receipt.get("hf_repo") or model)
    hf_url = f"https://huggingface.co/{_urlparse.quote(hf_repo, safe='/')}"
    worker_id = str(receipt.get("worker_id") or "")
    worker_esc = _html.escape(worker_id, quote=True)
    rail = str(receipt.get("rail") or "")
    rail_esc = _html.escape(rail, quote=True)
    cost_sats = int(receipt.get("cost_sats") or 0)
    ttft_ms = int(receipt.get("ttft_ms") or 0)
    tps = round(float(receipt.get("tps") or 0.0), 1)
    comp_tokens = int(receipt.get("completion_tokens") or 0)
    ts_int = int(receipt.get("timestamp") or receipt.get("created_at") or 0)
    try:
        iso_ts = _datetime.datetime.fromtimestamp(ts_int, tz=_datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        iso_ts = str(ts_int)

    resp_text = str(receipt.get("response_text") or "")
    # Sanitize preview for OG description (strip em/en dashes and newlines)
    og_preview_raw = " ".join(resp_text.replace("\u2014", "-").replace("\u2013", "-").split())[:160]
    if not og_preview_raw:
        og_preview_raw = f"Signed inference proof on {short_model} ({ttft_ms}ms TTFT, {tps} tok/s)."
    og_title = f"Verified Proof · {short_model} · {tps} tok/s · {ttft_ms}ms TTFT"
    og_title_esc = _html.escape(og_title.replace("\u2014", "-").replace("\u2013", "-"), quote=True)
    og_desc_esc = _html.escape(og_preview_raw, quote=True)
    permalink = f"{base}/r/{rid}"
    permalink_esc = _html.escape(permalink, quote=True)

    verified = bool((verification or {}).get("verified"))
    ver_cls = "ok" if verified else "fail"
    ver_label = "Verified BIP-340 + HMAC" if verified else "Verification Failed"

    prompt_hash_esc = _html.escape(str(receipt.get("prompt_hash") or ""), quote=True)
    resp_hash_esc = _html.escape(str(receipt.get("response_hash") or ""), quote=True)
    payload_hash_esc = _html.escape(str(receipt.get("payload_hash") or ""), quote=True)
    pubkey_esc = _html.escape(str(receipt.get("signer_pubkey") or ""), quote=True)
    bip340_sig_esc = _html.escape(str(receipt.get("bip340_sig") or receipt.get("signature") or ""), quote=True)
    hmac_sig_esc = _html.escape(str(receipt.get("hmac_sig") or ""), quote=True)
    resp_text_esc = _html.escape(resp_text)

    receipt_script_json = _safe_json_for_script(receipt)
    verify_script_json = _safe_json_for_script(verification or {})

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{og_title_esc} · aichat.fyi</title>
<meta property="og:type" content="article" />
<meta property="og:site_name" content="aichat.fyi" />
<meta property="og:title" content="{og_title_esc}" />
<meta property="og:description" content="{og_desc_esc}" />
<meta property="og:url" content="{permalink_esc}" />
<meta name="twitter:card" content="summary" />
<meta name="twitter:title" content="{og_title_esc}" />
<meta name="twitter:description" content="{og_desc_esc}" />
<style>
  :root {{
    --bg:#07080d; --surface:rgba(15,17,26,0.92); --line:rgba(255,255,255,0.1);
    --line-hi:rgba(255,255,255,0.22); --fg:#ffffff; --subtle:#d1d5db; --muted:#8b93a7;
    --cyan:#22d3ee; --violet:#a78bfa; --emerald:#34d399; --amber:#f59e0b; --rose:#fb7185;
    --spring:cubic-bezier(0.34, 1.56, 0.64, 1);
  }}
  * {{ box-sizing:border-box; }}
  body {{
    margin:0; min-height:100vh; display:flex; flex-direction:column;
    font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",sans-serif;
    background:
      radial-gradient(56% 42% at 18% 12%, rgba(34,211,238,0.1), transparent 70%),
      radial-gradient(50% 42% at 84% 18%, rgba(52,211,153,0.09), transparent 70%),
      var(--bg);
    color:var(--fg); -webkit-font-smoothing:antialiased;
  }}
  header {{
    height:52px; display:flex; align-items:center; justify-content:space-between;
    padding:0 22px; border-bottom:1px solid var(--line);
    background:rgba(7,8,13,0.62); backdrop-filter:blur(14px); position:sticky; top:0; z-index:10;
  }}
  .brand {{ display:inline-flex; align-items:center; gap:8px; font-weight:600; font-size:14.5px; color:var(--fg); text-decoration:none; }}
  .orb {{ width:8px; height:8px; border-radius:999px; background:var(--emerald); box-shadow:0 0 10px rgba(52,211,153,0.85); }}
  nav {{ display:flex; gap:20px; }}
  nav a {{ color:var(--muted); text-decoration:none; font-size:13.5px; transition:color 140ms ease; }}
  nav a:hover {{ color:var(--fg); }}
  main {{ flex:1; width:100%; max-width:780px; margin:28px auto; padding:0 16px 40px; display:flex; flex-direction:column; gap:14px; }}
  .card {{
    background:var(--surface); backdrop-filter:blur(18px);
    border:1px solid var(--line); border-radius:16px; padding:20px;
    box-shadow:0 16px 44px rgba(0,0,0,0.42);
  }}
  .top-head {{ display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap; margin-bottom:14px; }}
  .badge {{
    display:inline-flex; align-items:center; gap:6px; font-size:12px; font-weight:700;
    padding:5px 11px; border-radius:999px; letter-spacing:0.01em;
  }}
  .badge.ok {{ color:#6ee7b7; background:rgba(52,211,153,0.14); border:1px solid rgba(52,211,153,0.48); box-shadow:0 0 16px rgba(52,211,153,0.2); }}
  .badge.fail {{ color:#fda4af; background:rgba(251,113,133,0.14); border:1px solid rgba(251,113,133,0.48); }}
  .rid-meta {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:var(--muted); }}
  .pills {{ display:flex; flex-wrap:wrap; gap:7px; margin-bottom:16px; }}
  .pill {{
    display:inline-flex; align-items:center; gap:5px;
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px;
    padding:4px 10px; border-radius:999px; background:rgba(255,255,255,0.04); border:1px solid var(--line); color:var(--subtle);
    text-decoration:none;
  }}
  .pill.model {{ color:#ffffff; border-color:rgba(255,255,255,0.2); }}
  .pill.worker {{ color:#a5f3fc; border-color:rgba(34,211,238,0.32); background:rgba(34,211,238,0.08); }}
  .pill.ttft {{ color:#ddd6fe; border-color:rgba(167,139,250,0.32); background:rgba(167,139,250,0.08); }}
  .pill.speed {{ color:#6ee7b7; border-color:rgba(52,211,153,0.34); background:rgba(52,211,153,0.09); }}
  .pill.cost {{ color:#fde68a; border-color:rgba(245,158,11,0.32); background:rgba(245,158,11,0.08); }}
  .actions {{ display:flex; align-items:center; gap:8px; flex-wrap:wrap; }}
  button.primary-cta {{
    font:inherit; font-size:13.5px; font-weight:700; color:#05060a;
    background:linear-gradient(135deg, #ffffff 0%, #a7f3d0 100%);
    border:none; border-radius:10px; padding:9px 16px; cursor:pointer;
    box-shadow:0 0 22px rgba(52,211,153,0.32);
    transition:transform 180ms var(--spring), box-shadow 160ms ease;
  }}
  button.primary-cta:hover {{ transform:translateY(-1px) scale(1.02); box-shadow:0 0 30px rgba(52,211,153,0.52); }}
  button.sec-btn, a.sec-btn {{
    font:inherit; font-size:12.5px; color:var(--subtle); background:rgba(255,255,255,0.04);
    border:1px solid var(--line); border-radius:10px; padding:8px 12px; cursor:pointer; text-decoration:none;
    transition:border-color 140ms ease, color 140ms ease, transform 180ms var(--spring);
  }}
  button.sec-btn:hover, a.sec-btn:hover {{ color:var(--fg); border-color:rgba(34,211,238,0.5); transform:translateY(-1px); }}
  button.sec-btn.copied {{ color:#6ee7b7; border-color:rgba(52,211,153,0.65); background:rgba(52,211,153,0.14); }}
  .checks {{ display:flex; flex-wrap:wrap; gap:6px; margin-top:12px; }}
  .chk {{
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11.5px;
    padding:3px 9px; border-radius:999px; border:1px solid var(--line); color:var(--muted);
  }}
  .chk.pass {{ color:#6ee7b7; border-color:rgba(52,211,153,0.42); background:rgba(52,211,153,0.1); }}
  .chk.fail {{ color:#fda4af; border-color:rgba(251,113,133,0.45); background:rgba(251,113,133,0.12); }}
  .resp-body {{
    font-size:15px; line-height:1.65; color:#f3f4f6; white-space:pre-wrap;
    word-break:break-word; overflow-wrap:anywhere; margin:0;
  }}
  .proof-grid {{ display:grid; grid-template-columns:130px 1fr; gap:8px 12px; align-items:center; font-size:12px; }}
  .proof-k {{ color:var(--muted); font-weight:600; }}
  .proof-v {{
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11.5px; color:var(--subtle);
    background:rgba(7,8,13,0.85); border:1px solid var(--line); border-radius:8px; padding:5px 8px;
    overflow-x:auto; white-space:nowrap;
  }}
  @media (max-width: 600px) {{
    .proof-grid {{ grid-template-columns:1fr; gap:4px; }}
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
  <section class="card">
    <div class="top-head">
      <span class="badge {ver_cls}" id="verBadge">{ver_label}</span>
      <span class="rid-meta">{rid_esc} · {_html.escape(iso_ts)}</span>
    </div>
    <div class="pills">
      <a class="pill model" href="{_html.escape(hf_url, quote=True)}" target="_blank" rel="noopener">{short_model_esc}</a>
      <span class="pill worker">{worker_esc}</span>
      <span class="pill ttft">{ttft_ms}ms TTFT</span>
      <span class="pill speed">{tps} tok/s</span>
      <span class="pill cost">{cost_sats} sats · {rail_esc}</span>
      <span class="pill">{comp_tokens} tok</span>
    </div>
    <div class="actions">
      <button type="button" class="primary-cta" id="verifyBtn">Verify Proof</button>
      <button type="button" class="sec-btn" id="copyLinkBtn">Copy Link</button>
      <a class="sec-btn" href="/r/{rid_esc}.json">JSON</a>
      <a class="sec-btn" href="{base_esc}/">Chat Free</a>
    </div>
    <div class="checks" id="checkList"></div>
  </section>

  <section class="card">
    <div class="resp-body" id="respBody">{resp_text_esc}</div>
  </section>

  <section class="card">
    <div class="proof-grid">
      <div class="proof-k">Prompt SHA-256</div><div class="proof-v">{prompt_hash_esc}</div>
      <div class="proof-k">Response SHA-256</div><div class="proof-v">{resp_hash_esc}</div>
      <div class="proof-k">Canonical Digest</div><div class="proof-v">{payload_hash_esc}</div>
      <div class="proof-k">BIP-340 Pubkey</div><div class="proof-v">{pubkey_esc}</div>
      <div class="proof-k">BIP-340 Sig</div><div class="proof-v">{bip340_sig_esc}</div>
      <div class="proof-k">Gateway HMAC</div><div class="proof-v">{hmac_sig_esc}</div>
    </div>
  </section>
</main>
{CREDITS_HTML}
<script>
const RECEIPT = {receipt_script_json};
const INITIAL_VERIFY = {verify_script_json};
const verifyBtn = document.getElementById("verifyBtn");
const copyLinkBtn = document.getElementById("copyLinkBtn");
const verBadge = document.getElementById("verBadge");
const checkList = document.getElementById("checkList");

function addCheckPill(ok, label) {{
  const s = document.createElement("span");
  s.className = "chk " + (ok ? "pass" : "fail");
  s.textContent = (ok ? "\\u2713 " : "\\u2717 ") + label;
  checkList.appendChild(s);
}}

function renderChecks(ver, localRespOk) {{
  while (checkList.firstChild) checkList.removeChild(checkList.firstChild);
  const c = (ver && ver.checks) || {{}};
  if (localRespOk !== null) addCheckPill(localRespOk, "Browser SHA-256");
  addCheckPill(Boolean(c.response_hash_ok), "Response Hash");
  addCheckPill(Boolean(c.payload_hash_ok), "Canonical Digest");
  addCheckPill(Boolean(c.bip340_sig_ok), "BIP-340 Schnorr");
  if (c.hmac_sig_ok !== undefined) addCheckPill(Boolean(c.hmac_sig_ok), "Gateway HMAC");
}}

async function sha256HexBrowser(str) {{
  if (window.crypto && crypto.subtle) {{
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(str || "")));
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
  }}
  return null;
}}

renderChecks(INITIAL_VERIFY, null);

copyLinkBtn.onclick = () => {{
  const url = `${{location.origin}}/r/${{RECEIPT.receipt_id}}`;
  if (navigator.clipboard) navigator.clipboard.writeText(url).catch(() => {{}});
  copyLinkBtn.classList.add("copied");
  copyLinkBtn.textContent = "\\u2713 Copied";
  setTimeout(() => {{
    copyLinkBtn.classList.remove("copied");
    copyLinkBtn.textContent = "Copy Link";
  }}, 1500);
}};

verifyBtn.onclick = async () => {{
  verifyBtn.disabled = true;
  verifyBtn.textContent = "Verifying...";
  try {{
    const localHash = await sha256HexBrowser(RECEIPT.response_text || "");
    const localRespOk = localHash === null ? null : (localHash === String(RECEIPT.response_hash || "").toLowerCase());
    const resp = await fetch(`/r/${{encodeURIComponent(RECEIPT.receipt_id)}}/verify`, {{ cache: "no-store" }});
    const data = await resp.json();
    const allOk = Boolean(data.verified) && (localRespOk === null || localRespOk);
    verBadge.className = "badge " + (allOk ? "ok" : "fail");
    verBadge.textContent = allOk ? "\\u2713 Verified Live (BIP-340 + HMAC)" : "\\u2717 Verification Failed";
    renderChecks(data, localRespOk);
    verifyBtn.textContent = allOk ? "\\u2713 Verified" : "Check Failed";
  }} catch (_err) {{
    verifyBtn.textContent = "Retry Verify";
  }} finally {{
    verifyBtn.disabled = false;
  }}
}};
</script>
</body>
</html>
"""
