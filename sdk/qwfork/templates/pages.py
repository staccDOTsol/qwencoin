"""Explorer & Pages templates (server.py, config.json, index.html, superchain.json)."""
from __future__ import annotations

import html
import json


STABLE_ROUTES = (
    "/post/<N>",
    "/graph/id/<KEY>",
    "/graph/relay",
    "/graph/relay.json",
    "/d/<kind>/<ref>",
    "/chain/header/<height|hash>",
    "/graph/superchain.json",
)


EXPLORER_CSS = """\
:root {
  /* Obsidian Dark (Default) */
  --bg: #0b0c0e;
  --surface: #131519;
  --card: #131519;
  --surface-2: #1a1d24;
  --input: #1a1d24;
  --hover: #171a20;
  --navhover: rgba(255, 255, 255, 0.06);

  /* Ink */
  --fg: #f1f3f5;
  --fg-2: #c8cdd5;
  --dim: #8a93a2;

  /* Hairlines */
  --line: rgba(255, 255, 255, 0.09);
  --line-strong: rgba(255, 255, 255, 0.17);
  --spine: rgba(255, 255, 255, 0.16);

  /* Semantic Accents */
  --acc: #38bdf8;
  --acc-h: #0ea5e9;
  --acc-tint: rgba(56, 189, 248, 0.12);
  --ok: #10b981;
  --ok-tint: rgba(16, 185, 129, 0.12);
  --gold: #eab308;
  --gold-tint: rgba(234, 179, 8, 0.12);
  --warn: #f59e0b;
  --warn-tint: rgba(245, 158, 11, 0.12);
  --bad: #f43f5e;
  --bad-tint: rgba(244, 63, 94, 0.12);
  --pink: #ec4899;

  /* Chrome & Controls */
  --glass: rgba(11, 12, 14, 0.84);
  --btn-fg: #0b0c0e;
  --btn-bg: #f1f3f5;
  --btn-bg-h: #dde2e8;

  /* Typography & Geometry */
  --font-sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Monaco, Consolas, monospace;
  --r-sm: 8px;
  --r-md: 12px;
  --r-lg: 16px;
  --r-pill: 999px;
}

@media (prefers-color-scheme: light) {
  html:not([data-theme="dark"]) {
    --bg: #fafafa;
    --surface: #ffffff;
    --card: #ffffff;
    --surface-2: #f2f4f7;
    --input: #f2f4f7;
    --hover: #f4f6f8;
    --navhover: rgba(15, 23, 42, 0.06);
    --fg: #0f172a;
    --fg-2: #334155;
    --dim: #5b6678;
    --line: rgba(15, 23, 42, 0.09);
    --line-strong: rgba(15, 23, 42, 0.18);
    --spine: rgba(15, 23, 42, 0.18);
    --acc: #0284c7;
    --acc-h: #0369a1;
    --acc-tint: rgba(2, 132, 199, 0.09);
    --ok: #059669;
    --ok-tint: rgba(5, 150, 105, 0.10);
    --gold: #a16207;
    --gold-tint: rgba(161, 98, 7, 0.10);
    --warn: #b45309;
    --warn-tint: rgba(180, 83, 9, 0.10);
    --bad: #e11d48;
    --bad-tint: rgba(225, 29, 72, 0.10);
    --pink: #db2777;
    --glass: rgba(250, 250, 250, 0.88);
    --btn-fg: #ffffff;
    --btn-bg: #0f172a;
    --btn-bg-h: #1e293b;
  }
}

html[data-theme="light"] {
  --bg: #fafafa;
  --surface: #ffffff;
  --card: #ffffff;
  --surface-2: #f2f4f7;
  --input: #f2f4f7;
  --hover: #f4f6f8;
  --navhover: rgba(15, 23, 42, 0.06);
  --fg: #0f172a;
  --fg-2: #334155;
  --dim: #5b6678;
  --line: rgba(15, 23, 42, 0.09);
  --line-strong: rgba(15, 23, 42, 0.18);
  --spine: rgba(15, 23, 42, 0.18);
  --acc: #0284c7;
  --acc-h: #0369a1;
  --acc-tint: rgba(2, 132, 199, 0.09);
  --ok: #059669;
  --ok-tint: rgba(5, 150, 105, 0.10);
  --gold: #a16207;
  --gold-tint: rgba(161, 98, 7, 0.10);
  --warn: #b45309;
  --warn-tint: rgba(180, 83, 9, 0.10);
  --bad: #e11d48;
  --bad-tint: rgba(225, 29, 72, 0.10);
  --pink: #db2777;
  --glass: rgba(250, 250, 250, 0.88);
  --btn-fg: #ffffff;
  --btn-bg: #0f172a;
  --btn-bg-h: #1e293b;
}

* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: var(--bg);
  color: var(--fg);
  font: 15.5px/1.62 var(--font-sans);
  -webkit-font-smoothing: antialiased;
  text-rendering: optimizeLegibility;
}
a { color: var(--acc); text-decoration: none; }
a:hover { color: var(--acc-h); text-decoration: underline; }
.mono, code, .num {
  font-family: var(--font-mono);
  font-size: 13px;
  line-height: 1.45;
  font-variant-numeric: tabular-nums;
}
code {
  background: var(--surface-2);
  border: 1px solid var(--line);
  border-radius: 6px;
  padding: 2px 6px;
  word-break: break-all;
  color: var(--fg);
}
.dim { color: var(--dim); }
.fg2 { color: var(--fg-2); }
.x-sub { font-size: 12px; }
.x-att-row { margin-top: 14px; }
.x-mb-sm { margin-bottom: 10px; }
.x-id-h1 { margin: 0 0 8px; font-size: 22px; line-height: 1.25; }
.x-sec-h2 { margin: 0 0 8px; font-size: 16px; line-height: 1.3; }
.x-note { margin: 6px 0 0; font-size: 13px; }
.x-empty { margin: 6px 0 0; }
.x-post-preview { margin-top: 4px; }

/* Sticky Glass Top Bar */
.x-topbar {
  position: sticky;
  top: 0;
  z-index: 20;
  background: var(--glass);
  backdrop-filter: blur(12px);
  -webkit-backdrop-filter: blur(12px);
  border-bottom: 1px solid var(--line);
}
.x-topbar-in {
  max-width: 960px;
  margin: 0 auto;
  padding: 12px 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.x-brand {
  display: flex;
  align-items: center;
  gap: 10px;
  color: var(--fg);
  font-weight: 650;
  letter-spacing: -0.015em;
  text-decoration: none;
}
.x-brand:hover { text-decoration: none; color: var(--fg); }
.x-ticker-pill {
  font-family: var(--font-mono);
  font-size: 12px;
  font-weight: 600;
  padding: 2px 9px;
  border-radius: var(--r-pill);
  border: 1px solid var(--line-strong);
  background: var(--surface-2);
  color: var(--gold);
}
.x-nav {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-wrap: wrap;
}
.x-nav a {
  color: var(--fg-2);
  font-size: 13.5px;
  font-weight: 500;
  padding: 6px 11px;
  border-radius: var(--r-sm);
  transition: background 0.15s ease, color 0.15s ease;
}
.x-nav a:hover, .x-nav a.active {
  background: var(--navhover);
  color: var(--fg);
  text-decoration: none;
}
.x-theme-btn, .x-copy-btn {
  appearance: none;
  border: 1px solid var(--line-strong);
  background: var(--surface);
  color: var(--fg-2);
  font: 500 12.5px/1 var(--font-sans);
  padding: 7px 12px;
  border-radius: var(--r-pill);
  cursor: pointer;
  transition: background 0.15s ease, color 0.15s ease, border-color 0.15s ease;
}
.x-theme-btn:hover, .x-copy-btn:hover {
  background: var(--hover);
  color: var(--fg);
}
.x-btn {
  appearance: none;
  border: 1px solid transparent;
  background: var(--btn-bg);
  color: var(--btn-fg);
  font: 600 13.5px/1 var(--font-sans);
  padding: 10px 15px;
  border-radius: var(--r-sm);
  cursor: pointer;
  white-space: nowrap;
}
.x-btn:hover { background: var(--btn-bg-h); }

/* Main Container */
.wrap {
  max-width: 960px;
  margin: 0 auto;
  padding: 28px 20px 72px;
}
.x-reading { max-width: 660px; }

/* Hero & Status Pills */
.x-hero {
  padding-bottom: 22px;
  margin-bottom: 24px;
  border-bottom: 1px solid var(--line);
}
.x-hero h1 {
  margin: 0 0 8px;
  font-size: 26px;
  line-height: 1.25;
  letter-spacing: -0.02em;
}
.x-purpose {
  margin: 0 0 14px;
  max-width: 660px;
  color: var(--fg-2);
  font-size: 15.5px;
}
.x-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.pill, .x-honest-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: var(--r-pill);
  font: 500 12px/1.3 var(--font-mono);
  border: 1px solid var(--line-strong);
  background: var(--surface);
  color: var(--fg-2);
}
.pill.ok, .x-honest-badge.live, .x-honest-badge.nocustody {
  color: var(--ok);
  background: var(--ok-tint);
  border-color: rgba(16, 185, 129, 0.35);
}
.pill.warn, .x-honest-badge.unfunded, .x-honest-badge.fixture, .x-honest-badge.singlekey {
  color: var(--warn);
  background: var(--warn-tint);
  border-color: rgba(245, 158, 11, 0.35);
}
.pill.bad {
  color: var(--bad);
  background: var(--bad-tint);
  border-color: rgba(244, 63, 94, 0.35);
}
.pill.acc {
  color: var(--acc);
  background: var(--acc-tint);
  border-color: rgba(56, 189, 248, 0.35);
}
.pill.gold {
  color: var(--gold);
  background: var(--gold-tint);
  border-color: rgba(234, 179, 8, 0.35);
}

/* Three Front Doors */
.x-doors {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 16px;
  margin-bottom: 24px;
}
.x-door {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: var(--r-lg);
  padding: 20px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.x-door-kicker {
  font: 600 11.5px/1 var(--font-mono);
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--dim);
}
.x-door h2 {
  margin: 0;
  font-size: 17px;
  line-height: 1.3;
  letter-spacing: -0.01em;
}
.x-door-sub {
  margin: 0;
  font-size: 13.5px;
  line-height: 1.5;
  color: var(--fg-2);
}
.x-door-links {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 12px;
  font-size: 13px;
  margin-top: auto;
  padding-top: 8px;
  border-top: 1px solid var(--line);
}

/* Jump Forms */
.x-jump-form {
  display: flex;
  gap: 8px;
  align-items: stretch;
}
.x-input {
  flex: 1 1 auto;
  min-width: 0;
  background: var(--input);
  color: var(--fg);
  border: 1px solid var(--line-strong);
  border-radius: var(--r-sm);
  padding: 9px 11px;
  font: 13px/1.3 var(--font-mono);
}
.x-input::placeholder { color: var(--dim); }
.x-input:focus {
  outline: 2px solid var(--acc);
  outline-offset: 1px;
  border-color: var(--acc);
}

/* 3-Fact Posture Bar (Price | Route | Counterparty) */
.x-posture-bar {
  display: grid;
  grid-template-columns: 1fr;
  gap: 8px;
}
.x-fact {
  background: var(--surface-2);
  border: 1px solid var(--line);
  border-radius: var(--r-sm);
  padding: 10px 12px;
}
.x-fact-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 4px;
}
.x-fact-label {
  font: 600 11.5px/1 var(--font-mono);
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--dim);
}
.x-fact-val {
  font-size: 13px;
  color: var(--fg);
}

/* Governance Callout & Commands */
.x-gov-box {
  background: var(--ok-tint);
  border: 1px solid rgba(16, 185, 129, 0.32);
  border-radius: var(--r-sm);
  padding: 11px 13px;
  font-size: 13px;
  color: var(--fg);
}
.x-gov-box strong {
  color: var(--ok);
  font-family: var(--font-mono);
  font-size: 12.5px;
  display: block;
  margin-bottom: 3px;
}
.x-cmd-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  background: var(--surface-2);
  border: 1px solid var(--line);
  border-radius: var(--r-sm);
  padding: 8px 10px;
}
.x-cmd-row code {
  border: 0;
  background: transparent;
  padding: 0;
  font-size: 12px;
  overflow-x: auto;
  white-space: nowrap;
}

/* Verification Badge & Focal Post */
.x-back {
  display: inline-block;
  margin-bottom: 16px;
  font-size: 13.5px;
  color: var(--dim);
}
.x-back:hover { color: var(--fg); }
.x-card, .x-focal-card {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: var(--r-lg);
  padding: 20px 24px;
  margin-bottom: 16px;
}
.x-post-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 12px;
  margin-bottom: 14px;
  font-size: 13.5px;
  color: var(--dim);
}
.x-verify-strip {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 14px;
  margin-bottom: 18px;
  border-radius: var(--r-md);
  background: var(--surface-2);
  border: 1px solid var(--line);
}
.x-sig-status {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font: 600 12.5px/1.3 var(--font-mono);
  padding: 4px 10px;
  border-radius: var(--r-pill);
  border: 1px solid var(--line-strong);
  background: var(--surface);
  color: var(--fg-2);
}
.x-sig-status.ok {
  color: var(--ok);
  background: var(--ok-tint);
  border-color: rgba(16, 185, 129, 0.4);
}
.x-sig-status.warn, .x-sig-status.pending {
  color: var(--warn);
  background: var(--warn-tint);
  border-color: rgba(245, 158, 11, 0.35);
}
.x-sig-status.bad {
  color: var(--bad);
  background: var(--bad-tint);
  border-color: rgba(244, 63, 94, 0.45);
}
.x-text {
  font: 15.5px/1.62 var(--font-sans);
  color: var(--fg);
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  margin: 0;
}
.x-focal-text {
  font-size: 17.5px;
  line-height: 1.62;
  max-width: 660px;
}

/* Strictly Separated Posts | Bonds | Vouches Triad */
.x-id-pillars {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
  margin: 16px 0 8px;
}
.x-id-pillar {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: var(--r-md);
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.x-pillar-label {
  font: 600 11.5px/1 var(--font-mono);
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--dim);
}
.x-pillar-val {
  font-size: 22px;
  font-weight: 650;
  color: var(--fg);
}
.x-pillar-sub {
  font-size: 12.5px;
  color: var(--dim);
}
.x-id-sections {
  display: grid;
  grid-template-columns: 1fr;
  gap: 16px;
  margin: 18px 0 20px;
}
.x-list-item {
  padding: 12px 0;
  border-bottom: 1px solid var(--line);
}
.x-list-item:last-child { border-bottom: 0; padding-bottom: 0; }
.x-list-item:first-child { padding-top: 4px; }

/* Progressive Disclosure Drawer (<details class="x-drawer">) */
details.x-drawer {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: var(--r-md);
  margin-top: 18px;
  overflow: hidden;
}
details.x-drawer > summary {
  list-style: none;
  cursor: pointer;
  padding: 14px 18px;
  font: 600 13.5px/1.3 var(--font-sans);
  color: var(--fg-2);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  user-select: none;
}
details.x-drawer > summary::-webkit-details-marker { display: none; }
details.x-drawer > summary::after {
  content: "+";
  font-family: var(--font-mono);
  font-size: 16px;
  color: var(--dim);
}
details.x-drawer[open] > summary {
  border-bottom: 1px solid var(--line);
  color: var(--fg);
}
details.x-drawer[open] > summary::after { content: "−"; }
.x-drawer-body {
  padding: 16px 18px 18px;
}
.x-drawer-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
  margin-bottom: 16px;
}
.x-table-wrap { overflow-x: auto; }
table {
  width: 100%;
  border-collapse: collapse;
}
th, td {
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--line);
  vertical-align: top;
  font-size: 13px;
}
th {
  color: var(--dim);
  font-weight: 600;
  width: 30%;
  white-space: nowrap;
}
tr:last-child th, tr:last-child td { border-bottom: 0; }

/* Footer & Toast */
.x-footer {
  margin-top: 28px;
  padding-top: 16px;
  border-top: 1px solid var(--line);
  font-size: 13px;
  color: var(--dim);
}
#x-toast {
  position: fixed;
  right: 20px;
  bottom: 20px;
  z-index: 50;
  background: var(--btn-bg);
  color: var(--btn-fg);
  padding: 8px 14px;
  border-radius: var(--r-pill);
  font: 600 12.5px/1 var(--font-sans);
  opacity: 0;
  pointer-events: none;
  transform: translateY(8px);
  transition: opacity 0.18s ease, transform 0.18s ease;
}
#x-toast.show { opacity: 1; transform: translateY(0); }

/* Responsive Breakpoints */
@media (max-width: 860px) {
  .x-doors { grid-template-columns: 1fr; }
  .x-drawer-grid { grid-template-columns: 1fr; }
}
@media (max-width: 680px) {
  .wrap { padding: 18px 14px 56px; }
  .x-topbar-in { padding: 10px 14px; }
  .x-card, .x-focal-card { padding: 16px; }
  .x-id-pillars { grid-template-columns: 1fr; }
  .x-btn, .x-theme-btn, .x-copy-btn, .x-input { min-height: 44px; }
  th { width: auto; white-space: normal; }
}
"""


EXPLORER_JS = """\
(function(){
  'use strict';
  var P=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
  var N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
  var GX=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
  var GY=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;
  var G=[GX,GY];
  var K256=[
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ];
  function mod(a,m){var r=a%m;return r>=0n?r:r+m;}
  function powm(b,e,m){var r=1n;b=mod(b,m);while(e>0n){if(e&1n)r=(r*b)%m;b=(b*b)%m;e>>=1n;}return r;}
  function inv(a,m){return powm(a,m-2n,m);}
  function padd(p1,p2){
    if(!p1)return p2;if(!p2)return p1;
    var x1=p1[0],y1=p1[1],x2=p2[0],y2=p2[1],lam;
    if(x1===x2){if(mod(y1+y2,P)===0n)return null;lam=mod(3n*x1*x1*inv(2n*y1,P),P);}
    else{lam=mod((y2-y1)*inv(x2-x1,P),P);}
    var x3=mod(lam*lam-x1-x2,P),y3=mod(lam*(x1-x3)-y1,P);
    return [x3,y3];
  }
  function pmul(k,pt){
    k=mod(k,N);if(k===0n||!pt)return null;
    var res=null,add=pt;
    while(k>0n){if(k&1n)res=padd(res,add);add=padd(add,add);k>>=1n;}
    return res;
  }
  function b2bi(b){var x=0n;for(var i=0;i<b.length;i++)x=(x<<8n)|BigInt(b[i]);return x;}
  function h2b(h){
    if(typeof h!=='string')throw new Error('bad hex');
    var s=h.trim().toLowerCase();
    if(!s.length||s.length%2!==0||!/^[0-9a-f]+$/.test(s))throw new Error('bad hex');
    var o=new Uint8Array(s.length/2);
    for(var i=0;i<o.length;i++)o[i]=parseInt(s.slice(i*2,i*2+2),16);
    return o;
  }
  function b2h(b){var s='';for(var i=0;i<b.length;i++)s+=(b[i]<16?'0':'')+b[i].toString(16);return s;}
  function u8(s){return new TextEncoder().encode(s);}
  function cat(){
    var n=0,i;for(i=0;i<arguments.length;i++)n+=arguments[i].length;
    var o=new Uint8Array(n),off=0;
    for(i=0;i<arguments.length;i++){o.set(arguments[i],off);off+=arguments[i].length;}
    return o;
  }
  function sha256(msg){
    var l=msg.length,bl=((l+9+63)&~63),buf=new Uint8Array(bl),dv=new DataView(buf.buffer);
    buf.set(msg);buf[l]=0x80;
    dv.setUint32(bl-8,Math.floor(l/536870912),false);
    dv.setUint32(bl-4,(l<<3)>>>0,false);
    var h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
    var w=new Uint32Array(64);
    for(var off=0;off<bl;off+=64){
      var i;for(i=0;i<16;i++)w[i]=dv.getUint32(off+i*4,false);
      for(i=16;i<64;i++){
        var s0=((w[i-15]>>>7)|(w[i-15]<<25))^((w[i-15]>>>18)|(w[i-15]<<14))^(w[i-15]>>>3);
        var s1=((w[i-2]>>>17)|(w[i-2]<<15))^((w[i-2]>>>19)|(w[i-2]<<13))^(w[i-2]>>>10);
        w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0;
      }
      var a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
      for(i=0;i<64;i++){
        var S1=((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7));
        var ch=(e&f)^((~e)&g),t1=(h+S1+ch+K256[i]+w[i])>>>0;
        var S0=((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10));
        var maj=(a&b)^(a&c)^(b&c),t2=(S0+maj)>>>0;
        h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;
      }
      h0=(h0+a)>>>0;h1=(h1+b)>>>0;h2=(h2+c)>>>0;h3=(h3+d)>>>0;
      h4=(h4+e)>>>0;h5=(h5+f)>>>0;h6=(h6+g)>>>0;h7=(h7+h)>>>0;
    }
    var out=new Uint8Array(32),odv=new DataView(out.buffer);
    [h0,h1,h2,h3,h4,h5,h6,h7].forEach(function(v,idx){odv.setUint32(idx*4,v,false);});
    return out;
  }
  function taggedHash(tag,msg){var th=sha256(u8(tag));return sha256(cat(th,th,msg));}
  function liftX(xb){
    if(xb.length!==32)throw new Error('pubkey len');
    var x=b2bi(xb);if(x>=P)throw new Error('x>=P');
    var ysq=mod(powm(x,3n,P)+7n,P),y=powm(ysq,(P+1n)/4n,P);
    if(mod(y*y,P)!==ysq)throw new Error('off curve');
    return [x,(y&1n)===0n?y:P-y];
  }
  function schnorrVerify(pub,sig,msg){
    try{
      if(pub.length!==32||sig.length!==64)return false;
      var Pt=liftX(pub),r=b2bi(sig.slice(0,32)),s=b2bi(sig.slice(32,64));
      if(r>=P||s>=N)return false;
      var e=mod(b2bi(taggedHash('BIP0340/challenge',cat(sig.slice(0,32),pub,msg))),N);
      var R=padd(pmul(s,G),pmul(mod(N-e,N),Pt));
      return !!R&&(R[1]&1n)===0n&&R[0]===r;
    }catch(ex){return false;}
  }
  function postPreimage(obj){
    var pid=h2b(obj.id);
    if(pid.length!==32)throw new Error('id len');
    var seqN=obj.seq;
    if(typeof seqN!=='number'||!Number.isInteger(seqN)||seqN<0)throw new Error('bad seq');
    var seqB=new Uint8Array(8),sv=BigInt(seqN);
    for(var i=7;i>=0;i--){seqB[i]=Number(sv&255n);sv>>=8n;}
    if(typeof obj.text!=='string')throw new Error('bad text');
    var textH=sha256(u8(obj.text));
    var reId=(obj.re===undefined||obj.re===null)?null:String(obj.re);
    var att=Array.isArray(obj.att)?obj.att.map(function(a){return typeof a==='string'?a:(a&&a.id)||'';}).filter(Boolean):[];
    if(reId===null&&!att.length){
      return {tag:'qwg/post',msg:cat(u8('qwg/post'),pid,seqB,textH)};
    }
    return {
      tag:'qwg/post2',
      msg:cat(u8('qwg/post2'),pid,seqB,textH,sha256(u8(reId||'')),sha256(u8(att.join(','))))
    };
  }
  function verifyPostDetailed(obj){
    try{
      if(!obj||obj.p!=='qwg'||obj.op!=='post')return {ok:false,tag:'',statement:''};
      var pre=postPreimage(obj);
      var st=b2h(sha256(pre.msg));
      var ok=schnorrVerify(h2b(obj.id),h2b(obj.sig),pre.msg);
      return {ok:ok,tag:pre.tag,statement:st};
    }catch(ex){return {ok:false,tag:'',statement:''};}
  }
  function verifyPostJson(obj){return verifyPostDetailed(obj).ok;}
  function b64ToUtf8(s){
    var bin=atob(s),out=new Uint8Array(bin.length);
    for(var i=0;i<bin.length;i++)out[i]=bin.charCodeAt(i);
    return new TextDecoder('utf-8').decode(out);
  }

  var api={sha256Hex:function(s){return b2h(sha256(u8(s)));},postPreimage:postPreimage,verifyPostDetailed:verifyPostDetailed,verifyPostJson:verifyPostJson};
  if(typeof globalThis!=='undefined'){globalThis.QWFORK_VERIFY=api;}
  if(typeof document==='undefined'){return;}

  /* Theme toggle (respects prefers-color-scheme + localStorage override) */
  var root=document.documentElement;
  function currentTheme(){
    var attr=root.getAttribute('data-theme');
    if(attr==='light'||attr==='dark')return attr;
    if(typeof window!=='undefined'&&window.matchMedia&&window.matchMedia('(prefers-color-scheme: light)').matches)return 'light';
    return 'dark';
  }
  function syncThemeBtns(){
    var cur=currentTheme(),next=cur==='light'?'Dark':'Light';
    document.querySelectorAll('[data-theme-toggle]').forEach(function(btn){
      btn.textContent=next+' mode';
      btn.setAttribute('aria-pressed',cur==='light'?'true':'false');
    });
  }
  try{
    var saved=localStorage.getItem('qwfork-theme');
    if(saved==='light'||saved==='dark')root.setAttribute('data-theme',saved);
  }catch(ex){}

  var toastTimer=null;
  function showToast(msg){
    var t=document.getElementById('x-toast');
    if(!t)return;
    t.textContent=msg;
    t.classList.add('show');
    if(toastTimer)clearTimeout(toastTimer);
    toastTimer=setTimeout(function(){t.classList.remove('show');},1800);
  }

  function initDom(){
    syncThemeBtns();
    document.querySelectorAll('[data-theme-toggle]').forEach(function(btn){
      btn.addEventListener('click',function(){
        var next=currentTheme()==='light'?'dark':'light';
        root.setAttribute('data-theme',next);
        try{localStorage.setItem('qwfork-theme',next);}catch(ex){}
        syncThemeBtns();
      });
    });
    document.querySelectorAll('[data-copy]').forEach(function(btn){
      btn.addEventListener('click',function(){
        var val=btn.getAttribute('data-copy')||'';
        if(!val)return;
        if(navigator.clipboard&&navigator.clipboard.writeText){
          navigator.clipboard.writeText(val).then(function(){showToast('Copied to clipboard');}).catch(function(){showToast('Copy unavailable');});
        }else{
          var ta=document.createElement('textarea');
          ta.value=val;ta.style.position='fixed';ta.style.opacity='0';
          document.body.appendChild(ta);ta.select();
          try{document.execCommand('copy');showToast('Copied to clipboard');}catch(ex){showToast('Copy unavailable');}
          document.body.removeChild(ta);
        }
      });
    });
    var postForm=document.getElementById('x-jump-post-form');
    if(postForm){
      postForm.addEventListener('submit',function(ev){
        ev.preventDefault();
        var inp=document.getElementById('x-jump-post-input');
        var v=(inp&&inp.value||'').trim().replace(/^#/,'');
        if(v)location.href='/post/'+encodeURIComponent(v);
      });
    }
    var idForm=document.getElementById('x-jump-id-form');
    if(idForm){
      idForm.addEventListener('submit',function(ev){
        ev.preventDefault();
        var inp=document.getElementById('x-jump-id-input');
        var v=(inp&&inp.value||'').trim().toLowerCase();
        if(v)location.href='/graph/id/'+encodeURIComponent(v);
      });
    }
    document.querySelectorAll('[data-verify-b64]').forEach(function(el){
      try{
        var raw=b64ToUtf8(el.getAttribute('data-verify-b64')||'');
        var obj=JSON.parse(raw);
        var res=verifyPostDetailed(obj);
        var stOut=document.querySelector('[data-client-statement]');
        if(stOut&&res.statement)stOut.textContent=res.statement;
        if(res.ok){
          el.className='x-sig-status ok';
          el.textContent='Verified locally \u00b7 BIP-340 ('+res.tag+')';
        }else{
          el.className='x-sig-status bad';
          el.textContent='Signature mismatch \u2014 mirror untrusted or unverified';
        }
      }catch(ex){
        el.className='x-sig-status bad';
        el.textContent='Verification error \u2014 malformed post payload';
      }
    });
  }
  if(document.readyState==='loading'){document.addEventListener('DOMContentLoaded',initDom);}else{initDom();}
})();
"""


def _render_shell(
    title: str,
    body: str,
    *,
    active: str,
    ticker: str,
    name: str,
    subtitle: str = "",
) -> str:
    """Shared Obsidian/Paper HTML shell (zero external CDN, strict CSP-safe script)."""
    e = lambda v: html.escape(str(v), quote=True)
    sub_html = f'<span class="dim mono x-sub">{e(subtitle)}</span>' if subtitle else ""
    nav_items = [
        ("read", "/#door-read", "Read & Verify"),
        ("assets", "/#door-assets", "Assets & BTC"),
        ("rules", "/#door-rules", "Rules & Governance"),
        ("inspect", "/#inspect-bytes", "Inspect Bytes"),
    ]
    nav_links = "".join(
        f'<a href="{href}" class="{"active" if active == key else ""}">{label}</a>'
        for key, href, label in nav_items
    )
    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f"<title>{e(title)}</title>\n"
        f"<style>{EXPLORER_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '<header class="x-topbar">\n'
        '  <div class="x-topbar-in">\n'
        f'    <a class="x-brand" href="/"><span>{e(name)}</span><span class="x-ticker-pill">{e(ticker)}</span>{sub_html}</a>\n'
        '    <nav class="x-nav" aria-label="Explorer navigation">\n'
        f"      {nav_links}\n"
        '      <button type="button" class="x-theme-btn" data-theme-toggle aria-pressed="false">Light mode</button>\n'
        "    </nav>\n"
        "  </div>\n"
        "</header>\n"
        f'<main class="wrap">{body}'
        '<footer class="x-footer">'
        "Zero-trust rule: pages are an untrusted mirror. Verify every BIP-340 signature, statement hash, "
        "and 80-byte block header locally with <code>qwfork</code>."
        "</footer>"
        "</main>\n"
        '<div id="x-toast" role="status" aria-live="polite"></div>\n'
        f"<script>{EXPLORER_JS}</script>\n"
        "</body>\n"
        "</html>\n"
    )


def render_superchain_json(ctx: dict, interop_entry: dict | None = None) -> str:
    """Render pages/superchain.json compatible with tools/superchain.py & tools/web.py."""
    ticker = ctx["ticker"]
    btc_a = ctx["anchors"]["btc"]
    qwen_a = ctx["anchors"]["qwen"]
    if isinstance(interop_entry, dict) and interop_entry.get("ticker"):
        fork_entry = dict(interop_entry)
    else:
        algo = (
            f"QWork ({ctx['pow'].get('qwork_mode') or 'model_hash'})"
            if ctx["pow"]["mode"] == "model_hash"
            else "Hashfun PoW Launch (BTC & QWEN Curves)"
            if ctx["issuance"]["mode"] == "fun_curve"
            else "SHA-256d (Bitcoin Inquisition 29.4)"
        )
        fork_entry = {
            "ticker": ticker,
            "name": ctx["name"],
            "category": "hashfun",
            "is_sha256": True,
            "auxpow": False,
            "magic": ctx["magic"],
            "port": ctx["p2p_port"],
            "hrp": ctx["hrp"],
            "htlc_tier": "P2WSH",
            "safe_confs": int(qwen_a.get("confs") or 6),
            "algo": algo,
            "live": False,
            "method": "kit",
            "height": 0,
            "hashrate": 0,
            "hashrate_str": "",
            "blocks_24h": 0,
            "subver": f"/{ctx['slug']}:29.4/",
            "peer": "",
            "rtt_ms": None,
            "segwit": True,
            "explorer": f"/d/coin/{ticker}",
            "descriptor_hash": ctx["descriptor_hash"],
            "genesis_hash": ctx["genesis_hash"],
            "anchors": {
                "btc": {"height": btc_a["height"], "hash": btc_a["hash"]},
                "qwen": {"height": qwen_a["height"], "hash": qwen_a["hash"]},
            },
            "sources": ["qwfork-kit"],
        }

    chains = [
        fork_entry,
        {
            "ticker": "BTC",
            "name": "Bitcoin",
            "category": "canonical",
            "is_sha256": True,
            "auxpow": False,
            "magic": "f9beb4d9",
            "port": 8333,
            "hrp": "bc",
            "htlc_tier": "P2WSH",
            "safe_confs": int(btc_a.get("confs") or 1),
            "algo": "SHA-256d",
            "live": False,
            "method": "anchor",
            "height": int(btc_a["height"]),
            "anchor_hash": btc_a["hash"],
            "segwit": True,
            "explorer": "https://mempool.space",
            "sources": ["anchor"],
        },
        {
            "ticker": "QWEN",
            "name": "Qwencoin",
            "category": "canonical",
            "is_sha256": True,
            "auxpow": False,
            "magic": "656751cd",
            "port": 21561,
            "hrp": "bc",
            "htlc_tier": "P2WSH",
            "safe_confs": int(qwen_a.get("confs") or 6),
            "algo": "QWork/1 (Qwen3.5 weights + SHA-256)",
            "live": False,
            "method": "anchor",
            "height": int(qwen_a["height"]),
            "anchor_hash": qwen_a["hash"],
            "segwit": True,
            "explorer": "https://aichat.fyi",
            "sources": ["anchor"],
        },
    ]
    payload = {
        "schema": "qwfork/superchain/1",
        "fork_ticker": ticker,
        "descriptor_hash": ctx["descriptor_hash"],
        "updated": int(btc_a.get("period_time") or 0),
        "live_count": sum(1 for c in chains if c.get("live")),
        "offline_count": sum(1 for c in chains if not c.get("live")),
        "total_tracked": len(chains),
        "chains": chains,
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_pages_config_json(ctx: dict) -> str:
    """Render pages/config.json with fork metadata, routes, relay policy, and genesis header."""
    genesis_hdr = ctx["genesis_header_hex"]
    genesis_hash = ctx["genesis_hash"]
    genesis_time = ctx["genesis_time"]
    payload = {
        "schema": "qwfork/pages-config/1",
        "ticker": ctx["ticker"],
        "slug": ctx["slug"],
        "name": ctx["name"],
        "hrp": ctx["hrp"],
        "purpose": ctx["purpose"],
        "launch_id": ctx["launch_id"],
        "descriptor_hash": ctx["descriptor_hash"],
        "delta_hash": ctx["delta_hash"],
        "base": ctx["base"],
        "pow": ctx["pow"],
        "issuance": ctx["issuance"],
        "opcodes": ctx["opcodes"],
        "anchors": ctx["anchors"],
        "network": {
            "p2p_port": ctx["p2p_port"],
            "rpc_port": ctx["rpc_port"],
            "ord_port": ctx["ord_port"],
            "pages_port": ctx["pages_port"],
            "magic": ctx["magic"],
            "genesis_hash": genesis_hash,
        },
        "routes": list(STABLE_ROUTES),
        "relay": {
            "enabled": True,
            "holds_key": False,
            "spends_coins": False,
            "pay_enabled": False,
            "bits": 20,
            "bits_staked": 14,
            "max_text_bytes": 2000,
            "max_queue": 32,
            "max_body_bytes": 16384,
            "work_schema": "qwg/post-work/1",
        },
        "security": {
            "mining_off_by_default": True,
            "zero_trust_client_verify": True,
            "never_alter_signed_payload": True,
        },
        "headers": {
            "0": {
                "height": 0,
                "hash": genesis_hash,
                "header": genesis_hdr,
                "time": genesis_time,
                "period_start": 0,
                "period_start_time": genesis_time,
                "confirmations": 1,
            }
        },
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_index_html(ctx: dict) -> str:
    """Render calm Obsidian/Paper HTML explorer index with Three Front Doors and Inspect Bytes drawer."""
    e = lambda v: html.escape(str(v), quote=True)
    name = e(ctx["name"])
    ticker = e(ctx["ticker"])
    hrp = e(ctx["hrp"])
    purpose = e(ctx["purpose"] or "Bitcoin fork generated by qwfork SDK.")
    desc_hash = e(ctx["descriptor_hash"])
    launch_id = e(ctx["launch_id"])
    genesis_hash = e(ctx["genesis_hash"])
    magic = e(ctx["magic"])
    pow_mode = e(ctx["pow"]["mode"])
    iss_mode = e(ctx["issuance"]["mode"])
    inq_ver = e(ctx["base"]["inquisition_version"])
    hf_pkg = e(f"{ctx['base']['hashfun_repo']} {ctx['base']['hashfun_version']}")
    hf_sha = e(ctx["base"]["hashfun_sha256"])
    btc_a = ctx["anchors"]["btc"]
    qwen_a = ctx["anchors"]["qwen"]
    opcodes = e(", ".join(ctx["opcodes"]["inquisition"]) or "(none)")
    start_cmd = "python3 pages/server.py"
    verify_cmd = "bash install.sh --verify-descriptor descriptor.json"

    body = f"""
  <section class="x-hero">
    <h1>{name} <span class="dim">({ticker})</span></h1>
    <p class="x-purpose">{purpose}</p>
    <div class="x-badges">
      <span class="pill ok">BASE: Inquisition {inq_ver} + {hf_pkg}</span>
      <span class="pill ok">MINING: OFF BY DEFAULT (gen=0)</span>
      <span class="pill acc">RELAY: KEYLESS / SPENDS NOTHING</span>
      <span class="x-honest-badge fixture">Local Kit Snapshot &middot; Offline Until Synced</span>
    </div>
  </section>

  <section class="x-doors" aria-label="Three Front Doors">
    <article class="x-door" id="door-read">
      <div class="x-door-kicker">Door 1 &middot; Presence First</div>
      <h2>Read &amp; Verify</h2>
      <p class="x-door-sub">
        Calm reading views for posts and identities. Every BIP-340 Schnorr signature is verified locally in your browser;
        <strong>Posts</strong>, <strong>Bonds</strong>, and <strong>Vouches</strong> stay strictly separated &mdash; never netted or collapsed into one score.
      </p>
      <div class="x-badges" aria-label="Separated identity pillars">
        <span class="pill">Posts</span>
        <span class="pill">Bonds</span>
        <span class="pill">Vouches</span>
      </div>
      <form class="x-jump-form" id="x-jump-post-form" action="/post/0" method="get">
        <input class="x-input" id="x-jump-post-input" type="text" placeholder="Post # or inscription id" aria-label="Post number or inscription id">
        <button class="x-btn" type="submit">Open Post</button>
      </form>
      <form class="x-jump-form" id="x-jump-id-form" action="/graph/id/0000000000000000000000000000000000000000000000000000000000000000" method="get">
        <input class="x-input" id="x-jump-id-input" type="text" placeholder="64-hex identity key" aria-label="64-hex identity key">
        <button class="x-btn" type="submit">Inspect ID</button>
      </form>
      <div class="x-door-links">
        <a href="/post/0">Sample Post (/post/0)</a>
        <a href="/graph/id/0000000000000000000000000000000000000000000000000000000000000000">Identity View</a>
      </div>
    </article>

    <article class="x-door" id="door-assets">
      <div class="x-door-kicker">Door 2 &middot; Anchors &amp; BTC Interop</div>
      <h2>Assets &amp; Interop in BTC</h2>
      <p class="x-door-sub">
        Every market quotes against <strong>BTC</strong> with three independent facts kept strictly distinct:
        <strong>Price</strong>, <strong>Route</strong>, and <strong>Counterparty</strong>.
      </p>
      <div class="x-posture-bar" aria-label="Price, Route, and Counterparty">
        <div class="x-fact">
          <div class="x-fact-head">
            <span class="x-fact-label">Price</span>
            <span class="x-honest-badge fixture">Local Kit &middot; Unfed</span>
          </div>
          <div class="x-fact-val mono">{ticker}-BTC &middot; BTC unit of account (0 premint)</div>
        </div>
        <div class="x-fact">
          <div class="x-fact-head">
            <span class="x-fact-label">Route</span>
            <span class="x-honest-badge unfunded">Offline Snapshot</span>
          </div>
          <div class="x-fact-val mono">HTLC P2WSH &middot; BTC #{btc_a['height']} &middot; QWEN #{qwen_a['height']}</div>
        </div>
        <div class="x-fact">
          <div class="x-fact-head">
            <span class="x-fact-label">Counterparty</span>
            <span class="x-honest-badge nocustody">Zero Operator Key</span>
          </div>
          <div class="x-fact-val mono">Self-custody covenants &middot; Fixture until live peers</div>
        </div>
      </div>
      <div class="x-door-links">
        <a href="/d/market/{ticker}-BTC?json">Market ({ticker}-BTC)</a>
        <a href="/graph/superchain.json">Superchain Radar</a>
      </div>
    </article>

    <article class="x-door" id="door-rules">
      <div class="x-door-kicker">Door 3 &middot; Keyless Relay &amp; Governance</div>
      <h2>Fork Rules &amp; Governance</h2>
      <div class="x-gov-box">
        <strong>MINING: OFF BY DEFAULT (gen=0, mine=0)</strong>
        Human approval bound to the exact descriptor digest is required before any signing, broadcast, or mining change.
      </div>
      <p class="x-door-sub">
        Consensus: <code>{pow_mode}</code> PoW &middot; <code>{iss_mode}</code> issuance &middot; <code>premint=0</code>.
        Keyless relay holds no private key, spends nothing, and never alters a single byte of any signed post.
      </p>
      <div class="x-cmd-row">
        <code>{start_cmd}</code>
        <button type="button" class="x-copy-btn" data-copy="{start_cmd}">Copy</button>
      </div>
      <div class="x-cmd-row">
        <code>{verify_cmd}</code>
        <button type="button" class="x-copy-btn" data-copy="{verify_cmd}">Copy</button>
      </div>
      <div class="x-door-links">
        <a href="/graph/relay.json">Relay Policy</a>
        <a href="/graph/relay/queue.json">Relay Queue</a>
        <a href="/descriptor.json">Descriptor JSON</a>
      </div>
    </article>
  </section>

  <details class="x-drawer" id="inspect-bytes">
    <summary>Inspect Bytes, Headers &amp; Stable Routes</summary>
    <div class="x-drawer-body">
      <div class="x-drawer-grid">
        <div class="x-table-wrap">
          <strong>Chain Identity</strong>
          <table>
            <tr><th>Ticker / HRP</th><td><code>{ticker}</code> / <code>{hrp}</code></td></tr>
            <tr><th>Launch ID</th><td><code>{launch_id}</code></td></tr>
            <tr><th>Descriptor Hash</th><td><code>{desc_hash}</code></td></tr>
            <tr><th>Genesis Hash</th><td><code>{genesis_hash}</code></td></tr>
            <tr><th>Magic / Ports</th><td><code>{magic}</code> &middot; P2P <code>{ctx['p2p_port']}</code> &middot; RPC <code>{ctx['rpc_port']}</code> &middot; Ord <code>{ctx['ord_port']}</code> &middot; Pages <code>{ctx['pages_port']}</code></td></tr>
          </table>
        </div>
        <div class="x-table-wrap">
          <strong>Consensus &amp; Anchors</strong>
          <table>
            <tr><th>PoW / Issuance</th><td><code>{pow_mode}</code> / <code>{iss_mode}</code> (premint=0)</td></tr>
            <tr><th>Inquisition Opcodes</th><td><code>{opcodes}</code></td></tr>
            <tr><th>BTC Anchor</th><td>#{btc_a['height']} <code>{e(btc_a['hash'])}</code></td></tr>
            <tr><th>QWEN Anchor</th><td>#{qwen_a['height']} <code>{e(qwen_a['hash'])}</code></td></tr>
            <tr><th>Pinned hashfun</th><td><code>{hf_sha}</code></td></tr>
          </table>
        </div>
      </div>

      <div class="x-table-wrap">
        <strong>Stable Routes &amp; Deeplinks</strong>
        <table>
          <tr>
            <th><code>/post/&lt;N&gt;</code></th>
            <td>Every post in its conversation (<a href="/post/0">/post/0</a> &middot; <a href="/post/0.json">/post/0.json</a>). Clients verify every BIP-340 Schnorr signature locally.</td>
          </tr>
          <tr>
            <th><code>/graph/id/&lt;KEY&gt;</code></th>
            <td>Every identity by 64-hex x-only key (<a href="/graph/id/0000000000000000000000000000000000000000000000000000000000000000">/graph/id/&lt;KEY&gt;</a> &middot; <code>.json</code>), strictly separating posts, bonds, and vouches.</td>
          </tr>
          <tr>
            <th><code>/graph/relay</code> &amp; <code>/graph/relay.json</code></th>
            <td>Keyless write relay queue (<a href="/graph/relay.json">/graph/relay.json</a> &middot; <a href="/graph/relay/queue.json">/graph/relay/queue.json</a> &middot; <code>POST /graph/relay</code>). Holds no key, spends nothing, never alters a byte of the signed payload.</td>
          </tr>
          <tr>
            <th><code>/d/&lt;kind&gt;/&lt;ref&gt;</code></th>
            <td>Stable deeplinks (<a href="/d/">/d/</a> &middot; <a href="/d/coin/{ticker}?json">/d/coin/{ticker}</a> &middot; <a href="/d/launch/{ticker}?json">/d/launch/{ticker}</a> &middot; <a href="/d/market/{ticker}-BTC?json">/d/market/{ticker}-BTC</a> &middot; <a href="/d/chains?json">/d/chains</a>).</td>
          </tr>
          <tr>
            <th><code>/chain/header/&lt;height|hash&gt;</code></th>
            <td>80-byte raw block header endpoint for no-sync clients (<a href="/chain/header/0">/chain/header/0</a> &middot; <a href="/chain/header/{genesis_hash}">genesis</a>).</td>
          </tr>
          <tr>
            <th><code>/graph/superchain.json</code></th>
            <td>Interop superchain radar snapshot (<a href="/graph/superchain.json">/graph/superchain.json</a> &middot; <a href="/descriptor.json">/descriptor.json</a> &middot; <a href="/healthz">/healthz</a>).</td>
          </tr>
        </table>
      </div>
    </div>
  </details>
"""
    return _render_shell(
        f"{ctx['name']} ({ctx['ticker']}) — Fork Explorer & Pages",
        body,
        active="read",
        ticker=ctx["ticker"],
        name=ctx["name"],
    )


_SERVER_TEMPLATE = r'''#!/usr/bin/env python3
"""Self-contained explorer & pages HTTP server for __NAME_DOC__ (__TICKER__).

Python 3.10+ standard library ONLY. Exposes all stable fork routes:
  - GET  /                                 Obsidian/Paper explorer index (Three Front Doors)
  - GET  /post/<N>[.json]                  post by inscription number or id (with client BIP-340 verify)
  - GET  /graph/id/<KEY>[.json]            identity by 64-hex pubkey (posts/bonds/vouches strictly separated)
  - GET  /graph/relay & /graph/relay.json  keyless write relay policy & stats
  - GET  /graph/relay/queue.json           queued signed posts (exact untouched payloads)
  - GET  /graph/relay/<STATEMENT>.json     receipt status of a queued post
  - POST /graph/relay                      accepts signed post + work proof into keyless queue
  - GET  /d[/<kind>[/<ref>]]               stable deeplinks aligned with sdk/qwfork/links.py
  - GET/HEAD /chain/header/<height|hash>   80-byte verified header endpoint for no-sync clients
  - GET  /graph/superchain.json            interop superchain radar entry

Security invariants:
  - Holds NO private key and spends NOTHING (relay is purely a keyless staging queue).
  - Never alters a single byte of any signed post payload.
  - Mining is OFF by default (this server never mines or invokes mining RPCs).
  - Strict SHA-256 Content-Security-Policy on all HTML pages, zero external CDNs.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import html
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

KIT_ROOT = Path(__file__).resolve().parent.parent
PAGES_DIR = Path(__file__).resolve().parent

TAG_POST = b"qwg/post"
TAG_POST2 = b"qwg/post2"
POST_WORK_TAG = b"qwg/post-work/1:"
MAX_ATT = 4
DEFAULT_RELAY_WAIT_SECONDS = 21600
INSCRIPTION_ID_RE = re.compile(r"^[0-9a-f]{64}i[0-9]{1,10}$")

EXPLORER_CSS = __EXPLORER_CSS_LITERAL__
EXPLORER_JS = __EXPLORER_JS_LITERAL__
_SCRIPT_SHA256 = base64.b64encode(hashlib.sha256(EXPLORER_JS.encode("utf-8")).digest()).decode("ascii")
CSP = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    f"script-src 'sha256-{_SCRIPT_SHA256}'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

# Exact same 10 deeplink kinds as sdk/qwfork/links.py KINDS and tools/web.py DEEPLINKS.
DEEPLINKS: dict[str, tuple[str, str | None, Any, Any, str]] = {
    "coin": (
        "a fork's page on the site (ticker)",
        r"[A-Za-z0-9]{2,10}",
        lambda r: f"/fun/c/{r.upper()}",
        lambda r: f"/fun/api/coin/{r.upper()}",
        "__TICKER__",
    ),
    "launch": (
        "a fork's launch file: the descriptor every node of it needs (ticker)",
        r"[A-Za-z0-9]{2,10}",
        lambda r: "/descriptor.json",
        lambda r: "/descriptor.json",
        "__TICKER__",
    ),
    "market": (
        "an exchange market (symbol)",
        r"[A-Za-z0-9]{2,10}(-[A-Za-z0-9]{2,10}){1,2}",
        lambda r: f"/graph/exchange?symbol={r.upper()}",
        lambda r: f"/api/v1/orderbook?symbol={r.upper()}",
        "__TICKER__-BTC",
    ),
    "explain": (
        "every charge to an exchange account, replayed from the exchange's log (64-hex key)",
        r"[0-9a-fA-F]{64}",
        lambda r: f"/api/v1/explain?account={r.lower()}",
        lambda r: f"/api/v1/explain?account={r.lower()}",
        "",
    ),
    "post": (
        "a post on the graph (inscription id or number)",
        r"[0-9a-fA-Fi]{1,80}",
        lambda r: f"/post/{r}",
        lambda r: f"/post/{r}.json",
        "0",
    ),
    "id": (
        "an identity on the graph (key, its first 8+ digits, or name)",
        r"[A-Za-z0-9_.-]{1,80}",
        lambda r: f"/graph/id/{r}",
        lambda r: f"/graph/id/{r}.json",
        "",
    ),
    "oracle": (
        "the verified on-chain Pyth prints the exchange marks on",
        None,
        lambda r: "/api/v1/oracle",
        lambda r: "/api/v1/oracle",
        "",
    ),
    "solvency": (
        "the exchange's rules, ledger invariants and insurance, now",
        None,
        lambda r: "/api/v1/exchange/solvency",
        lambda r: "/api/v1/exchange/solvency",
        "",
    ),
    "wal": (
        "the exchange's whole log, to replay (tools/exchange_audit.py)",
        None,
        lambda r: "/api/v1/exchange/wal",
        lambda r: "/api/v1/exchange/wal",
        "",
    ),
    "chains": (
        "every chain the superchain radar tracks",
        None,
        lambda r: "/graph/superchain.json",
        lambda r: "/graph/superchain.json",
        "",
    ),
}


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def header_hash(header_bytes: bytes) -> str:
    return _sha256d(header_bytes)[::-1].hex()


def _leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits


def _is_hex(val: Any, length: int) -> bool:
    return isinstance(val, str) and len(val) == length and all(c in "0123456789abcdef" for c in val)


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _render_shell(
    title: str,
    body: str,
    *,
    active: str,
    ticker: str,
    name: str,
    subtitle: str = "",
) -> str:
    sub_html = f'<span class="dim mono x-sub">{_esc(subtitle)}</span>' if subtitle else ""
    nav_items = [
        ("read", "/#door-read", "Read & Verify"),
        ("assets", "/#door-assets", "Assets & BTC"),
        ("rules", "/#door-rules", "Rules & Governance"),
        ("inspect", "/#inspect-bytes", "Inspect Bytes"),
    ]
    nav_links = "".join(
        f'<a href="{href}" class="{"active" if active == key else ""}">{label}</a>'
        for key, href, label in nav_items
    )
    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f"<title>{_esc(title)}</title>\n"
        f"<style>{EXPLORER_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '<header class="x-topbar">\n'
        '  <div class="x-topbar-in">\n'
        f'    <a class="x-brand" href="/"><span>{_esc(name)}</span><span class="x-ticker-pill">{_esc(ticker)}</span>{sub_html}</a>\n'
        '    <nav class="x-nav" aria-label="Explorer navigation">\n'
        f"      {nav_links}\n"
        '      <button type="button" class="x-theme-btn" data-theme-toggle aria-pressed="false">Light mode</button>\n'
        "    </nav>\n"
        "  </div>\n"
        "</header>\n"
        f'<main class="wrap">{body}'
        '<footer class="x-footer">'
        "Zero-trust rule: pages are an untrusted mirror. Verify every BIP-340 signature, statement hash, "
        "and 80-byte block header locally with <code>qwfork</code>."
        "</footer>"
        "</main>\n"
        '<div id="x-toast" role="status" aria-live="polite"></div>\n'
        f"<script>{EXPLORER_JS}</script>\n"
        "</body>\n"
        "</html>\n"
    )


def _normalize_att_ids(att_raw: Any) -> list[str]:
    if not isinstance(att_raw, (list, tuple)):
        return []
    out: list[str] = []
    for item in att_raw:
        if isinstance(item, str) and item:
            out.append(item)
        elif isinstance(item, dict) and item.get("id"):
            out.append(str(item["id"]))
    return out


def post_statement(key: str, seq: int, text: str, re_id: str | None = None, att: list[str] | tuple[str, ...] = ()) -> str:
    pid = bytes.fromhex(key)
    seq_b = int(seq).to_bytes(8, "big")
    if re_id is None and not att:
        return _sha256(TAG_POST + pid + seq_b + _sha256(text.encode("utf-8"))).hex()
    return _sha256(
        TAG_POST2
        + pid
        + seq_b
        + _sha256(text.encode("utf-8"))
        + _sha256((re_id or "").encode("utf-8"))
        + _sha256(",".join(att).encode("utf-8"))
    ).hex()


def post_work_bits(key: str, seq: int, text: str, proof: Any) -> int:
    if not isinstance(proof, dict) or proof.get("schema") != "qwg/post-work/1":
        return -1
    nonce = proof.get("nonce")
    if type(nonce) is not int or not (0 <= nonce < (1 << 64)):
        return -1
    challenge = _sha256(POST_WORK_TAG + bytes.fromhex(key) + int(seq).to_bytes(8, "big") + _sha256(text.encode("utf-8")))
    dig = _sha256(challenge + nonce.to_bytes(8, "little"))
    if proof.get("work_hex") is not None and str(proof["work_hex"]).lower() != dig.hex():
        return -1
    return _leading_zero_bits(dig)


class ForkPagesApp:
    """In-process dispatch engine for the fork's explorer, relay queue, deeplinks, and headers."""

    def __init__(
        self,
        kit_root: Path | str = KIT_ROOT,
        *,
        posts: list[dict[str, Any]] | None = None,
        identities: dict[str, dict[str, Any]] | None = None,
        headers: dict[str, dict[str, Any]] | None = None,
        relay_bits: int | None = None,
        rpc_url: str = "",
    ) -> None:
        self.kit_root = Path(kit_root)
        self.pages_dir = self.kit_root / "pages"
        self.config = json.loads((self.pages_dir / "config.json").read_text(encoding="utf-8"))
        self.index_html = (self.pages_dir / "index.html").read_text(encoding="utf-8")
        self.superchain = json.loads((self.pages_dir / "superchain.json").read_text(encoding="utf-8"))
        self.descriptor = json.loads((self.kit_root / "descriptor.json").read_text(encoding="utf-8"))
        self.rpc_url = rpc_url or os.environ.get("FORK_RPC_URL", "")
        self.mining_enabled = False
        self.holds_key = False
        self.spends_coins = False

        relay_cfg = dict(self.config.get("relay") or {})
        if relay_bits is not None:
            relay_cfg["bits"] = int(relay_bits)
            relay_cfg["bits_staked"] = min(int(relay_bits), int(relay_cfg.get("bits_staked", relay_bits)))
        elif os.environ.get("QWG_RELAY_BITS") is not None:
            try:
                relay_cfg["bits"] = max(0, int(os.environ["QWG_RELAY_BITS"]))
            except ValueError:
                pass
        self.relay_cfg = relay_cfg

        self._lock = threading.Lock()
        self._posts_by_num: dict[str, dict[str, Any]] = {}
        self._posts_by_id: dict[str, dict[str, Any]] = {}
        for p in posts or []:
            self.add_post(p)

        self._identities: dict[str, dict[str, Any]] = {}
        for k, v in (identities or {}).items():
            self._identities[k.lower()] = dict(v)

        self._headers_by_height: dict[int, dict[str, Any]] = {}
        self._headers_by_hash: dict[str, dict[str, Any]] = {}
        merged_headers = dict(self.config.get("headers") or {})
        if headers:
            merged_headers.update(headers)
        for _, entry in merged_headers.items():
            self.add_header(entry)

        # Keyless relay queue: statement -> record (preserves exact signed post bytes & immutable queued_at)
        self._relay_queue: dict[str, dict[str, Any]] = {}
        self._relay_by_key_seq: dict[tuple[str, int], str] = {}

    def add_post(self, post: dict[str, Any]) -> None:
        if "number" in post:
            self._posts_by_num[str(post["number"])] = dict(post)
        if "id" in post:
            self._posts_by_id[str(post["id"])] = dict(post)

    def add_header(self, entry: dict[str, Any]) -> None:
        hdr_hex = str(entry.get("header") or "")
        if len(hdr_hex) == 160:
            calc = header_hash(bytes.fromhex(hdr_hex))
            if entry.get("hash") and str(entry["hash"]).lower() != calc:
                raise ValueError(f"header hash mismatch: {entry.get('hash')} != {calc}")
            norm = dict(entry)
            norm["hash"] = calc
            if "height" in norm and norm["height"] is not None:
                self._headers_by_height[int(norm["height"])] = norm
            self._headers_by_hash[calc] = norm

    def _relay_wait_seconds(self) -> int:
        try:
            return max(60, int(self.relay_cfg.get("wait_seconds", DEFAULT_RELAY_WAIT_SECONDS)))
        except (TypeError, ValueError):
            return DEFAULT_RELAY_WAIT_SECONDS

    def _expire_relay_locked(self, now: int) -> None:
        for rec in self._relay_queue.values():
            if rec.get("status") == "queued" and now >= int(rec.get("expires_at") or 0):
                rec["status"] = "expired"
                rec["status_at"] = now

    def update_relay_status(
        self,
        statement: str,
        status: str,
        *,
        now: int | None = None,
        **extra: Any,
    ) -> dict[str, Any] | None:
        """Transition a relay record's status while keeping queued_at, expires_at, and post bytes immutable."""
        st = str(statement).lower()
        ts = int(time.time() if now is None else now)
        immutable = {"statement", "post", "payload_sha256", "queued_at", "at", "expires_at", "holds_key", "spends_coins"}
        with self._lock:
            rec = self._relay_queue.get(st)
            if rec is None:
                return None
            rec["status"] = str(status)
            rec["status_at"] = max(ts, int(rec["queued_at"]))
            for k, v in extra.items():
                if k not in immutable:
                    rec[k] = v
            return dict(rec)

    def _json_resp(self, code: int, obj: Any, extra: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
        hdrs = {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        }
        if extra:
            hdrs.update(extra)
        return code, hdrs, (json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")

    def _html_resp(self, code: int, body: str) -> tuple[int, dict[str, str], bytes]:
        hdrs = {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store",
            "Content-Security-Policy": CSP,
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        }
        return code, hdrs, body.encode("utf-8")

    def _text_resp(self, code: int, body: str, extra: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
        hdrs = {
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        }
        if extra:
            hdrs.update(extra)
        return code, hdrs, body.encode("utf-8")

    def _rpc_call(self, method: str, *params: Any) -> Any:
        if not self.rpc_url:
            raise KeyError("no local RPC configured")
        u = urlsplit(self.rpc_url)
        url = f"{u.scheme}://{u.hostname}:{u.port}{u.path or '/'}"
        hdrs = {"Content-Type": "application/json"}
        if u.username is not None:
            tok = base64.b64encode(f"{u.username}:{u.password or ''}".encode("utf-8")).decode("ascii")
            hdrs["Authorization"] = f"Basic {tok}"
        payload = json.dumps({"jsonrpc": "1.0", "id": "qwfork-pages", "method": method, "params": list(params)}).encode("utf-8")
        req = urllib.request.Request(url, data=payload, headers=hdrs)
        with urllib.request.urlopen(req, timeout=15) as r:
            out = json.loads(r.read(1 << 20))
        if out.get("error"):
            raise RuntimeError(str(out["error"]))
        return out["result"]

    def _handle_deeplink(self, path: str, query: dict[str, list[str]], accept: str) -> tuple[int, dict[str, str], bytes]:
        tail = path[len("/d"):].lstrip("/")
        if not tail:
            return self._json_resp(
                200,
                {
                    "deeplinks": {
                        k: {"means": v[0], "ref": v[1], "example": f"/d/{k}" + (f"/{v[4]}" if v[4] else "")}
                        for k, v in DEEPLINKS.items()
                    },
                    "rule": "a kind and what it means never change; where it leads may",
                },
            )
        parts = tail.split("/", 1)
        kind = parts[0]
        ref = unquote(parts[1]) if len(parts) > 1 else ""
        spec = DEEPLINKS.get(kind)
        if spec is None:
            return self._json_resp(404, {"error": f"no deeplink kind {kind!r}", "kinds": sorted(DEEPLINKS)})
        means, pattern, page_fn, api_fn, _ = spec
        if pattern and not re.fullmatch(pattern, ref):
            return self._json_resp(400, {"error": f"/d/{kind}/<ref>: {means}", "ref": ref})
        to_page, to_api = page_fn(ref), api_fn(ref)
        if "json" in query or "application/json" in accept.lower():
            return self._json_resp(200, {"kind": kind, "ref": ref or None, "means": means, "page": to_page, "api": to_api})
        return self._text_resp(302, "", {"Location": to_page})

    def _handle_header(self, ref: str) -> tuple[int, dict[str, str], bytes]:
        if not re.fullmatch(r"([0-9]{1,9}|[0-9a-f]{64})", ref):
            return self._json_resp(400, {"error": "header ref must be a block height or 64-hex block hash"})
        entry = self._headers_by_height.get(int(ref)) if ref.isdigit() else self._headers_by_hash.get(ref.lower())
        if entry is None and self.rpc_url:
            try:
                bh = self._rpc_call("getblockhash", int(ref)) if ref.isdigit() else ref.lower()
                info = self._rpc_call("getblockheader", bh, True)
                raw_hdr = self._rpc_call("getblockheader", bh, False)
                height = int(info["height"])
                first = height - (height % 2016)
                start_hash = self._rpc_call("getblockhash", first)
                start_time = int(self._rpc_call("getblockheader", start_hash, True)["time"])
                entry = {
                    "height": height,
                    "hash": str(info["hash"]).lower(),
                    "header": str(raw_hdr).lower(),
                    "time": int(info["time"]),
                    "period_start": first,
                    "period_start_time": start_time,
                    "confirmations": info.get("confirmations"),
                }
            except (RuntimeError, ValueError, KeyError, TypeError) as exc:
                msg = str(exc)
                if any(k in msg for k in ("not found", "out of range", "Block height")):
                    return self._json_resp(404, {"error": f"no such block: {msg[:160]}"})
                return self._json_resp(503, {"error": f"node did not answer: {msg[:160]}"}, {"Retry-After": "5"})
            except (OSError, urllib.error.URLError) as exc:
                return self._json_resp(503, {"error": f"node unreachable: {str(exc)[:160]}"}, {"Retry-After": "5"})
        if entry is None:
            return self._json_resp(404, {"error": f"no block header indexed for {ref}"})
        hdr_hex = str(entry.get("header") or "")
        if len(hdr_hex) != 160:
            return self._json_resp(500, {"error": "stored header is not 80 bytes"})
        calc = header_hash(bytes.fromhex(hdr_hex))
        if calc != str(entry.get("hash") or "").lower():
            return self._json_resp(500, {"error": "stored header fails self-hash verification"})
        return self._json_resp(200, entry)

    def _relay_describe(self) -> dict[str, Any]:
        now = int(time.time())
        with self._lock:
            self._expire_relay_locked(now)
            waiting_count = sum(1 for r in self._relay_queue.values() if r.get("status") == "queued")
        return {
            "relays": bool(self.relay_cfg.get("enabled", True)),
            "holds_key": False,
            "spends_coins": False,
            "mining_enabled": False,
            "post_to": "/graph/relay",
            "queue_at": "/graph/relay/queue.json",
            "statement": "SHA256 of what the signature is over: receipt at /graph/relay/STATEMENT.json",
            "work": {
                "schema": "qwg/post-work/1",
                "bits": int(self.relay_cfg.get("bits", 20)),
                "bits_staked": int(self.relay_cfg.get("bits_staked", 14)),
            },
            "max_text_bytes": int(self.relay_cfg.get("max_text_bytes", 2000)),
            "queue": int(self.relay_cfg.get("max_queue", 32)),
            "waiting": waiting_count,
            "wait_seconds": self._relay_wait_seconds(),
            "who_pays": "An external node whose owner enabled QWG_RELAY_PAY=1. These pages hold no key and spend nothing.",
        }

    def _handle_relay_post(self, body: bytes) -> tuple[int, dict[str, str], bytes]:
        max_body = int(self.relay_cfg.get("max_body_bytes", 16384))
        if not body or len(body) > max_body:
            return self._json_resp(400, {"error": f"JSON body must be 1..{max_body} bytes"})
        try:
            obj = json.loads(body.decode("utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("not a JSON object")
        except (ValueError, UnicodeDecodeError):
            return self._json_resp(400, {"error": 'send JSON: {"post": signed_post, "work": {"schema": "qwg/post-work/1", "nonce": N}}'})

        post = obj.get("post") if "post" in obj else obj
        proof = obj.get("work")
        if not isinstance(post, dict) or post.get("p") != "qwg" or post.get("op") != "post":
            return self._json_resp(400, {"error": 'post must be a qwg post object {"p":"qwg","op":"post","id","seq","text","sig"}'})

        key, seq, text = post.get("id"), post.get("seq"), post.get("text")
        re_id, att, sig = post.get("re"), post.get("att") or [], post.get("sig")
        if not _is_hex(key, 64) or not _is_hex(sig, 128):
            return self._json_resp(400, {"error": "id must be 64-hex lowercase and sig must be 128-hex lowercase"})
        if type(seq) is not int or not (1 <= seq < (1 << 63)):
            return self._json_resp(400, {"error": "seq must be a positive integer"})
        if not isinstance(text, str) or not text.strip():
            return self._json_resp(400, {"error": "text must be a non-empty UTF-8 string"})
        max_text = int(self.relay_cfg.get("max_text_bytes", 2000))
        if len(text.encode("utf-8")) > max_text:
            return self._json_resp(400, {"error": f"text exceeds {max_text} UTF-8 bytes"})
        if re_id is not None and (not isinstance(re_id, str) or not INSCRIPTION_ID_RE.fullmatch(re_id)):
            return self._json_resp(400, {"error": "re must be a valid inscription id"})
        if not isinstance(att, list) or len(att) > MAX_ATT or len(set(map(str, att))) != len(att) or not all(isinstance(a, str) and INSCRIPTION_ID_RE.fullmatch(a) for a in att):
            return self._json_resp(400, {"error": f"att must be at most {MAX_ATT} unique inscription ids"})

        need_bits = int(self.relay_cfg.get("bits", 20))
        got_bits = post_work_bits(key, seq, text, proof) if proof is not None else -1
        if (need_bits > 0 and got_bits < need_bits) or (proof is not None and got_bits < 0):
            return self._json_resp(
                422,
                {
                    "error": f"work proof has {got_bits} zero bits; {need_bits} required",
                    "bits": need_bits,
                    "schema": "qwg/post-work/1",
                },
            )

        st = post_statement(key, seq, text, re_id, att)
        # Preserve the exact signed post payload untouched (never alter a byte).
        raw_post_bytes = json.dumps(post, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        payload_sha256 = _sha256(raw_post_bytes).hex()
        now = int(time.time())
        wait_sec = self._relay_wait_seconds()

        with self._lock:
            self._expire_relay_locked(now)
            existing_st = self._relay_by_key_seq.get((key, seq))
            if existing_st is not None:
                if existing_st == st:
                    existing_rec = self._relay_queue[existing_st]
                    return self._json_resp(
                        202,
                        {
                            "ok": True,
                            "status": existing_rec["status"],
                            "statement": st,
                            "payload_sha256": payload_sha256,
                            "at": existing_rec["at"],
                            "queued_at": existing_rec["queued_at"],
                            "status_at": existing_rec["status_at"],
                            "expires_at": existing_rec["expires_at"],
                            "holds_key": False,
                            "spends_coins": False,
                            "see": f"/graph/relay/{st}.json",
                        },
                    )
                return self._json_resp(
                    409,
                    {"error": f"relay already holds another post for key {key[:16]}.. seq {seq}"},
                )
            max_q = int(self.relay_cfg.get("max_queue", 32))
            active_q = sum(1 for r in self._relay_queue.values() if r.get("status") == "queued")
            if active_q >= max_q:
                return self._json_resp(429, {"error": "relay queue is full"})
            rec = {
                "statement": st,
                "post": post,
                "work": proof,
                "bits": max(0, got_bits),
                "payload_sha256": payload_sha256,
                "at": now,
                "queued_at": now,
                "status_at": now,
                "expires_at": now + wait_sec,
                "status": "queued",
                "holds_key": False,
                "spends_coins": False,
            }
            self._relay_queue[st] = rec
            self._relay_by_key_seq[(key, seq)] = st
            ahead = active_q

        return self._json_resp(
            202,
            {
                "ok": True,
                "status": "queued",
                "statement": st,
                "ahead": ahead,
                "bits": max(0, got_bits),
                "payload_sha256": payload_sha256,
                "at": rec["at"],
                "queued_at": rec["queued_at"],
                "status_at": rec["status_at"],
                "expires_at": rec["expires_at"],
                "holds_key": False,
                "spends_coins": False,
                "see": f"/graph/relay/{st}.json",
            },
        )

    def _handle_post_get(self, ref_raw: str, accept: str) -> tuple[int, dict[str, str], bytes]:
        as_json = ref_raw.endswith(".json") or "application/json" in accept.lower()
        ref = ref_raw[:-5] if ref_raw.endswith(".json") else ref_raw
        post = self._posts_by_num.get(ref) or self._posts_by_id.get(ref)
        if post is None:
            return self._json_resp(404, {"error": f"no such post: {ref}"})
        if as_json:
            return self._json_resp(200, {"height": post.get("height", 0), "post": post, "thread": [post]})

        num_str = str(post.get("number", ref))
        author_key = str(post.get("author") or post.get("id") or "").lower()
        author_name = str(post.get("author_name") or post.get("name") or "")
        text = str(post.get("text") or "")
        sig = str(post.get("sig") or "")
        seq_raw = post.get("seq", 0)
        seq_int = seq_raw if type(seq_raw) is int else 0
        re_id = post.get("re")
        att_ids = _normalize_att_ids(post.get("att"))
        height = post.get("height", 0)
        iid = str(post.get("id") or "")

        tag_name = "qwg/post2" if (re_id is not None or att_ids) else "qwg/post"
        stmt_hex = ""
        if _is_hex(author_key, 64) and seq_int >= 0:
            try:
                stmt_hex = post_statement(author_key, seq_int, text, re_id if isinstance(re_id, str) else None, att_ids)
            except (ValueError, TypeError):
                stmt_hex = ""

        verify_obj: dict[str, Any] = {
            "p": "qwg",
            "op": "post",
            "id": author_key,
            "seq": seq_int,
            "text": text,
            "sig": sig,
        }
        if re_id is not None:
            verify_obj["re"] = re_id
        if att_ids:
            verify_obj["att"] = att_ids
        verify_b64 = base64.b64encode(
            json.dumps(verify_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")

        author_href = f"/graph/id/{quote(author_key, safe='')}"
        post_json_href = f"/post/{quote(ref, safe='')}.json"
        deeplink_href = f"/d/post/{quote(ref, safe='')}?json=1"
        header_href = f"/chain/header/{quote(str(height), safe='')}"
        author_label = f"{_esc(author_name)} ({_esc(author_key[:16])}…)" if author_name else _esc(author_key)

        re_row = ""
        if re_id is not None:
            re_s = str(re_id)
            re_row = f'<div class="x-post-meta">In reply to <a class="mono" href="/post/{_esc(quote(re_s, safe=""))}">{_esc(re_s)}</a></div>'

        att_row = ""
        if att_ids:
            att_pills = "".join(f'<span class="pill mono">{_esc(a)}</span>' for a in att_ids)
            att_row = f'<div class="x-badges x-att-row">{att_pills}</div>'

        body = (
            '<a class="x-back" href="/">&larr; Back to explorer</a>\n'
            '<article class="x-focal-card">\n'
            f'  <div class="x-post-meta">'
            f'    <strong>Post #{_esc(num_str)}</strong>'
            f'    <span>&middot;</span>'
            f'    <span>Author: <a class="mono" href="{_esc(author_href)}">{author_label}</a></span>'
            f'    <span>&middot;</span>'
            f'    <span class="mono">seq {seq_int}</span>'
            f'    <span>&middot;</span>'
            f'    <a class="mono" href="{_esc(header_href)}">block #{_esc(height)}</a>'
            f'  </div>\n'
            f"{re_row}\n"
            '  <div class="x-verify-strip">\n'
            f'    <span class="x-sig-status pending" data-verify-b64="{_esc(verify_b64)}">Unverified mirror &mdash; verifying BIP-340 locally&hellip;</span>\n'
            f'    <span class="dim mono">schema: {_esc(tag_name)}</span>\n'
            '  </div>\n'
            f'  <div class="x-text x-focal-text">{_esc(text)}</div>\n'
            f"{att_row}\n"
            '</article>\n'
            '<details class="x-drawer" id="inspect-bytes">\n'
            '  <summary>Inspect Bytes / Receipts</summary>\n'
            '  <div class="x-drawer-body x-table-wrap">\n'
            '    <table>\n'
            f'      <tr><th>Author Key</th><td><code>{_esc(author_key)}</code> <button type="button" class="x-copy-btn" data-copy="{_esc(author_key)}">Copy</button></td></tr>\n'
            f'      <tr><th>Inscription ID</th><td><code>{_esc(iid)}</code></td></tr>\n'
            f'      <tr><th>Sequence / Schema</th><td><code>seq={seq_int}</code> &middot; <code>{_esc(tag_name)}</code></td></tr>\n'
            f'      <tr><th>Statement (Server)</th><td><code>{_esc(stmt_hex or "(unavailable)")}</code></td></tr>\n'
            '      <tr><th>Statement (Client)</th><td><code data-client-statement>verifying&hellip;</code></td></tr>\n'
            f'      <tr><th>BIP-340 Signature</th><td><code>{_esc(sig)}</code> <button type="button" class="x-copy-btn" data-copy="{_esc(sig)}">Copy</button></td></tr>\n'
            f'      <tr><th>Endpoints</th><td><a href="{_esc(post_json_href)}">{_esc(post_json_href)}</a> &middot; <a href="{_esc(header_href)}">{_esc(header_href)}</a> &middot; <a href="{_esc(deeplink_href)}">deeplink JSON</a> &middot; <a href="/descriptor.json">/descriptor.json</a></td></tr>\n'
            '    </table>\n'
            '  </div>\n'
            '</details>\n'
        )
        html_doc = _render_shell(
            f"Post #{num_str} — {self.config['name']} ({self.config['ticker']})",
            body,
            active="read",
            ticker=str(self.config["ticker"]),
            name=str(self.config["name"]),
            subtitle=f"Post #{num_str}",
        )
        return self._html_resp(200, html_doc)

    def _handle_identity_get(self, who_raw: str, accept: str) -> tuple[int, dict[str, str], bytes]:
        as_json = who_raw.endswith(".json") or "application/json" in accept.lower()
        who = (who_raw[:-5] if who_raw.endswith(".json") else who_raw).lower()
        ident = self._identities.get(who)
        if ident is None and len(who) >= 8:
            matches = [v for k, v in self._identities.items() if k.startswith(who)]
            if len(matches) == 1:
                ident = matches[0]
        if ident is None:
            return self._json_resp(404, {"error": f"no such identity: {who}"})
        key = str(ident.get("key") or ident.get("id") or who).lower()
        out = {
            "key": key,
            "name": ident.get("name", ""),
            "standing": ident.get("standing", "no stake"),
            "posts": list(ident.get("posts") or []),
            "bonds": list(ident.get("bonds") or []),
            "vouches": list(ident.get("vouches") or []),
            "page": f"/graph/id/{key}",
        }
        if as_json:
            return self._json_resp(200, out)

        standing = str(out["standing"])
        st_low = standing.lower()
        st_cls = "ok" if st_low in ("staked", "bonded") else ("warn" if st_low == "leaving" else ("bad" if st_low == "slashed" else ""))
        display_name = str(out["name"] or "")
        heading = f"{_esc(display_name)} " if display_name else "Identity "

        def _sats_of(item: Any) -> int:
            if not isinstance(item, dict):
                return 0
            raw = item.get("amount") if item.get("amount") is not None else item.get("bond", item.get("sats", 0))
            return int(raw) if isinstance(raw, int) and not isinstance(raw, bool) else 0

        bond_total = sum(_sats_of(b) for b in out["bonds"])
        vouch_total = sum(_sats_of(v) for v in out["vouches"])

        if out["posts"]:
            post_items = []
            for p in out["posts"]:
                if isinstance(p, dict):
                    p_ref = str(p.get("number", p.get("id", "")))
                    p_txt = str(p.get("text") or "")
                    p_seq = p.get("seq", "")
                    p_href = f"/post/{quote(p_ref, safe='')}"
                    post_items.append(
                        f'<div class="x-list-item">'
                        f'<div><a class="mono" href="{_esc(p_href)}">Post #{_esc(p_ref)}</a>'
                        f' <span class="dim mono">seq {_esc(p_seq)}</span></div>'
                        f'<div class="x-text x-post-preview">{_esc(p_txt)}</div>'
                        f'</div>'
                    )
                else:
                    post_items.append(f'<div class="x-list-item mono">{_esc(p)}</div>')
            posts_html = "".join(post_items)
        else:
            posts_html = '<p class="dim x-empty">No indexed posts.</p>'

        if out["bonds"]:
            bond_rows = []
            for b in out["bonds"]:
                if isinstance(b, dict):
                    amt = _sats_of(b)
                    delay = b.get("delay", "")
                    bond_rows.append(
                        f'<div class="x-list-item mono">'
                        f'<strong>{amt:,} sats</strong> &middot; delay <code>{_esc(delay)}</code> blocks'
                        f'</div>'
                    )
                else:
                    bond_rows.append(f'<div class="x-list-item mono">{_esc(b)}</div>')
            bonds_html = "".join(bond_rows)
        else:
            bonds_html = '<p class="dim x-empty">No own bonds indexed.</p>'

        if out["vouches"]:
            vouch_rows = []
            for v in out["vouches"]:
                if isinstance(v, dict):
                    amt = _sats_of(v)
                    frm = str(v.get("from") or "")
                    frm_href = f"/graph/id/{quote(frm, safe='')}" if frm else ""
                    frm_html = f'<a href="{_esc(frm_href)}">{_esc(frm)}</a>' if frm else "(unknown)"
                    vouch_rows.append(
                        f'<div class="x-list-item mono">'
                        f'<strong>{amt:,} sats</strong> from {frm_html}'
                        f'</div>'
                    )
                else:
                    vouch_rows.append(f'<div class="x-list-item mono">{_esc(v)}</div>')
            vouches_html = "".join(vouch_rows)
        else:
            vouches_html = '<p class="dim x-empty">No third-party vouches indexed.</p>'

        key_json_href = f"/graph/id/{quote(key, safe='')}.json"
        key_dl_href = f"/d/id/{quote(key, safe='')}?json=1"

        body = (
            '<a class="x-back" href="/">&larr; Back to explorer</a>\n'
            '<section class="x-card">\n'
            f'  <div class="x-badges x-mb-sm">'
            f'    <span class="pill {_esc(st_cls)}">Standing: {_esc(standing)}</span>'
            f'    <span class="pill">BIP-340 x-only key</span>'
            f'  </div>\n'
            f'  <h1 class="x-id-h1">{heading}</h1>\n'
            f'  <div class="x-cmd-row"><code>{_esc(key)}</code>'
            f'    <button type="button" class="x-copy-btn" data-copy="{_esc(key)}">Copy</button>'
            f'  </div>\n'
            '</section>\n'
            '<section aria-label="Posts, Bonds, and Vouches">\n'
            '  <div class="x-id-pillars">\n'
            '    <div class="x-id-pillar">\n'
            '      <span class="x-pillar-label">Posts</span>\n'
            f'      <span class="x-pillar-val num">{len(out["posts"])}</span>\n'
            '      <span class="x-pillar-sub">Signed statements</span>\n'
            '    </div>\n'
            '    <div class="x-id-pillar">\n'
            '      <span class="x-pillar-label">Bonds</span>\n'
            f'      <span class="x-pillar-val num">{len(out["bonds"])}</span>\n'
            f'      <span class="x-pillar-sub mono">{bond_total:,} sats own bond</span>\n'
            '    </div>\n'
            '    <div class="x-id-pillar">\n'
            '      <span class="x-pillar-label">Vouches</span>\n'
            f'      <span class="x-pillar-val num">{len(out["vouches"])}</span>\n'
            f'      <span class="x-pillar-sub mono">{vouch_total:,} sats vouched</span>\n'
            '    </div>\n'
            '  </div>\n'
            '  <p class="dim x-note">'
            '    Posts, own bonds, and third-party vouches are displayed separately and never combined into a single score.'
            '  </p>\n'
            '</section>\n'
            '<div class="x-id-sections">\n'
            f'  <section class="x-card"><h2 class="x-sec-h2">Posts ({len(out["posts"])})</h2>{posts_html}</section>\n'
            f'  <section class="x-card"><h2 class="x-sec-h2">Bonds ({len(out["bonds"])})</h2>{bonds_html}</section>\n'
            f'  <section class="x-card"><h2 class="x-sec-h2">Vouches ({len(out["vouches"])})</h2>{vouches_html}</section>\n'
            '</div>\n'
            '<details class="x-drawer" id="inspect-bytes">\n'
            '  <summary>Inspect Bytes / Receipts</summary>\n'
            '  <div class="x-drawer-body x-table-wrap">\n'
            '    <table>\n'
            f'      <tr><th>x-only Pubkey</th><td><code>{_esc(key)}</code></td></tr>\n'
            f'      <tr><th>Standing</th><td><code>{_esc(standing)}</code></td></tr>\n'
            f'      <tr><th>Endpoints</th><td><a href="{_esc(key_json_href)}">{_esc(key_json_href)}</a> &middot; <a href="{_esc(key_dl_href)}">deeplink JSON</a> &middot; <a href="/graph/relay.json">/graph/relay.json</a> &middot; <a href="/descriptor.json">/descriptor.json</a></td></tr>\n'
            '    </table>\n'
            '  </div>\n'
            '</details>\n'
        )
        html_doc = _render_shell(
            f"Identity {display_name or key[:16]} — {self.config['name']} ({self.config['ticker']})",
            body,
            active="read",
            ticker=str(self.config["ticker"]),
            name=str(self.config["name"]),
            subtitle=key[:12] + "…",
        )
        return self._html_resp(200, html_doc)

    def dispatch(
        self,
        method: str,
        raw_path: str,
        body: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        method = method.upper()
        hdrs = {k.lower(): v for k, v in (headers or {}).items()}
        accept = hdrs.get("accept", "")
        u = urlsplit(raw_path)
        path = u.path
        query = parse_qs(u.query, keep_blank_values=True)

        if method == "POST":
            if path.rstrip("/") == "/graph/relay":
                return self._handle_relay_post(body)
            return self._json_resp(405, {"error": f"POST not allowed on {path}"})

        if method not in ("GET", "HEAD"):
            return self._json_resp(405, {"error": f"method {method} not allowed"})

        if path in ("/", "/index.html"):
            code, rh, content = self._html_resp(200, self.index_html)
        elif path == "/descriptor.json":
            code, rh, content = self._json_resp(200, self.descriptor)
        elif path == "/healthz":
            code, rh, content = self._json_resp(
                200,
                {
                    "ok": True,
                    "ticker": self.config["ticker"],
                    "descriptor_hash": self.config["descriptor_hash"],
                    "mining_enabled": False,
                    "holds_key": False,
                    "spends_coins": False,
                },
            )
        elif path == "/d" or path.startswith("/d/"):
            code, rh, content = self._handle_deeplink(path, query, accept)
        elif path.startswith("/chain/header/"):
            ref = unquote(path[len("/chain/header/"):])
            code, rh, content = self._handle_header(ref)
        elif path == "/graph/superchain.json":
            code, rh, content = self._json_resp(200, self.superchain)
        elif path in ("/graph/relay", "/graph/relay.json"):
            code, rh, content = self._json_resp(200, self._relay_describe())
        elif path == "/graph/relay/queue.json":
            now = int(time.time())
            with self._lock:
                self._expire_relay_locked(now)
                waiting = sorted(
                    (dict(r) for r in self._relay_queue.values() if r.get("status") == "queued"),
                    key=lambda r: (-r["bits"], r["queued_at"], r["statement"]),
                )
            code, rh, content = self._json_resp(200, {"waiting": waiting, "holds_key": False, "spends_coins": False})
        elif path.startswith("/graph/relay/"):
            st = unquote(path[len("/graph/relay/"):]).removesuffix(".json").lower()
            now = int(time.time())
            with self._lock:
                self._expire_relay_locked(now)
                rec = self._relay_queue.get(st)
                rec_copy = dict(rec) if rec is not None else None
            if rec_copy is None:
                code, rh, content = self._json_resp(404, {"error": f"no queued post with statement {st}"})
            else:
                code, rh, content = self._json_resp(200, rec_copy)
        elif path.startswith("/post/"):
            code, rh, content = self._handle_post_get(unquote(path[len("/post/"):]), accept)
        elif path.startswith("/graph/id/"):
            code, rh, content = self._handle_identity_get(unquote(path[len("/graph/id/"):]), accept)
        else:
            code, rh, content = self._json_resp(404, {"error": f"not found: {path}", "routes": self.config.get("routes", [])})

        if method == "HEAD":
            rh["Content-Length"] = str(len(content))
            return code, rh, b""
        return code, rh, content


def make_handler(app: ForkPagesApp):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A002
            if os.environ.get("PAGES_QUIET", "0") != "1":
                super().log_message(fmt, *args)

        def _respond(self, method: str) -> None:
            body = b""
            if method == "POST":
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    n = -1
                if n < 0 or n > int(app.relay_cfg.get("max_body_bytes", 16384)):
                    code, hdrs, out = app._json_resp(400, {"error": "invalid or oversized Content-Length"})
                else:
                    body = self.rfile.read(n) if n > 0 else b""
                    code, hdrs, out = app.dispatch(method, self.path, body, dict(self.headers.items()))
            else:
                code, hdrs, out = app.dispatch(method, self.path, b"", dict(self.headers.items()))
            self.send_response(code)
            for k, v in hdrs.items():
                self.send_header(k, v)
            if "Content-Length" not in hdrs:
                self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            if out:
                self.wfile.write(out)

        def do_GET(self) -> None:
            self._respond("GET")

        def do_HEAD(self) -> None:
            self._respond("HEAD")

        def do_POST(self) -> None:
            self._respond("POST")

    return Handler


def make_server(host: str = "127.0.0.1", port: int = __PAGES_PORT__, app: ForkPagesApp | None = None) -> ThreadingHTTPServer:
    application = app or ForkPagesApp(KIT_ROOT)
    return ThreadingHTTPServer((host, int(port)), make_handler(application))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__DESC_LITERAL__)
    ap.add_argument("--host", default=os.environ.get("PAGES_BIND", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PAGES_PORT", "__PAGES_PORT__")))
    ap.add_argument("--rpc-url", default=os.environ.get("FORK_RPC_URL", ""))
    ap.add_argument("--check-only", action="store_true")
    args = ap.parse_args(argv)
    app = ForkPagesApp(KIT_ROOT, rpc_url=args.rpc_url)
    if args.check_only:
        print(json.dumps({"ok": True, "ticker": app.config["ticker"], "routes": app.config["routes"], "mining_enabled": False}))
        return 0
    srv = make_server(args.host, args.port, app)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def render_pages_server_py(ctx: dict) -> str:
    """Render self-contained Python 3.10+ stdlib-only explorer/pages HTTP server (pages/server.py)."""
    ticker = ctx["ticker"]
    name_doc = ctx["name"].replace("\\", "\\\\").replace('"""', '\\"\\"\\"')
    desc_literal = json.dumps(f"{ctx['name']} ({ticker}) explorer & pages server (keyless, mining OFF)")
    pages_port = str(int(ctx["pages_port"]))
    return (
        _SERVER_TEMPLATE
        .replace("__NAME_DOC__", name_doc)
        .replace("__TICKER__", ticker)
        .replace("__PAGES_PORT__", pages_port)
        .replace("__DESC_LITERAL__", desc_literal)
        .replace("__EXPLORER_CSS_LITERAL__", json.dumps(EXPLORER_CSS))
        .replace("__EXPLORER_JS_LITERAL__", json.dumps(EXPLORER_JS))
    )
