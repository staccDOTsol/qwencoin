# `p4i-aichat-theme` — `aichat.fyi` Visual Parity, WCAG 2.1 Contrast & Zero-CDN CSP Auditor

Pure Python 3 standard-library CLI and library for auditing single-file HTML dashboards (starting with `pay4vwork/protocol/pay4inference_dash.html`) against `aichat.fyi` visual parity, exact WCAG 2.1 contrast ratios, zero-CDN Content Security Policy (CSP) safety, responsive breakpoints, and keyboard accessibility, emitting a deterministic `aichat-theme-tokens.json` artifact.

## In Plain English

This tool inspects a web page's built-in styles, markup, and scripts offline without needing a browser or third-party packages. It checks whether text colors are easy to read on dark backgrounds, confirms no external tracking or font servers are loaded, verifies keyboard focus and screen-reader labels, and writes a clean JSON summary of the color theme.

## Audit Coverage

- **CSS Design Tokens & `aichat.fyi` Visual Parity:** Extracts `:root` and theme-override custom properties, maps semantic roles (`--bg`, `--surface`, `--surface-2`, `--text`, `--muted`, `--dim`, `--cyan`, `--emerald`, `--amber`, `--rose`), and scores 10 visual-parity dimensions against the canonical `aichat.fyi` dark-first design system.
- **Exact WCAG 2.1 Luminance & Contrast:** Computes exact sRGB relative luminance and contrast ratios across token matrices, Porter-Duff alpha-composited tinted badges, linear-gradient button stops, CSS rules, inline styles, and focus rings (`>= 4.5:1` AA normal text, `>= 3.0:1` AA large text and UI controls), plus minimal hue-preserving hex fixes for any sub-4.5:1 tokens.
- **Zero-CDN & Strict CSP Security:** Parses HTML, CSS (`@import`, `@font-face`, remote `url()`), and JS to confirm zero external CDNs/fonts/scripts, zero `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`eval`/`new Function`/string-timer sinks, and zero inline `on*` handlers or `javascript:` URIs; emits exact SHA-256 CSP hashes and a ready-to-deploy `Content-Security-Policy` header.
- **Responsive Layout & Keyboard Accessibility:** Verifies zoom-safe `<meta name="viewport">`, `@media` mobile/tablet breakpoints, `:focus-visible` outlines (and `>= 3.0:1` focus-ring contrast), `aria-*` and `role` inventory, referential integrity for `aria-controls`/`aria-labelledby`/`label[for]`, and `Escape` modal dismissal.

## Quick Usage

```bash
# Audit pay4inference_dash.html and emit aichat-theme-tokens.json
python -B aichat_theme_audit.py audit pay4vwork/protocol/pay4inference_dash.html \
  --tokens-out aichat-theme-tokens.json

# Fail CI if any normal-text contrast pair falls below 4.5:1 AA
python -B aichat_theme_audit.py audit target.html --strict-aa --fail-on error

# Check exact WCAG 2.1 contrast for any CSS color pair (with optional backdrop)
python -B aichat_theme_audit.py contrast "#F43F5E" "rgba(244, 63, 94, 0.13)" --over "#0E1320"
```

## Measured Snapshot (`pay4vwork/protocol/pay4inference_dash.html`)

| Check | Result | Details |
| :--- | :---: | :--- |
| `aichat.fyi` Visual Parity | `100/100` | 10/10 dimensions (dark canvas, elevation ladder, system sans/mono, `tabular-nums`, sticky blur topbar, pill geometry, zero-CDN) |
| Zero External CDNs / Assets | `PASS` | `0` external scripts, fonts, stylesheets, or remote assets |
| Zero Unsafe DOM/JS Sinks | `PASS` | `0` `innerHTML`/`eval`/inline `on*` handlers; SHA-256 CSP hashes emitted |
| WCAG 2.1 Large / UI (`>= 3.0:1`) | `PASS` | `140/140` evaluated color pairs pass (min `3.19:1`, max `18.17:1`) |
| WCAG 2.1 Normal Text (`>= 4.5:1`) | `126/140` | Flags `--dim` (`#64748B`, min `3.19:1` -> suggest `#7E8DA2`) and tinted/hover `--rose` (`#F43F5E`, min `4.09:1` -> suggest `#F5526E`) |
| Responsive `@media` | `PASS` | Zoom-safe viewport + `6` breakpoints (`640..1120px`) |
| Keyboard & ARIA Accessibility | `PASS` | `38` static `aria-*` attrs, `25` roles, `0` broken ID refs, `:focus-visible` ring (`> 9:1`), `Escape` handler |

Artifact emitted deterministically to [`aichat-theme-tokens.json`](aichat-theme-tokens.json).

## Verification

```bash
python -B test_aichat_theme.py
```

> **Research & Candor Notice:** Experimental, unaudited open-source research software for static UI verification — not financial or investment advice. Static CSS and HTML inspection verifies declared design tokens, contrast math, and DOM safety rules, and complements (rather than replaces) live browser and screen-reader testing.
