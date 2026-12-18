#!/usr/bin/env python3
"""aichat.fyi Visual Parity, WCAG 2.1 AA Contrast & Zero-CDN CSP Auditor.

Pure Python 3 standard-library CLI and importable auditing engine for static
single-file HTML dashboards (such as ``pay4vwork/protocol/pay4inference_dash.html``).

Capabilities:
  1. CSS design-token extraction (``:root``, light/dark theme overrides, typography,
     geometry) and canonical ``aichat.fyi`` visual-parity evaluation.
  2. Exact WCAG 2.1 relative luminance and contrast-ratio verification across all
     foreground/background token combinations, rule-level components, tinted alpha
     composites (Porter-Duff source-over), linear-gradient stops, and inline styles,
     checking >= 4.5:1 AA for normal text and >= 3.0:1 AA for large text / UI controls,
     plus exact minimal-delta AA remediation hex recommendations.
  3. Zero-CDN, zero external font/script/stylesheet, zero unsafe DOM/JS sink
     (``innerHTML``, ``outerHTML``, ``insertAdjacentHTML``, ``document.write``,
     ``eval``, ``new Function``, string timers), and zero inline ``on*`` event
     handler auditing, with SHA-256 CSP hash and strict CSP header generation.
  4. Responsive ``@media`` breakpoint and zoom-safe viewport auditing.
  5. Keyboard and screen-reader accessibility auditing (``aria-*``, ``role``,
     referential integrity for ``aria-controls``/``aria-labelledby``/``label[for]``,
     ``:focus-visible`` presence and WCAG 1.4.11 focus-ring contrast, Escape modal
     handling, landmarks, and heading hierarchy).
  6. Deterministic ``aichat-theme-tokens.json`` emission.

Usage:
    python -B aichat_theme_audit.py audit pay4vwork/protocol/pay4inference_dash.html \\
        --tokens-out aichat-theme-tokens.json
    python -B aichat_theme_audit.py contrast "#94A3B8" "#0E1320"
"""

from __future__ import annotations

import argparse
import base64
import colorsys
import dataclasses
import hashlib
from html.parser import HTMLParser
import json
import math
from pathlib import Path
import re
import sys
from typing import Any, Iterable, Sequence
from urllib.parse import urlsplit

SCHEMA_VERSION = "1.0.0"

# WCAG 2.1 contrast thresholds (W3C Recommendation)
WCAG_AA_NORMAL = 4.5
WCAG_AA_LARGE_OR_UI = 3.0
WCAG_AAA_NORMAL = 7.0
WCAG_AAA_LARGE = 4.5

# Canonical aichat.fyi reference design system (dark-first + light mode tokens)
AICHAT_REFERENCE_PROFILE: dict[str, Any] = {
    "name": "aichat.fyi",
    "polarity": "dark-first",
    "dark_tokens": {
        "--bg": "#000000",
        "--card": "#16181c",
        "--input": "#202327",
        "--hover": "#080808",
        "--navhover": "#181818",
        "--line": "#2f3336",
        "--fg": "#e7e9ea",
        "--dim": "#71767b",
        "--acc": "#1d9bf0",
        "--acc-h": "#1a8cd8",
        "--acc-tint": "rgba(29, 155, 240, 0.12)",
        "--ok": "#00ba7c",
        "--ok-tint": "rgba(0, 186, 124, 0.12)",
        "--warn": "#ffd400",
        "--bad": "#f4212e",
        "--pink": "#f91880",
        "--glass": "rgba(0, 0, 0, 0.78)",
        "--btn-fg": "#0f1419",
        "--btn-bg": "#eff3f4",
    },
    "light_tokens": {
        "--bg": "#ffffff",
        "--card": "#f7f9f9",
        "--input": "#eff3f4",
        "--hover": "#f7f9f9",
        "--line": "#eff3f4",
        "--fg": "#0f1419",
        "--dim": "#536471",
        "--acc": "#1d9bf0",
        "--ok": "#00ba7c",
        "--warn": "#c48b00",
        "--bad": "#f4212e",
        "--pink": "#f91880",
        "--glass": "rgba(255, 255, 255, 0.85)",
        "--btn-fg": "#ffffff",
        "--btn-bg": "#0f1419",
    },
    "typography": {
        "sans_family": '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif',
        "mono_family": "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
        "tabular_nums": True,
    },
    "chrome": {
        "sticky_glass_header": True,
        "pill_radius_px": 999,
        "card_radius_range_px": [8, 16],
        "zero_external_fonts": True,
        "zero_external_cdns": True,
    },
}

# Known external CDN / webfont hosts forbidden in zero-CDN surfaces
KNOWN_CDN_HOSTS: frozenset[str] = frozenset(
    {
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "cdn.jsdelivr.net",
        "unpkg.com",
        "cdnjs.cloudflare.com",
        "esm.sh",
        "cdn.skypack.dev",
        "cdn.tailwindcss.com",
        "maxcdn.bootstrapcdn.com",
        "stackpath.bootstrapcdn.com",
        "code.jquery.com",
        "ajax.googleapis.com",
        "use.fontawesome.com",
        "kit.fontawesome.com",
        "use.typekit.net",
        "ga.jspm.io",
        "polyfill.io",
        "cdn.polyfill.io",
        "www.googletagmanager.com",
        "www.google-analytics.com",
    }
)

# Standard XML/SVG namespaces (never fetched over the network by browsers)
SAFE_XML_NAMESPACES: frozenset[str] = frozenset(
    {
        "http://www.w3.org/2000/svg",
        "http://www.w3.org/1999/xlink",
        "http://www.w3.org/1999/xhtml",
        "http://www.w3.org/XML/1998/namespace",
        "http://www.w3.org/2000/xmlns/",
    }
)

VOID_HTML_TAGS: frozenset[str] = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)

NAMED_CSS_COLORS: dict[str, tuple[float, float, float, float]] = {
    "transparent": (0.0, 0.0, 0.0, 0.0),
    "black": (0.0, 0.0, 0.0, 1.0),
    "white": (255.0, 255.0, 255.0, 1.0),
    "red": (255.0, 0.0, 0.0, 1.0),
    "green": (0.0, 128.0, 0.0, 1.0),
    "lime": (0.0, 255.0, 0.0, 1.0),
    "blue": (0.0, 0.0, 255.0, 1.0),
    "yellow": (255.0, 255.0, 0.0, 1.0),
    "cyan": (0.0, 255.0, 255.0, 1.0),
    "aqua": (0.0, 255.0, 255.0, 1.0),
    "magenta": (255.0, 0.0, 255.0, 1.0),
    "fuchsia": (255.0, 0.0, 255.0, 1.0),
    "gray": (128.0, 128.0, 128.0, 1.0),
    "grey": (128.0, 128.0, 128.0, 1.0),
    "silver": (192.0, 192.0, 192.0, 1.0),
    "maroon": (128.0, 0.0, 0.0, 1.0),
    "olive": (128.0, 128.0, 0.0, 1.0),
    "navy": (0.0, 0.0, 128.0, 1.0),
    "teal": (0.0, 128.0, 128.0, 1.0),
    "purple": (128.0, 0.0, 128.0, 1.0),
    "orange": (255.0, 165.0, 0.0, 1.0),
    "pink": (255.0, 192.0, 203.0, 1.0),
    "gold": (255.0, 215.0, 0.0, 1.0),
    "coral": (255.0, 127.0, 80.0, 1.0),
    "crimson": (220.0, 20.0, 60.0, 1.0),
    "indigo": (75.0, 0.0, 130.0, 1.0),
    "violet": (238.0, 130.0, 238.0, 1.0),
    "slateblue": (106.0, 90.0, 205.0, 1.0),
    "slategray": (112.0, 128.0, 144.0, 1.0),
    "slategrey": (112.0, 128.0, 144.0, 1.0),
    "darkgray": (169.0, 169.0, 169.0, 1.0),
    "darkgrey": (169.0, 169.0, 169.0, 1.0),
    "lightgray": (211.0, 211.0, 211.0, 1.0),
    "lightgrey": (211.0, 211.0, 211.0, 1.0),
    "rebeccapurple": (102.0, 51.0, 153.0, 1.0),
}

# ---------------------------------------------------------------------------
# Color & Exact WCAG 2.1 Contrast Math
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class RGBA:
    """sRGB color with channels in [0, 255] and alpha in [0.0, 1.0]."""

    r: float
    g: float
    b: float
    a: float = 1.0

    def clamp(self) -> "RGBA":
        return RGBA(
            r=min(255.0, max(0.0, self.r)),
            g=min(255.0, max(0.0, self.g)),
            b=min(255.0, max(0.0, self.b)),
            a=min(1.0, max(0.0, self.a)),
        )

    def to_hex(self, include_alpha: bool = False) -> str:
        c = self.clamp()
        ri = int(round(c.r))
        gi = int(round(c.g))
        bi = int(round(c.b))
        if include_alpha and c.a < 0.999:
            ai = int(round(c.a * 255.0))
            return f"#{ri:02X}{gi:02X}{bi:02X}{ai:02X}"
        return f"#{ri:02X}{gi:02X}{bi:02X}"

    def to_css(self) -> str:
        c = self.clamp()
        if c.a >= 0.999:
            return c.to_hex()
        return f"rgba({int(round(c.r))}, {int(round(c.g))}, {int(round(c.b))}, {round(c.a, 4)})"


def composite_over(fg: RGBA, bg: RGBA) -> RGBA:
    """Porter-Duff source-over alpha compositing of ``fg`` over opaque/semi ``bg``."""
    f = fg.clamp()
    b = bg.clamp()
    out_a = f.a + b.a * (1.0 - f.a)
    if out_a <= 1e-12:
        return RGBA(0.0, 0.0, 0.0, 0.0)
    out_r = (f.r * f.a + b.r * b.a * (1.0 - f.a)) / out_a
    out_g = (f.g * f.a + b.g * b.a * (1.0 - f.a)) / out_a
    out_b = (f.b * f.a + b.b * b.a * (1.0 - f.a)) / out_a
    return RGBA(out_r, out_g, out_b, out_a)


def _srgb_channel_to_linear(channel_255: float) -> float:
    """WCAG 2.1 sRGB transfer linearization for a channel in [0, 255]."""
    s = min(1.0, max(0.0, channel_255 / 255.0))
    if s <= 0.04045:
        return s / 12.92
    return ((s + 0.055) / 1.055) ** 2.4


def relative_luminance(color: RGBA) -> float:
    """Exact WCAG 2.1 relative luminance in [0.0, 1.0]."""
    r_lin = _srgb_channel_to_linear(color.r)
    g_lin = _srgb_channel_to_linear(color.g)
    b_lin = _srgb_channel_to_linear(color.b)
    return 0.2126 * r_lin + 0.7152 * g_lin + 0.0722 * b_lin


def contrast_ratio(fg: RGBA, bg: RGBA, backdrop: RGBA | None = None) -> float:
    """Exact WCAG 2.1 contrast ratio in [1.0, 21.0], compositing alpha if needed."""
    eff_bg = bg
    if eff_bg.a < 0.999:
        base = backdrop if backdrop is not None else RGBA(0.0, 0.0, 0.0, 1.0)
        eff_bg = composite_over(eff_bg, base)
    eff_fg = composite_over(fg, eff_bg) if fg.a < 0.999 else fg
    l1 = relative_luminance(eff_fg)
    l2 = relative_luminance(eff_bg)
    hi = max(l1, l2)
    lo = min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def suggest_aa_color(fg: RGBA, bg: RGBA, target_ratio: float = WCAG_AA_NORMAL) -> str | None:
    """Compute a minimal hue-preserving hex adjustment for ``fg`` to hit ``target_ratio``.

    Preserves hue and saturation while binary-searching lightness toward white (on
    dark surfaces) or black (on light surfaces). Returns ``None`` if already compliant.
    """
    eff_bg = composite_over(bg, RGBA(0.0, 0.0, 0.0, 1.0)) if bg.a < 0.999 else bg
    eff_fg = composite_over(fg, eff_bg) if fg.a < 0.999 else fg
    if contrast_ratio(eff_fg, eff_bg) >= target_ratio:
        return None

    bg_lum = relative_luminance(eff_bg)
    lighten = bg_lum < 0.17912878474779204  # geometric midpoint between 0 and 1 luminance

    h, l_orig, s = colorsys.rgb_to_hls(eff_fg.r / 255.0, eff_fg.g / 255.0, eff_fg.b / 255.0)
    lo_l, hi_l = (l_orig, 1.0) if lighten else (0.0, l_orig)

    best_rgb: RGBA | None = None
    for _ in range(32):
        mid = (lo_l + hi_l) / 2.0
        r, g, b = colorsys.hls_to_rgb(h, mid, s)
        cand = RGBA(round(r * 255.0), round(g * 255.0), round(b * 255.0), 1.0)
        cr = contrast_ratio(cand, eff_bg)
        if cr >= target_ratio:
            best_rgb = cand
            if lighten:
                hi_l = mid
            else:
                lo_l = mid
        else:
            if lighten:
                lo_l = mid
            else:
                hi_l = mid

    if best_rgb is not None:
        return best_rgb.to_hex()
    return "#FFFFFF" if lighten else "#000000"


_HEX_RE = re.compile(r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
_RGB_FUNC_RE = re.compile(r"^rgba?\(\s*([^)]+?)\s*\)$", re.IGNORECASE)
_HSL_FUNC_RE = re.compile(r"^hsla?\(\s*([^)]+?)\s*\)$", re.IGNORECASE)
_VAR_RE = re.compile(r"var\(\s*(--[A-Za-z0-9_-]+)\s*(?:,\s*([^()]+(?:\([^)]*\)[^()]*)*))?\)")


def _parse_alpha(tok: str) -> float | None:
    t = tok.strip()
    if t.endswith("%"):
        try:
            return min(1.0, max(0.0, float(t[:-1]) / 100.0))
        except ValueError:
            return None
    try:
        return min(1.0, max(0.0, float(t)))
    except ValueError:
        return None


def _parse_rgb_channel(tok: str) -> float | None:
    t = tok.strip()
    if t.endswith("%"):
        try:
            return min(255.0, max(0.0, float(t[:-1]) * 2.55))
        except ValueError:
            return None
    try:
        return min(255.0, max(0.0, float(t)))
    except ValueError:
        return None


def resolve_css_vars(value: str, tokens: dict[str, str], _depth: int = 0) -> str:
    """Resolve nested CSS ``var(--name, fallback)`` expressions with cycle protection."""
    if _depth > 12 or "var(" not in value:
        return value.strip()

    def _repl(match: re.Match[str]) -> str:
        name = match.group(1)
        fallback = match.group(2)
        if name in tokens:
            return resolve_css_vars(tokens[name], tokens, _depth + 1)
        if fallback is not None:
            return resolve_css_vars(fallback.strip(), tokens, _depth + 1)
        return match.group(0)

    resolved = _VAR_RE.sub(_repl, value)
    if resolved != value and "var(" in resolved:
        return resolve_css_vars(resolved, tokens, _depth + 1)
    return resolved.strip()


def parse_css_color(raw: str, tokens: dict[str, str] | None = None) -> RGBA | None:
    """Parse a single CSS color token/literal into ``RGBA``, or ``None`` if non-color."""
    if not raw:
        return None
    val = resolve_css_vars(raw, tokens or {}).strip()
    if not val:
        return None
    # Strip trailing !important if present
    val = re.sub(r"\s*!important\s*$", "", val, flags=re.IGNORECASE).strip()
    low = val.lower()
    if low in ("inherit", "initial", "unset", "revert", "none", "currentcolor", "auto"):
        return None
    if low in NAMED_CSS_COLORS:
        return RGBA(*NAMED_CSS_COLORS[low])

    m_hex = _HEX_RE.match(val)
    if m_hex:
        hx = m_hex.group(1)
        if len(hx) == 3:
            r, g, b = (int(c * 2, 16) for c in hx)
            return RGBA(float(r), float(g), float(b), 1.0)
        if len(hx) == 4:
            r, g, b, a = (int(c * 2, 16) for c in hx)
            return RGBA(float(r), float(g), float(b), a / 255.0)
        if len(hx) == 6:
            return RGBA(float(int(hx[0:2], 16)), float(int(hx[2:4], 16)), float(int(hx[4:6], 16)), 1.0)
        if len(hx) == 8:
            return RGBA(
                float(int(hx[0:2], 16)),
                float(int(hx[2:4], 16)),
                float(int(hx[4:6], 16)),
                int(hx[6:8], 16) / 255.0,
            )

    m_rgb = _RGB_FUNC_RE.match(val)
    if m_rgb:
        inner = m_rgb.group(1).strip()
        alpha = 1.0
        if "/" in inner:
            left, right = inner.split("/", 1)
            a_val = _parse_alpha(right)
            if a_val is None:
                return None
            alpha = a_val
            parts = [p for p in re.split(r"[\s,]+", left.strip()) if p]
        else:
            parts = [p for p in re.split(r"[\s,]+", inner) if p]
            if len(parts) == 4:
                a_val = _parse_alpha(parts[3])
                if a_val is None:
                    return None
                alpha = a_val
                parts = parts[:3]
        if len(parts) != 3:
            return None
        ch = [_parse_rgb_channel(p) for p in parts]
        if any(c is None for c in ch):
            return None
        return RGBA(ch[0], ch[1], ch[2], alpha)  # type: ignore[arg-type]

    m_hsl = _HSL_FUNC_RE.match(val)
    if m_hsl:
        inner = m_hsl.group(1).strip()
        alpha = 1.0
        if "/" in inner:
            left, right = inner.split("/", 1)
            a_val = _parse_alpha(right)
            if a_val is None:
                return None
            alpha = a_val
            parts = [p for p in re.split(r"[\s,]+", left.strip()) if p]
        else:
            parts = [p for p in re.split(r"[\s,]+", inner) if p]
            if len(parts) == 4:
                a_val = _parse_alpha(parts[3])
                if a_val is None:
                    return None
                alpha = a_val
                parts = parts[:3]
        if len(parts) != 3:
            return None
        try:
            hue_str = parts[0].lower()
            if hue_str.endswith("deg"):
                hue = float(hue_str[:-3])
            elif hue_str.endswith("turn"):
                hue = float(hue_str[:-4]) * 360.0
            elif hue_str.endswith("rad"):
                hue = math.degrees(float(hue_str[:-3]))
            else:
                hue = float(hue_str)
            sat = float(parts[1].rstrip("%")) / 100.0
            lit = float(parts[2].rstrip("%")) / 100.0
        except ValueError:
            return None
        r, g, b = colorsys.hls_to_rgb((hue % 360.0) / 360.0, min(1.0, max(0.0, lit)), min(1.0, max(0.0, sat)))
        return RGBA(r * 255.0, g * 255.0, b * 255.0, alpha)

    return None


_COLOR_TOKEN_FINDER_RE = re.compile(
    r"#[0-9a-fA-F]{3,8}\b|rgba?\([^)]+\)|hsla?\([^)]+\)",
    re.IGNORECASE,
)


def extract_colors_from_css_value(raw: str, tokens: dict[str, str]) -> list[RGBA]:
    """Extract one or more ``RGBA`` colors from a CSS value (solid, var, or gradient)."""
    resolved = resolve_css_vars(raw, tokens)
    direct = parse_css_color(resolved, tokens)
    if direct is not None:
        return [direct]

    low = resolved.lower()
    if "gradient(" in low:
        found: list[RGBA] = []
        for m in _COLOR_TOKEN_FINDER_RE.finditer(resolved):
            c = parse_css_color(m.group(0), tokens)
            if c is not None and c.a > 0.0:
                found.append(c)
        return found

    # Handle shorthand like `background: #0A0F1B no-repeat` or `border: 1px solid #22D3EE`
    found = []
    for m in _COLOR_TOKEN_FINDER_RE.finditer(resolved):
        c = parse_css_color(m.group(0), tokens)
        if c is not None:
            found.append(c)
    if found:
        return found
    for tok in re.split(r"[\s,]+", resolved):
        c = parse_css_color(tok, tokens)
        if c is not None:
            found.append(c)
    return found


# ---------------------------------------------------------------------------
# CSS Parser (Comments, Tokens, Rules, @media, Focus Styles)
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class CSSRule:
    selector: str
    declarations: dict[str, str]
    media_query: str | None = None


@dataclasses.dataclass
class MediaQueryInfo:
    condition: str
    line: int
    max_width_px: int | None
    min_width_px: int | None
    selector_count: int


def strip_css_comments(css: str) -> str:
    """Replace CSS comments with matching newlines to preserve line numbers."""

    def _keep_newlines(m: re.Match[str]) -> str:
        return "\n" * m.group(0).count("\n")

    return re.sub(r"/\*.*?\*/", _keep_newlines, css, flags=re.DOTALL)


def parse_css_declarations(body: str) -> dict[str, str]:
    """Parse ``prop: value;`` pairs while respecting parentheses and quotes."""
    decls: dict[str, str] = {}
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    for ch in body:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
        elif ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == ";" and depth == 0:
            chunk = "".join(buf).strip()
            buf = []
            if ":" in chunk:
                k, v = chunk.split(":", 1)
                prop = k.strip().lower()
                if prop:
                    decls[prop] = v.strip()
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if ":" in tail:
        k, v = tail.split(":", 1)
        prop = k.strip().lower()
        if prop:
            decls[prop] = v.strip()
    return decls


def parse_css_blocks(css: str, base_line: int = 1) -> tuple[list[CSSRule], list[MediaQueryInfo]]:
    """Parse CSS rules and nested ``@media`` blocks accurately with brace matching."""
    cleaned = strip_css_comments(css)
    rules: list[CSSRule] = []
    medias: list[MediaQueryInfo] = []

    def _walk(src: str, offset_line: int, active_media: str | None) -> None:
        i = 0
        n = len(src)
        while i < n:
            while i < n and src[i].isspace():
                i += 1
            if i >= n:
                break
            start = i
            depth = 0
            quote: str | None = None
            open_brace = -1
            while i < n:
                ch = src[i]
                if quote:
                    if ch == quote:
                        quote = None
                    i += 1
                    continue
                if ch in ("'", '"'):
                    quote = ch
                    i += 1
                    continue
                if ch == ";" and depth == 0:
                    # Top-level statement such as @import or @charset
                    i += 1
                    break
                if ch == "{":
                    if depth == 0:
                        open_brace = i
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        close_brace = i
                        header = src[start:open_brace].strip()
                        inner = src[open_brace + 1 : close_brace]
                        line_no = offset_line + src[:start].count("\n")
                        hdr_low = header.lower()
                        if hdr_low.startswith("@media"):
                            cond = header[6:].strip()
                            before_cnt = len(rules)
                            inner_line = offset_line + src[: open_brace + 1].count("\n")
                            _walk(inner, inner_line, cond)
                            sel_cnt = len(rules) - before_cnt
                            m_max = re.search(r"max-width\s*:\s*(\d+)\s*px", cond, re.IGNORECASE)
                            m_min = re.search(r"min-width\s*:\s*(\d+)\s*px", cond, re.IGNORECASE)
                            medias.append(
                                MediaQueryInfo(
                                    condition=cond,
                                    line=line_no,
                                    max_width_px=int(m_max.group(1)) if m_max else None,
                                    min_width_px=int(m_min.group(1)) if m_min else None,
                                    selector_count=sel_cnt,
                                )
                            )
                        elif hdr_low.startswith("@supports") or hdr_low.startswith("@layer"):
                            inner_line = offset_line + src[: open_brace + 1].count("\n")
                            _walk(inner, inner_line, active_media)
                        elif hdr_low.startswith("@keyframes") or hdr_low.startswith("@-webkit-keyframes"):
                            pass
                        elif not hdr_low.startswith("@"):
                            decls = parse_css_declarations(inner)
                            if decls:
                                rules.append(CSSRule(selector=header, declarations=decls, media_query=active_media))
                        i += 1
                        break
                i += 1
            else:
                break

    _walk(cleaned, base_line, None)
    return rules, medias


def _parse_font_size_px(raw: str | None, root_px: float = 14.0) -> float | None:
    if not raw:
        return None
    s = raw.strip().lower()
    m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*(px|rem|em|pt)$", s)
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2)
    if unit == "px":
        return val
    if unit in ("rem", "em"):
        return val * root_px
    if unit == "pt":
        return val * (4.0 / 3.0)
    return None


def _is_large_text(decls: dict[str, str], root_px: float = 14.0) -> bool:
    """WCAG 2.1 large text: >= 18pt (24px) regular, or >= 14pt (18.66px) bold (>= 700)."""
    px = _parse_font_size_px(decls.get("font-size"), root_px=root_px)
    if px is None:
        return False
    fw_raw = (decls.get("font-weight") or "").strip().lower()
    is_bold = fw_raw in ("bold", "bolder") or (fw_raw.isdigit() and int(fw_raw) >= 700)
    if px >= 24.0:
        return True
    if is_bold and px >= 18.66:
        return True
    return False


# ---------------------------------------------------------------------------
# HTML Document Inspector (Zero-CDN, Security Sinks, Responsive, Accessibility)
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class ExternalAssetHit:
    source: str  # html_attr | css_import | css_url | css_font_face | cdn_host
    tag_or_rule: str
    attribute: str
    url: str
    line: int
    reason: str


@dataclasses.dataclass
class UnsafeSinkHit:
    kind: str  # inline_handler | javascript_uri | dom_sink | js_eval
    location: str
    line: int
    excerpt: str
    detail: str


class _DocumentAuditParser(HTMLParser):
    """Strict HTML5 structural, security, zero-CDN, and accessibility parser."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.doctype: str = ""
        self.html_lang: str | None = None
        self.has_charset_meta: bool = False
        self.viewport_content: str | None = None
        self.title_text: str = ""
        self.tag_counts: dict[str, int] = {}
        self.ids: set[str] = set()
        self.duplicate_ids: list[str] = []
        self.aria_attr_counts: dict[str, int] = {}
        self.role_counts: dict[str, int] = {}
        self.aria_controls_refs: list[tuple[str, str, int]] = []
        self.aria_labelledby_refs: list[tuple[str, str, int]] = []
        self.label_for_refs: list[tuple[str, int]] = []
        self.form_controls: list[dict[str, Any]] = []
        self.buttons_missing_type: list[tuple[str, int]] = []
        self.positive_tabindex: list[tuple[str, str, int]] = []
        self.inline_style_elements: list[tuple[str, str, str, int]] = []
        self.inline_handlers: list[UnsafeSinkHit] = []
        self.external_assets: list[ExternalAssetHit] = []
        self.anchor_external_links: list[tuple[str, int]] = []
        self.style_blocks: list[tuple[int, str]] = []
        self.script_blocks: list[tuple[int, str]] = []
        self.balance_errors: list[str] = []
        self._stack: list[tuple[str, int]] = []
        self._in_style: bool = False
        self._in_script: bool = False
        self._in_title: bool = False
        self._label_depth: int = 0
        self._block_start_line: int = 1
        self._buf: list[str] = []

    def handle_decl(self, decl: str) -> None:
        if decl.lower().startswith("doctype"):
            self.doctype = decl

    def _inspect_attrs(self, tag: str, attrs: list[tuple[str, str | None]], line: int) -> None:
        attr_map: dict[str, str] = {}
        for k, v in attrs:
            kl = k.lower()
            val = v or ""
            attr_map[kl] = val

            if kl == "id" and val:
                if val in self.ids:
                    self.duplicate_ids.append(val)
                self.ids.add(val)

            if kl.startswith("aria-"):
                self.aria_attr_counts[kl] = self.aria_attr_counts.get(kl, 0) + 1
                if kl == "aria-controls" and val:
                    for ref in val.split():
                        self.aria_controls_refs.append((tag, ref, line))
                elif kl == "aria-labelledby" and val:
                    for ref in val.split():
                        self.aria_labelledby_refs.append((tag, ref, line))

            if kl == "role" and val:
                for role in val.split():
                    self.role_counts[role] = self.role_counts.get(role, 0) + 1

            # Inline on* event handlers (strict CSP / XSS violation)
            if kl.startswith("on") and len(kl) > 2:
                self.inline_handlers.append(
                    UnsafeSinkHit(
                        kind="inline_handler",
                        location=f"<{tag} {kl}=...>",
                        line=line,
                        excerpt=f"<{tag} {kl}=\"{val[:60]}\">",
                        detail=f"Inline HTML event handler attribute '{kl}' violates strict CSP.",
                    )
                )

            # javascript: URIs
            if kl in ("href", "src", "action", "formaction", "data"):
                if re.match(r"^\s*javascript\s*:", val, re.IGNORECASE):
                    self.inline_handlers.append(
                        UnsafeSinkHit(
                            kind="javascript_uri",
                            location=f"<{tag} {kl}=...>",
                            line=line,
                            excerpt=f"<{tag} {kl}=\"{val[:60]}\">",
                            detail=f"Dangerous 'javascript:' URI in '{kl}' attribute.",
                        )
                    )

            if kl == "tabindex":
                try:
                    if int(val.strip()) > 0:
                        self.positive_tabindex.append((tag, val.strip(), line))
                except ValueError:
                    pass

        if tag == "html" and "lang" in attr_map and attr_map["lang"].strip():
            self.html_lang = attr_map["lang"].strip()

        if tag == "meta":
            if "charset" in attr_map:
                self.has_charset_meta = True
            if attr_map.get("name", "").lower() == "viewport":
                self.viewport_content = attr_map.get("content", "")

        if tag == "label" and attr_map.get("for"):
            self.label_for_refs.append((attr_map["for"], line))

        if tag == "button" and "type" not in attr_map:
            self.buttons_missing_type.append((attr_map.get("id", ""), line))

        if tag in ("input", "select", "textarea"):
            itype = attr_map.get("type", "").lower()
            if itype not in ("hidden", "submit", "button", "reset"):
                self.form_controls.append(
                    {
                        "tag": tag,
                        "id": attr_map.get("id", ""),
                        "type": itype,
                        "aria_label": attr_map.get("aria-label", ""),
                        "aria_labelledby": attr_map.get("aria-labelledby", ""),
                        "placeholder": attr_map.get("placeholder", ""),
                        "inside_label": self._label_depth > 0,
                        "line": line,
                    }
                )

        if "style" in attr_map and attr_map["style"].strip():
            st = attr_map["style"].strip()
            if "color" in st.lower() or "background" in st.lower():
                self.inline_style_elements.append((tag, attr_map.get("id", ""), st, line))

        # External resource / CDN auditing on HTML tags
        self._check_external_resource(tag, attr_map, line)

    def _check_external_resource(self, tag: str, attr_map: dict[str, str], line: int) -> None:
        is_remote = lambda u: bool(re.match(r"^\s*(?:https?:)?//", u, re.IGNORECASE))

        if tag == "script" and "src" in attr_map:
            src = attr_map["src"].strip()
            self.external_assets.append(
                ExternalAssetHit(
                    source="html_attr",
                    tag_or_rule="<script>",
                    attribute="src",
                    url=src,
                    line=line,
                    reason="External <script src> violates single-file zero-CDN self-containment.",
                )
            )

        if tag == "link":
            href = attr_map.get("href", "").strip()
            rel = attr_map.get("rel", "").lower()
            if href and (is_remote(href) or any(r in rel for r in ("stylesheet", "preload", "preconnect", "dns-prefetch", "modulepreload"))):
                self.external_assets.append(
                    ExternalAssetHit(
                        source="html_attr",
                        tag_or_rule=f'<link rel="{rel or "unknown"}">',
                        attribute="href",
                        url=href,
                        line=line,
                        reason="External <link> stylesheet/font/preload violates zero-CDN policy.",
                    )
                )

        if tag in ("img", "iframe", "embed", "audio", "video", "source", "track"):
            for attr_name in ("src", "poster", "srcset"):
                val = attr_map.get(attr_name, "").strip()
                if val and is_remote(val):
                    self.external_assets.append(
                        ExternalAssetHit(
                            source="html_attr",
                            tag_or_rule=f"<{tag}>",
                            attribute=attr_name,
                            url=val,
                            line=line,
                            reason=f"External <{tag} {attr_name}> pulls remote third-party asset.",
                        )
                    )

        if tag == "object":
            val = attr_map.get("data", "").strip()
            if val and is_remote(val):
                self.external_assets.append(
                    ExternalAssetHit(
                        source="html_attr",
                        tag_or_rule="<object>",
                        attribute="data",
                        url=val,
                        line=line,
                        reason="External <object data> pulls remote asset.",
                    )
                )

        if tag == "a":
            href = attr_map.get("href", "").strip()
            if href and is_remote(href):
                self.anchor_external_links.append((href, line))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        line, _ = self.getpos()
        self.tag_counts[t] = self.tag_counts.get(t, 0) + 1
        if t not in VOID_HTML_TAGS:
            self._stack.append((t, line))
        if t == "label":
            self._label_depth += 1
        self._inspect_attrs(t, attrs, line)
        if t == "style":
            self._in_style = True
            self._block_start_line = line
            self._buf = []
        elif t == "script":
            self._in_script = True
            self._block_start_line = line
            self._buf = []
        elif t == "title":
            self._in_title = True
            self._buf = []

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        line, _ = self.getpos()
        self.tag_counts[t] = self.tag_counts.get(t, 0) + 1
        self._inspect_attrs(t, attrs, line)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in VOID_HTML_TAGS:
            return
        if t == "label":
            self._label_depth = max(0, self._label_depth - 1)
        if t == "style" and self._in_style:
            self.style_blocks.append((self._block_start_line, "".join(self._buf)))
            self._in_style = False
            self._buf = []
        elif t == "script" and self._in_script:
            self.script_blocks.append((self._block_start_line, "".join(self._buf)))
            self._in_script = False
            self._buf = []
        elif t == "title" and self._in_title:
            self.title_text = "".join(self._buf).strip()
            self._in_title = False
            self._buf = []

        if not self._stack:
            self.balance_errors.append(f"Unexpected closing </{t}> at line {self.getpos()[0]}")
            return
        top_tag, top_line = self._stack.pop()
        if top_tag != t:
            self.balance_errors.append(
                f"Mismatched closing </{t}> at line {self.getpos()[0]} (opened <{top_tag}> at line {top_line})"
            )

    def handle_data(self, data: str) -> None:
        if self._in_style or self._in_script or self._in_title:
            self._buf.append(data)


# ---------------------------------------------------------------------------
# Security Scanners (CSS External Assets & JS Unsafe Sinks)
# ---------------------------------------------------------------------------

_CSS_IMPORT_RE = re.compile(r"@import\s+(?:url\(\s*)?['\"]?([^'\")\s;]+)", re.IGNORECASE)
_CSS_URL_RE = re.compile(r"url\(\s*['\"]?([^'\")]+?)['\"]?\s*\)", re.IGNORECASE)
_CSS_FONT_FACE_RE = re.compile(r"@font-face\s*\{([^}]*)\}", re.IGNORECASE | re.DOTALL)

# Unsafe JavaScript sinks & dynamic code execution rules
_JS_SINK_PATTERNS: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    (
        "dom_sink",
        "innerHTML",
        re.compile(r"(?:\.\s*innerHTML\b|\[\s*['\"]innerHTML['\"]\s*\])"),
        "Forbidden 'innerHTML' sink (use DOM createElement + textContent).",
    ),
    (
        "dom_sink",
        "outerHTML",
        re.compile(r"(?:\.\s*outerHTML\b|\[\s*['\"]outerHTML['\"]\s*\])"),
        "Forbidden 'outerHTML' sink.",
    ),
    (
        "dom_sink",
        "insertAdjacentHTML",
        re.compile(r"\.\s*insertAdjacentHTML\s*\("),
        "Forbidden 'insertAdjacentHTML()' sink.",
    ),
    (
        "dom_sink",
        "document.write",
        re.compile(r"\bdocument\s*\.\s*write(?:ln)?\s*\("),
        "Forbidden 'document.write()' DOM injection sink.",
    ),
    (
        "js_eval",
        "eval",
        re.compile(r"(?<![.\w$])eval\s*\("),
        "Forbidden 'eval()' dynamic code execution.",
    ),
    (
        "js_eval",
        "new Function",
        re.compile(r"\bnew\s+Function\s*\("),
        "Forbidden 'new Function()' dynamic code execution.",
    ),
    (
        "js_eval",
        "string timer eval",
        re.compile(r"\bset(?:Timeout|Interval)\s*\(\s*['\"`]"),
        "Forbidden string-evaluated setTimeout/setInterval.",
    ),
    (
        "js_eval",
        "execScript",
        re.compile(r"\bexecScript\s*\("),
        "Forbidden 'execScript()' dynamic execution.",
    ),
)

_URL_IN_TEXT_RE = re.compile(r"https?://[^\s'\"`<>()]+", re.IGNORECASE)


def _strip_js_comments_preserve_lines(js: str) -> str:
    """Strip ``//`` and ``/* ... */`` JS comments outside strings while preserving lines."""
    out: list[str] = []
    i = 0
    n = len(js)
    quote: str | None = None
    while i < n:
        ch = js[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(js[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and js[i + 1] == "/":
            i += 2
            while i < n and js[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and js[i + 1] == "*":
            i += 2
            while i + 1 < n and not (js[i] == "*" and js[i + 1] == "/"):
                if js[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def scan_css_external_assets(style_blocks: Sequence[tuple[int, str]]) -> list[ExternalAssetHit]:
    hits: list[ExternalAssetHit] = []
    for base_line, css in style_blocks:
        cleaned = strip_css_comments(css)
        for m in _CSS_IMPORT_RE.finditer(cleaned):
            url = m.group(1).strip()
            line_no = base_line + cleaned[: m.start()].count("\n")
            hits.append(
                ExternalAssetHit(
                    source="css_import",
                    tag_or_rule="@import",
                    attribute="url",
                    url=url,
                    line=line_no,
                    reason="CSS @import loads external stylesheet/font.",
                )
            )
        for m in _CSS_FONT_FACE_RE.finditer(cleaned):
            block = m.group(1)
            for um in _CSS_URL_RE.finditer(block):
                url = um.group(1).strip()
                if not url.lower().startswith("data:"):
                    line_no = base_line + cleaned[: m.start() + um.start()].count("\n")
                    hits.append(
                        ExternalAssetHit(
                            source="css_font_face",
                            tag_or_rule="@font-face",
                            attribute="src",
                            url=url,
                            line=line_no,
                            reason="External @font-face webfont violates zero-CDN system font policy.",
                        )
                    )
        for m in _CSS_URL_RE.finditer(cleaned):
            url = m.group(1).strip()
            if re.match(r"^(?:https?:)?//", url, re.IGNORECASE):
                line_no = base_line + cleaned[: m.start()].count("\n")
                hits.append(
                    ExternalAssetHit(
                        source="css_url",
                        tag_or_rule="css url()",
                        attribute="url",
                        url=url,
                        line=line_no,
                        reason="Remote CSS url() asset violates zero-CDN offline self-containment.",
                    )
                )
    return hits


def scan_js_sinks_and_urls(
    script_blocks: Sequence[tuple[int, str]],
) -> tuple[list[UnsafeSinkHit], list[ExternalAssetHit], list[str]]:
    sink_hits: list[UnsafeSinkHit] = []
    cdn_hits: list[ExternalAssetHit] = []
    observed_origins: set[str] = set()

    for base_line, raw_js in script_blocks:
        stripped = _strip_js_comments_preserve_lines(raw_js)
        lines = stripped.splitlines()
        for idx, line in enumerate(lines):
            line_no = base_line + idx
            for kind, name, pat, detail in _JS_SINK_PATTERNS:
                if pat.search(line):
                    sink_hits.append(
                        UnsafeSinkHit(
                            kind=kind,
                            location=f"<script> ({name})",
                            line=line_no,
                            excerpt=line.strip()[:140],
                            detail=detail,
                        )
                    )

            for um in _URL_IN_TEXT_RE.finditer(line):
                url = um.group(0).rstrip(".,;:")
                if url in SAFE_XML_NAMESPACES:
                    continue
                parsed = urlsplit(url)
                host = (parsed.hostname or "").lower()
                if not host:
                    continue
                if host in KNOWN_CDN_HOSTS:
                    cdn_hits.append(
                        ExternalAssetHit(
                            source="cdn_host",
                            tag_or_rule="<script>",
                            attribute="url",
                            url=url,
                            line=line_no,
                            reason=f"Known CDN/webfont host '{host}' referenced inside <script>.",
                        )
                    )
                else:
                    origin = f"{parsed.scheme}://{parsed.netloc}"
                    observed_origins.add(origin)

    return sink_hits, cdn_hits, sorted(observed_origins)


def _sha256_csp_hash(content: str) -> str:
    digest = hashlib.sha256(content.encode("utf-8")).digest()
    return "sha256-" + base64.b64encode(digest).decode("ascii")


def build_strict_csp(
    style_blocks: Sequence[tuple[int, str]],
    script_blocks: Sequence[tuple[int, str]],
    has_inline_style_attrs: bool,
    observed_origins: Sequence[str],
) -> dict[str, Any]:
    style_hashes = [_sha256_csp_hash(css) for _, css in style_blocks]
    script_hashes = [_sha256_csp_hash(js) for _, js in script_blocks]

    script_src = " ".join(f"'{h}'" for h in script_hashes) if script_hashes else "'none'"
    style_parts = [f"'{h}'" for h in style_hashes]
    if has_inline_style_attrs:
        style_parts.append("'unsafe-inline'")
    style_src = " ".join(style_parts) if style_parts else "'none'"

    connect_parts = ["'self'"]
    for origin in observed_origins:
        parsed = urlsplit(origin)
        host = (parsed.hostname or "").lower()
        if host in ("127.0.0.1", "localhost"):
            if "http://127.0.0.1:*" not in connect_parts:
                connect_parts.append("http://127.0.0.1:*")
        elif origin not in connect_parts:
            connect_parts.append(origin)

    header = (
        f"default-src 'none'; "
        f"script-src {script_src}; "
        f"style-src {style_src}; "
        f"img-src 'self' data:; "
        f"font-src 'none'; "
        f"connect-src {' '.join(connect_parts)}; "
        f"object-src 'none'; "
        f"base-uri 'none'; "
        f"frame-ancestors 'none'; "
        f"form-action 'self'"
    )
    return {
        "recommended_header": header,
        "script_sha256_hashes": script_hashes,
        "style_sha256_hashes": style_hashes,
        "connect_src_origins": connect_parts,
    }


# ---------------------------------------------------------------------------
# Token Extraction, Contrast Matrix & Component Auditing
# ---------------------------------------------------------------------------

_SURFACE_TOKEN_HINTS = ("bg", "surface", "card", "canvas", "panel", "input", "hover", "navhover", "backdrop", "code", "rail")
_TEXT_TOKEN_HINTS = ("text", "fg", "muted", "dim", "ink", "label", "btn-fg")
_ACCENT_TOKEN_HINTS = ("emerald", "amber", "cyan", "violet", "rose", "acc", "ok", "warn", "bad", "pink", "primary", "success", "danger", "info", "error")


def _classify_token(name: str, val: str, parsed: RGBA | None) -> str:
    low = name.lower().lstrip("-")
    if low in ("sans", "mono", "serif", "font-sans", "font-mono", "font-family") or "font" in low:
        return "typography"
    if any(k in low for k in ("radius", "shadow", "gap", "space", "pad", "width", "height", "z-")):
        return "geometry_and_elevation"
    if parsed is None:
        return "other"
    if low.endswith(("-bg", "-bd", "-tint")) or any(k in low for k in ("border", "line", "glass", "modal-bg", "spine")):
        return "tints_and_borders"
    if any(low == h or low.startswith(h + "-") or low.endswith("-" + h) for h in _SURFACE_TOKEN_HINTS):
        return "surfaces"
    if any(low == h or low.startswith(h + "-") or low.endswith("-" + h) for h in _TEXT_TOKEN_HINTS):
        return "text"
    if any(low == h or low.startswith(h + "-") for h in _ACCENT_TOKEN_HINTS):
        return "accents"
    # Luminance heuristic fallback
    return "surfaces" if relative_luminance(parsed) < 0.08 else "accents"


@dataclasses.dataclass
class ContrastPairResult:
    pair_id: str
    scope: str  # token_matrix | tinted_token | css_rule | inline_style | focus_indicator
    context: str
    fg_expr: str
    bg_expr: str
    fg_hex: str
    bg_hex: str
    luminance_fg: float
    luminance_bg: float
    contrast_ratio: float
    usage: str  # normal_text | large_text | ui_control
    required_aa: float
    aa_normal_pass: bool
    aa_large_ui_pass: bool
    aaa_normal_pass: bool
    meets_required_aa: bool
    suggested_aa_fg: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _eval_pair(
    pair_id: str,
    scope: str,
    context: str,
    fg_expr: str,
    bg_expr: str,
    fg: RGBA,
    bg: RGBA,
    backdrop: RGBA | None = None,
    usage: str = "normal_text",
) -> ContrastPairResult:
    eff_bg = composite_over(bg, backdrop) if (bg.a < 0.999 and backdrop is not None) else (
        composite_over(bg, RGBA(0.0, 0.0, 0.0, 1.0)) if bg.a < 0.999 else bg
    )
    eff_fg = composite_over(fg, eff_bg) if fg.a < 0.999 else fg
    l_fg = relative_luminance(eff_fg)
    l_bg = relative_luminance(eff_bg)
    cr = (max(l_fg, l_bg) + 0.05) / (min(l_fg, l_bg) + 0.05)
    req = WCAG_AA_NORMAL if usage == "normal_text" else WCAG_AA_LARGE_OR_UI
    aa_norm = cr >= WCAG_AA_NORMAL
    aa_large = cr >= WCAG_AA_LARGE_OR_UI
    aaa_norm = cr >= WCAG_AAA_NORMAL
    meets = cr >= req
    suggestion = None if meets else suggest_aa_color(eff_fg, eff_bg, target_ratio=req)
    return ContrastPairResult(
        pair_id=pair_id,
        scope=scope,
        context=context,
        fg_expr=fg_expr,
        bg_expr=bg_expr,
        fg_hex=eff_fg.to_hex(),
        bg_hex=eff_bg.to_hex(),
        luminance_fg=round(l_fg, 6),
        luminance_bg=round(l_bg, 6),
        contrast_ratio=round(cr, 2),
        usage=usage,
        required_aa=req,
        aa_normal_pass=aa_norm,
        aa_large_ui_pass=aa_large,
        aaa_normal_pass=aaa_norm,
        meets_required_aa=meets,
        suggested_aa_fg=suggestion,
    )


def extract_theme_tokens(rules: Sequence[CSSRule]) -> dict[str, Any]:
    """Extract default ``:root`` tokens, light-theme overrides, and categorized palette."""
    root_tokens: dict[str, str] = {}
    light_tokens: dict[str, str] = {}
    dark_override_tokens: dict[str, str] = {}

    for rule in rules:
        sel = rule.selector.strip()
        sel_low = sel.lower()
        custom_props = {k: v for k, v in rule.declarations.items() if k.startswith("--")}
        if not custom_props:
            continue
        if any(s.strip() in (":root", "html") for s in sel_low.split(",")):
            root_tokens.update(custom_props)
        elif 'data-theme="light"' in sel_low or "data-theme='light'" in sel_low or (
            rule.media_query and "prefers-color-scheme: light" in rule.media_query.lower()
        ):
            light_tokens.update(custom_props)
        elif 'data-theme="dark"' in sel_low or "data-theme='dark'" in sel_low or (
            rule.media_query and "prefers-color-scheme: dark" in rule.media_query.lower()
        ):
            dark_override_tokens.update(custom_props)

    categorized: dict[str, dict[str, Any]] = {
        "surfaces": {},
        "text": {},
        "accents": {},
        "tints_and_borders": {},
        "typography": {},
        "geometry_and_elevation": {},
        "other": {},
    }
    parsed_colors: dict[str, RGBA] = {}
    for name, raw_val in root_tokens.items():
        c = parse_css_color(raw_val, root_tokens)
        cat = _classify_token(name, raw_val, c)
        if c is not None:
            parsed_colors[name] = c
            categorized[cat][name] = {
                "raw": raw_val,
                "hex": c.to_hex(include_alpha=True),
                "alpha": round(c.a, 4),
                "relative_luminance": round(relative_luminance(c), 6) if c.a >= 0.999 else None,
            }
        else:
            categorized[cat][name] = {"raw": raw_val}

    return {
        "root_raw": root_tokens,
        "light_override_raw": light_tokens,
        "dark_override_raw": dark_override_tokens,
        "categorized": categorized,
        "parsed_colors": parsed_colors,
    }


def _infer_canvas_bg(root_tokens: dict[str, str], parsed_colors: dict[str, RGBA], rules: Sequence[CSSRule]) -> tuple[str, RGBA]:
    for cand in ("--bg", "--canvas", "--background", "--surface"):
        if cand in parsed_colors and parsed_colors[cand].a >= 0.999:
            return cand, parsed_colors[cand]
    for r in rules:
        if any(s.strip().lower() in ("body", "html, body", "html,body", "html") for s in r.selector.split(",")):
            bg_expr = r.declarations.get("background-color") or r.declarations.get("background")
            if bg_expr:
                cols = extract_colors_from_css_value(bg_expr, root_tokens)
                opaque = [c for c in cols if c.a >= 0.999]
                if opaque:
                    return bg_expr, opaque[-1]
    return "#000000", RGBA(0.0, 0.0, 0.0, 1.0)


def _infer_primary_surface_bg(root_tokens: dict[str, str], parsed_colors: dict[str, RGBA], fallback: tuple[str, RGBA]) -> tuple[str, RGBA]:
    for cand in ("--surface", "--card", "--surface-1", "--panel", "--bg"):
        if cand in parsed_colors and parsed_colors[cand].a >= 0.999:
            return cand, parsed_colors[cand]
    return fallback


def evaluate_contrast_pairs(
    rules: Sequence[CSSRule],
    token_info: dict[str, Any],
    inline_styles: Sequence[tuple[str, str, str, int]],
) -> tuple[list[ContrastPairResult], list[ContrastPairResult]]:
    """Compute exact WCAG 2.1 contrast across token matrix, rules, inline styles, and focus rings."""
    root_tokens: dict[str, str] = token_info["root_raw"]
    parsed_colors: dict[str, RGBA] = token_info["parsed_colors"]
    cat = token_info["categorized"]

    canvas_name, canvas_rgba = _infer_canvas_bg(root_tokens, parsed_colors, rules)
    surface_name, surface_rgba = _infer_primary_surface_bg(root_tokens, parsed_colors, (canvas_name, canvas_rgba))

    root_px = 14.0
    for r in rules:
        if any(s.strip().lower() in ("html", "body", "html, body", "html,body") for s in r.selector.split(",")):
            px = _parse_font_size_px(r.declarations.get("font-size"), root_px=16.0)
            if px:
                root_px = px

    pairs: list[ContrastPairResult] = []
    seen_keys: set[tuple[str, str, str, str]] = set()

    def _add(res: ContrastPairResult) -> None:
        key = (res.scope, res.context, res.fg_hex, res.bg_hex)
        if key not in seen_keys:
            seen_keys.add(key)
            pairs.append(res)

    # 1. Token Matrix: every opaque foreground (text + accent) x every opaque surface
    opaque_surfaces: list[tuple[str, RGBA]] = [
        (name, parsed_colors[name])
        for name in cat["surfaces"]
        if name in parsed_colors and parsed_colors[name].a >= 0.999
    ]
    if not opaque_surfaces:
        opaque_surfaces = [(canvas_name, canvas_rgba)]

    opaque_foregrounds: list[tuple[str, RGBA, str]] = []
    for group_name in ("text", "accents"):
        for name in cat[group_name]:
            if name in parsed_colors and parsed_colors[name].a >= 0.999:
                # Skip button inverse foregrounds like --btn-fg that are paired with --btn-bg
                if name.lower() in ("--btn-fg", "--btn-bg"):
                    continue
                opaque_foregrounds.append((name, parsed_colors[name], group_name))

    for fg_name, fg_rgba, _grp in opaque_foregrounds:
        for bg_name, bg_rgba in opaque_surfaces:
            pid = f"token:{fg_name}_on_{bg_name}"
            _add(
                _eval_pair(
                    pair_id=pid,
                    scope="token_matrix",
                    context=f"{fg_name} on {bg_name}",
                    fg_expr=fg_name,
                    bg_expr=bg_name,
                    fg=fg_rgba,
                    bg=bg_rgba,
                    usage="normal_text",
                )
            )

    # Explicit inverse button pair if present (--btn-fg on --btn-bg)
    if "--btn-fg" in parsed_colors and "--btn-bg" in parsed_colors:
        _add(
            _eval_pair(
                pair_id="token:--btn-fg_on_--btn-bg",
                scope="token_matrix",
                context="--btn-fg on --btn-bg",
                fg_expr="--btn-fg",
                bg_expr="--btn-bg",
                fg=parsed_colors["--btn-fg"],
                bg=parsed_colors["--btn-bg"],
                usage="normal_text",
            )
        )

    # 2. Tinted semantic badge/pill token pairs (e.g., --emerald on --emerald-bg over --surface / --surface-2)
    tint_backdrops = [(n, c) for n, c in opaque_surfaces if n in ("--bg", "--surface", "--surface-2", "--card")]
    if not tint_backdrops:
        tint_backdrops = opaque_surfaces[:3]

    for fg_name, fg_rgba, _grp in opaque_foregrounds:
        base_tok = fg_name.lstrip("-")
        for suffix in ("-bg", "-tint"):
            tint_tok = f"--{base_tok}{suffix}"
            if tint_tok in parsed_colors:
                tint_rgba = parsed_colors[tint_tok]
                for bd_name, bd_rgba in tint_backdrops:
                    pid = f"tinted:{fg_name}_on_{tint_tok}_over_{bd_name}"
                    _add(
                        _eval_pair(
                            pair_id=pid,
                            scope="tinted_token",
                            context=f"{fg_name} on {tint_tok} (over {bd_name})",
                            fg_expr=fg_name,
                            bg_expr=f"{tint_tok} over {bd_name}",
                            fg=fg_rgba,
                            bg=tint_rgba,
                            backdrop=bd_rgba,
                            usage="normal_text",
                        )
                    )

    # 3. CSS Rule-Derived Component Pairs (explicit color + background, or explicit color over surface)
    focus_pairs: list[ContrastPairResult] = []
    for rule in rules:
        sel = " ".join(rule.selector.split())
        decls = rule.declarations

        # Check focus indicator ring contrast (WCAG 1.4.11 non-text >= 3.0:1)
        if ":focus" in sel.lower():
            outline_expr = decls.get("outline") or decls.get("outline-color") or decls.get("box-shadow")
            if outline_expr and outline_expr.lower() not in ("none", "0", "0px"):
                ocols = extract_colors_from_css_value(outline_expr, root_tokens)
                for idx_c, oc in enumerate(ocols):
                    if oc.a > 0.0:
                        focus_pairs.append(
                            _eval_pair(
                                pair_id=f"focus:{sel[:40]}#{idx_c}",
                                scope="focus_indicator",
                                context=f"Focus ring ({sel[:56]}) on {surface_name}",
                                fg_expr=outline_expr,
                                bg_expr=surface_name,
                                fg=oc,
                                bg=surface_rgba,
                                usage="ui_control",
                            )
                        )

        color_expr = decls.get("color")
        bg_expr = decls.get("background-color") or decls.get("background")
        if not color_expr:
            continue

        fg_cols = extract_colors_from_css_value(color_expr, root_tokens)
        if not fg_cols:
            continue
        fg_c = fg_cols[0]
        if fg_c.a <= 0.0:
            continue

        large = _is_large_text(decls, root_px=root_px)
        usage = "large_text" if large else "normal_text"

        if bg_expr:
            bg_cols = extract_colors_from_css_value(bg_expr, root_tokens)
            # For transparent backgrounds (e.g., `background: transparent`), inherit surface
            usable_bgs = [c for c in bg_cols if c.a > 0.0]
            if usable_bgs:
                # For gradients with multiple color stops, audit the worst-case stop!
                worst_bg = min(
                    usable_bgs,
                    key=lambda bc: contrast_ratio(fg_c, bc, backdrop=surface_rgba),
                )
                _add(
                    _eval_pair(
                        pair_id=f"rule:{sel[:48]}",
                        scope="css_rule",
                        context=sel[:72],
                        fg_expr=color_expr,
                        bg_expr=bg_expr[:60],
                        fg=fg_c,
                        bg=worst_bg,
                        backdrop=surface_rgba,
                        usage=usage,
                    )
                )
                continue

        # Rule specifies `color` without an opaque `background`: check on primary surface
        _add(
            _eval_pair(
                pair_id=f"rule_inherited:{sel[:48]}",
                scope="css_rule",
                context=f"{sel[:58]} (on {surface_name})",
                fg_expr=color_expr,
                bg_expr=surface_name,
                fg=fg_c,
                bg=surface_rgba,
                usage=usage,
            )
        )

    # 4. Inline style="" color checks
    for tag, elem_id, style_str, line_no in inline_styles:
        decls = parse_css_declarations(style_str)
        color_expr = decls.get("color")
        bg_expr = decls.get("background-color") or decls.get("background")
        if not color_expr:
            continue
        fg_cols = extract_colors_from_css_value(color_expr, root_tokens)
        if not fg_cols or fg_cols[0].a <= 0.0:
            continue
        bg_c = surface_rgba
        bg_label = surface_name
        if bg_expr:
            bg_cols = [c for c in extract_colors_from_css_value(bg_expr, root_tokens) if c.a > 0.0]
            if bg_cols:
                bg_c = bg_cols[0]
                bg_label = bg_expr
        label = f"<{tag}#{elem_id}> L{line_no}" if elem_id else f"<{tag}> L{line_no}"
        _add(
            _eval_pair(
                pair_id=f"inline:{tag}:{elem_id or line_no}",
                scope="inline_style",
                context=label,
                fg_expr=color_expr,
                bg_expr=bg_label,
                fg=fg_cols[0],
                bg=bg_c,
                backdrop=surface_rgba,
                usage="normal_text",
            )
        )

    return pairs, focus_pairs


# ---------------------------------------------------------------------------
# aichat.fyi Visual Parity Engine
# ---------------------------------------------------------------------------


def _first_present(tokens: dict[str, str], candidates: Sequence[str]) -> tuple[str | None, str | None]:
    for cand in candidates:
        if cand in tokens:
            return cand, tokens[cand]
    return None, None


def evaluate_aichat_parity(
    token_info: dict[str, Any],
    rules: Sequence[CSSRule],
    all_css: str,
    zero_external_assets: bool,
) -> dict[str, Any]:
    """Compare extracted target design system against canonical ``aichat.fyi`` parity."""
    root_tokens: dict[str, str] = token_info["root_raw"]
    parsed_colors: dict[str, RGBA] = token_info["parsed_colors"]
    light_tokens: dict[str, str] = token_info["light_override_raw"]

    # Map canonical aichat.fyi semantic roles to target tokens
    role_candidates: dict[str, tuple[str, ...]] = {
        "canvas_bg": ("--bg", "--canvas", "--background"),
        "card_surface": ("--card", "--surface", "--panel"),
        "elevated_input": ("--input", "--surface-2", "--surface-hover"),
        "border_line": ("--line", "--border", "--border-strong"),
        "primary_text": ("--fg", "--text"),
        "secondary_text": ("--text-2", "--muted"),
        "dim_muted_text": ("--dim", "--muted"),
        "accent_primary": ("--acc", "--cyan", "--primary"),
        "status_ok": ("--ok", "--emerald", "--success"),
        "status_warn": ("--warn", "--amber", "--warning"),
        "status_bad": ("--bad", "--rose", "--danger", "--error"),
        "status_highlight": ("--pink", "--violet", "--purple"),
    }
    aichat_role_ref = {
        "canvas_bg": "--bg",
        "card_surface": "--card",
        "elevated_input": "--input",
        "border_line": "--line",
        "primary_text": "--fg",
        "secondary_text": "--fg",
        "dim_muted_text": "--dim",
        "accent_primary": "--acc",
        "status_ok": "--ok",
        "status_warn": "--warn",
        "status_bad": "--bad",
        "status_highlight": "--pink",
    }

    semantic_map: dict[str, dict[str, Any]] = {}
    for role, cands in role_candidates.items():
        tok_name, tok_raw = _first_present(root_tokens, cands)
        ref_tok = aichat_role_ref[role]
        ref_raw = AICHAT_REFERENCE_PROFILE["dark_tokens"].get(ref_tok)
        target_rgba = parsed_colors.get(tok_name) if tok_name else None
        ref_rgba = parse_css_color(ref_raw or "")
        semantic_map[role] = {
            "aichat_reference_token": ref_tok,
            "aichat_reference_value": ref_raw,
            "target_token": tok_name,
            "target_value": tok_raw,
            "target_hex": target_rgba.to_hex(include_alpha=True) if target_rgba else None,
            "target_luminance": round(relative_luminance(target_rgba), 6)
            if (target_rgba and target_rgba.a >= 0.999)
            else None,
            "reference_luminance": round(relative_luminance(ref_rgba), 6)
            if (ref_rgba and ref_rgba.a >= 0.999)
            else None,
            "mapped": tok_name is not None,
        }

    # Check 10 concrete visual parity dimensions
    bg_lum = semantic_map["canvas_bg"]["target_luminance"]
    card_lum = semantic_map["card_surface"]["target_luminance"]
    elev_lum = semantic_map["elevated_input"]["target_luminance"]
    dark_first_canvas = bg_lum is not None and bg_lum <= 0.05

    surface_elevation_hierarchy = (
        bg_lum is not None
        and card_lum is not None
        and elev_lum is not None
        and bg_lum < card_lum <= elev_lum
        and semantic_map["border_line"]["mapped"]
    )

    fg_tok = semantic_map["primary_text"]["target_token"]
    bg_tok = semantic_map["canvas_bg"]["target_token"]
    primary_cr = 0.0
    if fg_tok in parsed_colors and bg_tok in parsed_colors:
        primary_cr = round(contrast_ratio(parsed_colors[fg_tok], parsed_colors[bg_tok]), 2)
    high_contrast_primary_text = primary_cr >= 12.0

    semantic_status_palette = all(
        semantic_map[r]["mapped"] for r in ("accent_primary", "status_ok", "status_warn", "status_bad")
    )

    sans_raw = (root_tokens.get("--sans") or "") + " " + all_css
    mono_raw = (root_tokens.get("--mono") or "") + " " + all_css
    system_sans_font_stack = bool(
        re.search(r"-apple-system|BlinkMacSystemFont|Segoe UI", sans_raw, re.IGNORECASE)
        and re.search(r"sans-serif", sans_raw, re.IGNORECASE)
    )
    system_mono_font_stack = bool(
        re.search(r"ui-monospace|SFMono-Regular|Menlo|Consolas", mono_raw, re.IGNORECASE)
        and re.search(r"monospace", mono_raw, re.IGNORECASE)
    )
    tabular_numeric_alignment = bool(re.search(r"font-variant-numeric\s*:\s*tabular-nums", all_css, re.IGNORECASE))
    sticky_translucent_header = bool(
        re.search(r"position\s*:\s*sticky", all_css, re.IGNORECASE)
        and re.search(r"backdrop-filter\s*:\s*blur\(", all_css, re.IGNORECASE)
    )
    pill_and_card_geometry = bool(
        re.search(r"border-radius\s*:\s*999px", all_css, re.IGNORECASE)
        and re.search(r"border-radius\s*:\s*(?:var\(--radius|\d+px)", all_css, re.IGNORECASE)
    )
    light_theme_parity = bool(light_tokens) or bool(
        re.search(r'data-theme\s*=\s*["\']light["\']|prefers-color-scheme\s*:\s*light', all_css, re.IGNORECASE)
    )

    checks = {
        "dark_first_canvas": {
            "pass": dark_first_canvas,
            "detail": f"Canvas luminance={bg_lum} (threshold <= 0.05 dark slate/black).",
            "weight": 12,
        },
        "surface_elevation_hierarchy": {
            "pass": surface_elevation_hierarchy,
            "detail": f"Surface elevation ladder bg({bg_lum}) < card({card_lum}) <= elevated({elev_lum}) + border token.",
            "weight": 10,
        },
        "high_contrast_primary_text": {
            "pass": high_contrast_primary_text,
            "detail": f"Primary text on canvas contrast={primary_cr}:1 (aichat.fyi ref 17.24:1; threshold >= 12.0:1).",
            "weight": 12,
        },
        "semantic_status_palette": {
            "pass": semantic_status_palette,
            "detail": "Accent, OK/success, Warning, and Bad/error semantic tokens all mapped.",
            "weight": 12,
        },
        "system_sans_font_stack": {
            "pass": system_sans_font_stack,
            "detail": "Native zero-CDN system sans stack (-apple-system / Segoe UI / Roboto).",
            "weight": 10,
        },
        "system_mono_font_stack": {
            "pass": system_mono_font_stack,
            "detail": "Native zero-CDN monospace stack (ui-monospace / SFMono-Regular / Menlo / Consolas).",
            "weight": 10,
        },
        "tabular_numeric_alignment": {
            "pass": tabular_numeric_alignment,
            "detail": "Uses font-variant-numeric: tabular-nums for aligned heights/satoshis/counters.",
            "weight": 8,
        },
        "sticky_translucent_header": {
            "pass": sticky_translucent_header,
            "detail": "Sticky translucent header with backdrop-filter: blur() matching aichat.fyi topbar.",
            "weight": 8,
        },
        "pill_and_card_geometry": {
            "pass": pill_and_card_geometry,
            "detail": "Consistent rounded card containers and 999px pill badges/controls.",
            "weight": 8,
        },
        "zero_cdn_offline_parity": {
            "pass": zero_external_assets,
            "detail": "Zero external CDNs, webfonts, or third-party scripts (100% offline-ready like aichat.fyi).",
            "weight": 10,
        },
    }

    score = sum(info["weight"] for info in checks.values() if info["pass"])
    notes: list[str] = []
    if not light_theme_parity:
        notes.append(
            "Target uses dark-first theme without an optional [data-theme=\"light\"] toggle "
            "(aichat.fyi supports both dark default and html[data-theme=\"light\"]). Non-blocking parity delta."
        )

    return {
        "parity_score": score,
        "max_score": 100,
        "passed_dimensions": sum(1 for info in checks.values() if info["pass"]),
        "total_dimensions": len(checks),
        "light_theme_toggle_present": light_theme_parity,
        "checks": checks,
        "semantic_token_map": semantic_map,
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# Responsive & Keyboard Accessibility Evaluators
# ---------------------------------------------------------------------------


def evaluate_responsive(
    parser: _DocumentAuditParser,
    medias: Sequence[MediaQueryInfo],
    all_css: str,
) -> dict[str, Any]:
    vp = parser.viewport_content or ""
    has_viewport = bool(vp)
    has_device_width = "width=device-width" in vp.lower().replace(" ", "")
    blocks_zoom = bool(
        re.search(r"user-scalable\s*=\s*(?:no|0)|maximum-scale\s*=\s*1(?:\.0+)?\b", vp, re.IGNORECASE)
    )
    max_widths = sorted({m.max_width_px for m in medias if m.max_width_px is not None})
    min_widths = sorted({m.min_width_px for m in medias if m.min_width_px is not None})
    has_mobile_bp = any(w <= 768 for w in max_widths) or any(w <= 768 for w in min_widths)
    has_tablet_bp = any(769 <= w <= 1280 for w in max_widths) or any(769 <= w <= 1280 for w in min_widths)

    overflow_guards = {
        "border_box": bool(re.search(r"box-sizing\s*:\s*border-box", all_css, re.IGNORECASE)),
        "flex_wrap": bool(re.search(r"flex-wrap\s*:\s*wrap", all_css, re.IGNORECASE)),
        "grid_minmax_zero": bool(re.search(r"minmax\(\s*0\s*,", all_css, re.IGNORECASE)),
        "overflow_x_auto": bool(re.search(r"overflow-x\s*:\s*auto", all_css, re.IGNORECASE)),
    }

    return {
        "pass": has_viewport and has_device_width and (not blocks_zoom) and len(medias) >= 1 and has_mobile_bp,
        "viewport_meta": vp or None,
        "has_device_width": has_device_width,
        "blocks_user_zoom": blocks_zoom,
        "media_query_count": len(medias),
        "max_width_breakpoints_px": max_widths,
        "min_width_breakpoints_px": min_widths,
        "has_mobile_breakpoint": has_mobile_bp,
        "has_tablet_breakpoint": has_tablet_bp,
        "overflow_guards": overflow_guards,
        "media_queries": [dataclasses.asdict(m) for m in medias],
    }


def evaluate_accessibility(
    parser: _DocumentAuditParser,
    rules: Sequence[CSSRule],
    focus_pairs: Sequence[ContrastPairResult],
    script_blocks: Sequence[tuple[int, str]],
) -> dict[str, Any]:
    focus_visible_rules: list[str] = []
    focus_rules: list[str] = []
    outline_suppressed_without_replacement: list[str] = []

    for r in rules:
        sel_low = r.selector.lower()
        if ":focus-visible" in sel_low:
            focus_visible_rules.append(" ".join(r.selector.split()))
        if ":focus" in sel_low:
            focus_rules.append(" ".join(r.selector.split()))
            out_val = (r.declarations.get("outline") or "").strip().lower()
            if out_val in ("none", "0", "0px"):
                has_alt = any(
                    k in r.declarations for k in ("box-shadow", "border", "border-color", "background", "background-color")
                )
                if not has_alt:
                    outline_suppressed_without_replacement.append(" ".join(r.selector.split()))

    broken_aria_controls = [
        {"tag": t, "target_id": ref, "line": ln}
        for t, ref, ln in parser.aria_controls_refs
        if ref not in parser.ids
    ]
    broken_aria_labelledby = [
        {"tag": t, "target_id": ref, "line": ln}
        for t, ref, ln in parser.aria_labelledby_refs
        if ref not in parser.ids
    ]
    broken_label_for = [
        {"for": ref, "line": ln}
        for ref, ln in parser.label_for_refs
        if ref not in parser.ids
    ]

    labeled_ids = {ref for ref, _ in parser.label_for_refs}
    unlabeled_controls = []
    for ctrl in parser.form_controls:
        cid = ctrl["id"]
        has_explicit = bool(cid and cid in labeled_ids)
        has_aria = bool(ctrl["aria_label"] or ctrl["aria_labelledby"])
        has_implicit = bool(ctrl["inside_label"])
        if not (has_explicit or has_aria or has_implicit):
            unlabeled_controls.append(
                {
                    "tag": ctrl["tag"],
                    "id": cid,
                    "placeholder": ctrl["placeholder"][:60],
                    "line": ctrl["line"],
                }
            )

    all_js = "\n".join(js for _, js in script_blocks)
    has_escape_handler = bool(re.search(r"""["']Escape["']|keyCode\s*===?\s*27""", all_js))
    has_keydown_listener = bool(re.search(r"""addEventListener\s*\(\s*["']keydown["']""", all_js))

    landmarks = {
        "header": parser.tag_counts.get("header", 0),
        "nav": parser.tag_counts.get("nav", 0),
        "main": parser.tag_counts.get("main", 0),
        "section": parser.tag_counts.get("section", 0),
        "footer": parser.tag_counts.get("footer", 0),
    }
    focus_contrast_ok = (len(focus_pairs) == 0 and len(focus_rules) > 0) or all(
        fp.aa_large_ui_pass for fp in focus_pairs
    )
    has_focus_styles = len(focus_visible_rules) > 0 or len(focus_rules) > 0

    has_dialogs = parser.role_counts.get("dialog", 0) > 0 or parser.tag_counts.get("dialog", 0) > 0
    dialog_escape_ok = (not has_dialogs) or has_escape_handler

    core_pass = (
        bool(parser.html_lang)
        and bool(parser.title_text)
        and has_focus_styles
        and focus_contrast_ok
        and not outline_suppressed_without_replacement
        and not broken_aria_controls
        and not broken_aria_labelledby
        and not broken_label_for
        and not parser.positive_tabindex
        and dialog_escape_ok
    )

    return {
        "pass": core_pass,
        "html_lang": parser.html_lang,
        "title": parser.title_text,
        "has_charset_meta": parser.has_charset_meta,
        "has_doctype": bool(parser.doctype),
        "h1_count": parser.tag_counts.get("h1", 0),
        "landmarks": landmarks,
        "total_aria_attributes": sum(parser.aria_attr_counts.values()),
        "aria_attribute_counts": dict(sorted(parser.aria_attr_counts.items())),
        "total_roles": sum(parser.role_counts.values()),
        "role_counts": dict(sorted(parser.role_counts.items())),
        "focus_visible_rule_count": len(focus_visible_rules),
        "focus_rule_count": len(focus_rules),
        "focus_indicator_contrast": [fp.to_dict() for fp in focus_pairs],
        "focus_contrast_aa_ui_pass": focus_contrast_ok,
        "outline_suppressed_without_replacement": outline_suppressed_without_replacement,
        "broken_aria_controls": broken_aria_controls,
        "broken_aria_labelledby": broken_aria_labelledby,
        "broken_label_for": broken_label_for,
        "unlabeled_form_controls": unlabeled_controls,
        "buttons_missing_type_count": len(parser.buttons_missing_type),
        "positive_tabindex_hits": [
            {"tag": t, "tabindex": val, "line": ln} for t, val, ln in parser.positive_tabindex
        ],
        "has_keydown_listener": has_keydown_listener,
        "has_escape_dialog_handler": has_escape_handler,
    }


# ---------------------------------------------------------------------------
# Main Audit Orchestrator & Token Artifact Builder
# ---------------------------------------------------------------------------


def _safe_display_path(path: Path, base_dir: Path | None = None) -> str:
    """Return a clean repo-relative or basename display path with zero local user paths."""
    resolved = path.resolve()
    candidates = [base_dir.resolve()] if base_dir is not None else []
    candidates.append(Path.cwd().resolve())
    for root in candidates:
        try:
            rel = resolved.relative_to(root)
            return rel.as_posix()
        except ValueError:
            continue
    # Walk up looking for a clean project boundary such as pay4vwork/
    parts = resolved.parts
    for marker in ("pay4vwork", "p4i-longtail", "aichat-infer", "tools"):
        if marker in parts:
            idx = parts.index(marker)
            return "/".join(parts[idx:])
    return resolved.name


@dataclasses.dataclass
class AuditFinding:
    rule_id: str
    category: str  # contrast | zero_cdn | csp_security | responsive | accessibility | html_structure | parity
    severity: str  # ERROR | WARN | INFO
    message: str
    detail: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def audit_html_text(
    html_text: str,
    *,
    display_path: str = "target.html",
    strict_aa: bool = False,
) -> dict[str, Any]:
    """Run the complete visual-parity, WCAG 2.1 contrast, zero-CDN, CSP, responsive, and a11y audit."""
    raw_bytes = html_text.encode("utf-8", errors="replace")
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()

    parser = _DocumentAuditParser()
    parser.feed(html_text)
    parser.close()

    # Parse CSS blocks
    all_rules: list[CSSRule] = []
    all_medias: list[MediaQueryInfo] = []
    for base_line, css in parser.style_blocks:
        r_list, m_list = parse_css_blocks(css, base_line=base_line)
        all_rules.extend(r_list)
        all_medias.extend(m_list)
    all_css = "\n".join(css for _, css in parser.style_blocks)

    # 1. Extract tokens
    token_info = extract_theme_tokens(all_rules)

    # 2. Evaluate WCAG 2.1 contrast across tokens, tinted surfaces, rules, inline styles & focus rings
    contrast_pairs, focus_pairs = evaluate_contrast_pairs(all_rules, token_info, parser.inline_style_elements)

    # 3. Zero-CDN & Security / CSP scans
    css_ext_hits = scan_css_external_assets(parser.style_blocks)
    js_sinks, js_cdn_hits, observed_origins = scan_js_sinks_and_urls(parser.script_blocks)
    all_external_assets = list(parser.external_assets) + css_ext_hits + js_cdn_hits
    all_unsafe_sinks = list(parser.inline_handlers) + js_sinks
    csp_info = build_strict_csp(
        parser.style_blocks,
        parser.script_blocks,
        has_inline_style_attrs=bool(parser.inline_style_elements),
        observed_origins=observed_origins,
    )

    # 4. Responsive & Accessibility
    responsive_summary = evaluate_responsive(parser, all_medias, all_css)
    a11y_summary = evaluate_accessibility(parser, all_rules, focus_pairs, parser.script_blocks)

    # 5. aichat.fyi Visual Parity
    parity_summary = evaluate_aichat_parity(
        token_info,
        all_rules,
        all_css,
        zero_external_assets=(len(all_external_assets) == 0),
    )

    # 6. Collect structured findings
    findings: list[AuditFinding] = []

    if parser.balance_errors or parser._stack:
        findings.append(
            AuditFinding(
                rule_id="html_unbalanced_tags",
                category="html_structure",
                severity="ERROR",
                message=f"HTML tag balance errors detected ({len(parser.balance_errors)} errors, {len(parser._stack)} unclosed).",
                detail="; ".join(parser.balance_errors[:5]),
                remediation="Fix mismatched or unclosed HTML tags.",
            )
        )
    if parser.duplicate_ids:
        findings.append(
            AuditFinding(
                rule_id="html_duplicate_ids",
                category="html_structure",
                severity="ERROR",
                message=f"Duplicate DOM id attributes found: {', '.join(sorted(set(parser.duplicate_ids)))}.",
                remediation="Ensure every DOM id attribute is unique for ARIA and label references.",
            )
        )

    for hit in all_external_assets:
        findings.append(
            AuditFinding(
                rule_id=f"zero_cdn_{hit.source}",
                category="zero_cdn",
                severity="ERROR",
                message=f"External asset / CDN reference at line {hit.line}: {hit.tag_or_rule} ({hit.url}).",
                detail=hit.reason,
                remediation="Inline required styles/scripts and use zero-CDN system fonts.",
            )
        )

    for sink in all_unsafe_sinks:
        findings.append(
            AuditFinding(
                rule_id=f"csp_{sink.kind}",
                category="csp_security",
                severity="ERROR",
                message=f"Unsafe DOM/JS construct at line {sink.line} in {sink.location}.",
                detail=sink.detail,
                remediation="Replace with DOM createElement/textContent and addEventListener.",
            )
        )

    # Contrast findings
    sub_3_pairs = [p for p in contrast_pairs if not p.aa_large_ui_pass]
    sub_45_normal_pairs = [
        p for p in contrast_pairs if p.usage == "normal_text" and p.aa_large_ui_pass and (not p.aa_normal_pass)
    ]

    for p in sub_3_pairs:
        findings.append(
            AuditFinding(
                rule_id="wcag_contrast_below_3_0",
                category="contrast",
                severity="ERROR",
                message=f"WCAG AA failure (< 3.0:1): {p.context} has contrast {p.contrast_ratio}:1 ({p.fg_hex} on {p.bg_hex}).",
                detail=f"scope={p.scope}, usage={p.usage}, L_fg={p.luminance_fg}, L_bg={p.luminance_bg}",
                remediation=f"Adjust foreground to {p.suggested_aa_fg} (or lighten/darken surface) to reach >= {p.required_aa}:1."
                if p.suggested_aa_fg
                else f"Increase luminance separation to reach >= {p.required_aa}:1.",
            )
        )

    for p in sub_45_normal_pairs:
        findings.append(
            AuditFinding(
                rule_id="wcag_aa_normal_text_below_4_5",
                category="contrast",
                severity="ERROR" if strict_aa else "WARN",
                message=(
                    f"WCAG AA normal-text contrast below 4.5:1 (passes 3.0:1 large/UI): "
                    f"{p.context} is {p.contrast_ratio}:1 ({p.fg_hex} on {p.bg_hex})."
                ),
                detail=f"scope={p.scope}, L_fg={p.luminance_fg}, L_bg={p.luminance_bg}",
                remediation=f"Shift foreground token toward {p.suggested_aa_fg} to achieve >= 4.5:1 AA for normal text."
                if p.suggested_aa_fg
                else "Increase contrast to >= 4.5:1 for normal text.",
            )
        )

    for fp in focus_pairs:
        if not fp.aa_large_ui_pass:
            findings.append(
                AuditFinding(
                    rule_id="wcag_focus_indicator_contrast",
                    category="accessibility",
                    severity="ERROR",
                    message=f"Focus ring contrast below 3.0:1: {fp.context} is {fp.contrast_ratio}:1.",
                    remediation=f"Use a high-contrast focus ring color such as {fp.suggested_aa_fg or '#22D3EE'}.",
                )
            )

    # Responsive findings
    if not responsive_summary["viewport_meta"]:
        findings.append(
            AuditFinding(
                rule_id="responsive_missing_viewport",
                category="responsive",
                severity="ERROR",
                message="Missing <meta name=\"viewport\"> tag.",
                remediation='Add <meta name="viewport" content="width=device-width, initial-scale=1">.',
            )
        )
    elif responsive_summary["blocks_user_zoom"]:
        findings.append(
            AuditFinding(
                rule_id="responsive_zoom_disabled",
                category="responsive",
                severity="ERROR",
                message=f"Viewport meta disables pinch-zoom: {responsive_summary['viewport_meta']}.",
                remediation="Remove user-scalable=no and maximum-scale=1 to comply with WCAG 1.4.4.",
            )
        )
    if responsive_summary["media_query_count"] == 0:
        findings.append(
            AuditFinding(
                rule_id="responsive_no_media_queries",
                category="responsive",
                severity="ERROR",
                message="No responsive @media queries detected in stylesheet.",
                remediation="Add mobile (<= 768px) and tablet responsive @media layout breakpoints.",
            )
        )
    elif not responsive_summary["has_mobile_breakpoint"]:
        findings.append(
            AuditFinding(
                rule_id="responsive_no_mobile_breakpoint",
                category="responsive",
                severity="WARN",
                message="No mobile @media breakpoint (<= 768px) detected.",
                remediation="Add a <= 768px @media rule to stack multi-column grids on narrow screens.",
            )
        )

    # Accessibility findings
    if not a11y_summary["html_lang"]:
        findings.append(
            AuditFinding(
                rule_id="a11y_missing_lang",
                category="accessibility",
                severity="ERROR",
                message="Missing lang attribute on <html> element.",
                remediation='Add <html lang="en">.',
            )
        )
    if not a11y_summary["title"]:
        findings.append(
            AuditFinding(
                rule_id="a11y_missing_title",
                category="accessibility",
                severity="ERROR",
                message="Missing or empty <title> element.",
                remediation="Provide a descriptive document <title>.",
            )
        )
    if a11y_summary["focus_rule_count"] == 0:
        findings.append(
            AuditFinding(
                rule_id="a11y_missing_focus_styles",
                category="accessibility",
                severity="ERROR",
                message="No :focus or :focus-visible keyboard focus styling rules detected.",
                remediation="Add explicit :focus-visible outline styles with >= 3.0:1 contrast.",
            )
        )
    for sup in a11y_summary["outline_suppressed_without_replacement"]:
        findings.append(
            AuditFinding(
                rule_id="a11y_outline_removed",
                category="accessibility",
                severity="ERROR",
                message=f"Focus outline suppressed without visible replacement in '{sup}'.",
                remediation="Preserve :focus-visible outline or provide an equivalent high-contrast box-shadow.",
            )
        )
    for b in a11y_summary["broken_aria_controls"]:
        findings.append(
            AuditFinding(
                rule_id="a11y_broken_aria_controls",
                category="accessibility",
                severity="ERROR",
                message=f"Broken aria-controls=\"{b['target_id']}\" on <{b['tag']}> at line {b['line']}.",
                remediation="Ensure aria-controls references an existing DOM id.",
            )
        )
    for b in a11y_summary["broken_aria_labelledby"]:
        findings.append(
            AuditFinding(
                rule_id="a11y_broken_aria_labelledby",
                category="accessibility",
                severity="ERROR",
                message=f"Broken aria-labelledby=\"{b['target_id']}\" on <{b['tag']}> at line {b['line']}.",
                remediation="Ensure aria-labelledby references an existing DOM id.",
            )
        )
    for b in a11y_summary["broken_label_for"]:
        findings.append(
            AuditFinding(
                rule_id="a11y_broken_label_for",
                category="accessibility",
                severity="ERROR",
                message=f"Broken <label for=\"{b['for']}\"> at line {b['line']}.",
                remediation="Match label[for] to an existing form control id.",
            )
        )
    for pt in a11y_summary["positive_tabindex_hits"]:
        findings.append(
            AuditFinding(
                rule_id="a11y_positive_tabindex",
                category="accessibility",
                severity="ERROR",
                message=f"Positive tabindex=\"{pt['tabindex']}\" on <{pt['tag']}> at line {pt['line']} disrupts natural focus order.",
                remediation="Use tabindex=\"0\" or native focusable elements instead of positive tabindex.",
            )
        )
    if a11y_summary["total_aria_attributes"] == 0:
        findings.append(
            AuditFinding(
                rule_id="a11y_no_aria_attributes",
                category="accessibility",
                severity="WARN",
                message="No aria-* accessibility attributes detected.",
                remediation="Add aria-label, aria-live, and widget state attributes for interactive regions.",
            )
        )
    for u in a11y_summary["unlabeled_form_controls"]:
        findings.append(
            AuditFinding(
                rule_id="a11y_unlabeled_control",
                category="accessibility",
                severity="INFO",
                message=f"Form control <{u['tag']}#{u['id']}> at line {u['line']} relies on placeholder without explicit <label> or aria-label.",
                remediation="Add an explicit <label for=...> or aria-label attribute.",
            )
        )

    # Summarize contrast stats
    total_pairs = len(contrast_pairs)
    aa_norm_pass_cnt = sum(1 for p in contrast_pairs if p.aa_normal_pass)
    aa_large_pass_cnt = sum(1 for p in contrast_pairs if p.aa_large_ui_pass)
    aaa_norm_pass_cnt = sum(1 for p in contrast_pairs if p.aaa_normal_pass)
    min_ratio = min((p.contrast_ratio for p in contrast_pairs), default=0.0)
    max_ratio = max((p.contrast_ratio for p in contrast_pairs), default=0.0)

    # Token-level remediation summary (deduplicated per foreground token)
    token_remediations: dict[str, dict[str, Any]] = {}
    for p in contrast_pairs:
        if p.scope in ("token_matrix", "tinted_token") and not p.meets_required_aa and p.fg_expr.startswith("--"):
            prev = token_remediations.get(p.fg_expr)
            if prev is None or p.contrast_ratio < prev["worst_contrast_ratio"]:
                token_remediations[p.fg_expr] = {
                    "token": p.fg_expr,
                    "current_hex": p.fg_hex,
                    "worst_context": p.context,
                    "worst_contrast_ratio": p.contrast_ratio,
                    "required_ratio": p.required_aa,
                    "suggested_aa_hex": p.suggested_aa_fg,
                }

    error_count = sum(1 for f in findings if f.severity == "ERROR")
    warn_count = sum(1 for f in findings if f.severity == "WARN")
    info_count = sum(1 for f in findings if f.severity == "INFO")

    if error_count > 0:
        verdict = "FAIL"
    elif warn_count > 0:
        verdict = "PASS_WITH_WARNINGS"
    else:
        verdict = "PASS"

    return {
        "schema_version": SCHEMA_VERSION,
        "target": {
            "path": display_path,
            "bytes": len(raw_bytes),
            "sha256": sha256_hex,
            "style_blocks": len(parser.style_blocks),
            "script_blocks": len(parser.script_blocks),
            "unique_dom_ids": len(parser.ids),
        },
        "verdict": verdict,
        "strict_aa": strict_aa,
        "counts": {
            "errors": error_count,
            "warnings": warn_count,
            "infos": info_count,
        },
        "checks": {
            "zero_external_cdns_and_assets": len(all_external_assets) == 0,
            "zero_unsafe_dom_js_sinks": len(all_unsafe_sinks) == 0,
            "all_pairs_pass_aa_large_or_ui_3_0": len(sub_3_pairs) == 0,
            "all_normal_text_pass_aa_4_5": len(sub_45_normal_pairs) == 0 and len(sub_3_pairs) == 0,
            "responsive_media_queries_pass": responsive_summary["pass"],
            "keyboard_accessibility_pass": a11y_summary["pass"],
            "aichat_visual_parity_pass": parity_summary["parity_score"] >= 80,
        },
        "design_tokens": {
            "total_root_tokens": len(token_info["root_raw"]),
            "light_override_tokens": len(token_info["light_override_raw"]),
            "categorized": token_info["categorized"],
            "raw_root": token_info["root_raw"],
            "raw_light_overrides": token_info["light_override_raw"],
        },
        "aichat_visual_parity": parity_summary,
        "wcag_contrast": {
            "standard": "WCAG 2.1",
            "thresholds": {
                "aa_normal_text": WCAG_AA_NORMAL,
                "aa_large_or_ui": WCAG_AA_LARGE_OR_UI,
                "aaa_normal_text": WCAG_AAA_NORMAL,
            },
            "total_pairs_evaluated": total_pairs,
            "aa_normal_pass_count": aa_norm_pass_cnt,
            "aa_large_ui_pass_count": aa_large_pass_cnt,
            "aaa_normal_pass_count": aaa_norm_pass_cnt,
            "below_3_0_count": len(sub_3_pairs),
            "between_3_0_and_4_5_normal_count": len(sub_45_normal_pairs),
            "min_contrast_ratio": min_ratio,
            "max_contrast_ratio": max_ratio,
            "token_remediations": list(token_remediations.values()),
            "pairs": [p.to_dict() for p in contrast_pairs],
        },
        "zero_cdn_and_csp": {
            "zero_external_assets": len(all_external_assets) == 0,
            "external_asset_hits": [dataclasses.asdict(h) for h in all_external_assets],
            "zero_unsafe_sinks": len(all_unsafe_sinks) == 0,
            "unsafe_sink_hits": [dataclasses.asdict(h) for h in all_unsafe_sinks],
            "observed_js_origins": observed_origins,
            "csp": csp_info,
        },
        "responsive": responsive_summary,
        "accessibility": a11y_summary,
        "findings": [f.to_dict() for f in findings],
    }


def audit_html_file(
    path: Path,
    *,
    base_dir: Path | None = None,
    strict_aa: bool = False,
) -> dict[str, Any]:
    html_text = path.read_text(encoding="utf-8")
    display = _safe_display_path(path, base_dir=base_dir)
    return audit_html_text(html_text, display_path=display, strict_aa=strict_aa)


def build_theme_tokens_artifact(report: dict[str, Any]) -> dict[str, Any]:
    """Build the clean, deterministic ``aichat-theme-tokens.json`` artifact from an audit report."""
    return {
        "schema_version": SCHEMA_VERSION,
        "artifact_type": "aichat-theme-tokens",
        "source_target": report["target"],
        "reference_theme": {
            "name": AICHAT_REFERENCE_PROFILE["name"],
            "polarity": AICHAT_REFERENCE_PROFILE["polarity"],
            "dark_tokens": AICHAT_REFERENCE_PROFILE["dark_tokens"],
            "light_tokens": AICHAT_REFERENCE_PROFILE["light_tokens"],
            "typography": AICHAT_REFERENCE_PROFILE["typography"],
        },
        "extracted_tokens": report["design_tokens"],
        "semantic_token_map": report["aichat_visual_parity"]["semantic_token_map"],
        "visual_parity": {
            "parity_score": report["aichat_visual_parity"]["parity_score"],
            "max_score": report["aichat_visual_parity"]["max_score"],
            "passed_dimensions": report["aichat_visual_parity"]["passed_dimensions"],
            "total_dimensions": report["aichat_visual_parity"]["total_dimensions"],
            "light_theme_toggle_present": report["aichat_visual_parity"]["light_theme_toggle_present"],
            "notes": report["aichat_visual_parity"]["notes"],
        },
        "wcag_contrast_matrix": {
            "standard": report["wcag_contrast"]["standard"],
            "thresholds": report["wcag_contrast"]["thresholds"],
            "total_pairs_evaluated": report["wcag_contrast"]["total_pairs_evaluated"],
            "aa_normal_pass_count": report["wcag_contrast"]["aa_normal_pass_count"],
            "aa_large_ui_pass_count": report["wcag_contrast"]["aa_large_ui_pass_count"],
            "min_contrast_ratio": report["wcag_contrast"]["min_contrast_ratio"],
            "max_contrast_ratio": report["wcag_contrast"]["max_contrast_ratio"],
            "token_remediations": report["wcag_contrast"]["token_remediations"],
            "token_pairs": [
                p for p in report["wcag_contrast"]["pairs"] if p["scope"] in ("token_matrix", "tinted_token")
            ],
        },
        "security_and_csp": {
            "zero_external_assets": report["zero_cdn_and_csp"]["zero_external_assets"],
            "zero_unsafe_sinks": report["zero_cdn_and_csp"]["zero_unsafe_sinks"],
            "recommended_csp_header": report["zero_cdn_and_csp"]["csp"]["recommended_header"],
            "script_sha256_hashes": report["zero_cdn_and_csp"]["csp"]["script_sha256_hashes"],
            "style_sha256_hashes": report["zero_cdn_and_csp"]["csp"]["style_sha256_hashes"],
        },
        "responsive_breakpoints_px": report["responsive"]["max_width_breakpoints_px"],
        "accessibility_summary": {
            "pass": report["accessibility"]["pass"],
            "html_lang": report["accessibility"]["html_lang"],
            "total_aria_attributes": report["accessibility"]["total_aria_attributes"],
            "total_roles": report["accessibility"]["total_roles"],
            "focus_visible_rule_count": report["accessibility"]["focus_visible_rule_count"],
            "focus_contrast_aa_ui_pass": report["accessibility"]["focus_contrast_aa_ui_pass"],
        },
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render a concise, human-readable Markdown summary of an audit report."""
    tgt = report["target"]
    cnt = report["counts"]
    wcag = report["wcag_contrast"]
    parity = report["aichat_visual_parity"]
    csp = report["zero_cdn_and_csp"]
    resp = report["responsive"]
    a11y = report["accessibility"]

    lines: list[str] = [
        f"# aichat.fyi Theme, WCAG 2.1 Contrast & Zero-CDN Audit",
        "",
        f"- **Target:** `{tgt['path']}` (`{tgt['bytes']}` bytes, SHA-256 `{tgt['sha256'][:16]}...`)",
        f"- **Verdict:** `{report['verdict']}` (`{cnt['errors']}` errors, `{cnt['warnings']}` warnings, `{cnt['infos']}` infos)",
        f"- **aichat.fyi Visual Parity:** `{parity['parity_score']}/{parity['max_score']}` ({parity['passed_dimensions']}/{parity['total_dimensions']} dimensions)",
        f"- **WCAG 2.1 Contrast:** `{wcag['aa_normal_pass_count']}/{wcag['total_pairs_evaluated']}` pairs >= 4.5:1 AA normal; "
        f"`{wcag['aa_large_ui_pass_count']}/{wcag['total_pairs_evaluated']}` pairs >= 3.0:1 AA large/UI "
        f"(min `{wcag['min_contrast_ratio']}:1`, max `{wcag['max_contrast_ratio']}:1`)",
        f"- **Zero-CDN & CSP Security:** external_assets=`{len(csp['external_asset_hits'])}`, unsafe_sinks=`{len(csp['unsafe_sink_hits'])}`",
        f"- **Responsive:** viewport=`{'OK' if resp['has_device_width'] and not resp['blocks_user_zoom'] else 'FAIL'}`, "
        f"`{resp['media_query_count']}` `@media` queries (`{resp['max_width_breakpoints_px']}` px)",
        f"- **Keyboard & ARIA Accessibility:** `{'PASS' if a11y['pass'] else 'FAIL'}` "
        f"(`{a11y['total_aria_attributes']}` `aria-*`, `{a11y['total_roles']}` roles, `{a11y['focus_visible_rule_count']}` `:focus-visible` rules)",
        "",
    ]

    if wcag["token_remediations"]:
        lines.append("## Token Contrast Remediations (Normal Text >= 4.5:1)")
        lines.append("")
        lines.append("| Token | Current | Worst Context | Contrast | Suggested AA Hex |")
        lines.append("| :--- | :---: | :--- | :---: | :---: |")
        for r in wcag["token_remediations"]:
            lines.append(
                f"| `{r['token']}` | `{r['current_hex']}` | {r['worst_context']} | "
                f"`{r['worst_contrast_ratio']}:1` | `{r['suggested_aa_hex']}` |"
            )
        lines.append("")

    if report["findings"]:
        lines.append("## Findings")
        lines.append("")
        for f in report["findings"][:25]:
            lines.append(f"- **[{f['severity']}]** `{f['rule_id']}`: {f['message']}")
        if len(report["findings"]) > 25:
            lines.append(f"- ... and {len(report['findings']) - 25} more findings.")
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def _exit_code_for(report: dict[str, Any], fail_on: str) -> int:
    errs = report["counts"]["errors"]
    warns = report["counts"]["warnings"]
    if fail_on == "none":
        return 0
    if fail_on == "warn":
        return 1 if (errs > 0 or warns > 0) else 0
    return 1 if errs > 0 else 0


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Convenience: allow passing a target path directly without typing 'audit'
    if raw_argv and raw_argv[0] not in ("audit", "contrast", "tokens", "-h", "--help"):
        raw_argv = ["audit"] + raw_argv

    ap = argparse.ArgumentParser(
        prog="aichat_theme_audit.py",
        description="aichat.fyi Visual Parity, WCAG 2.1 AA Contrast & Zero-CDN CSP Auditor (pure stdlib).",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Audit an HTML file for visual parity, WCAG 2.1 contrast, zero-CDN CSP, responsive, and a11y.")
    p_audit.add_argument("target", type=Path, help="Path to HTML file to audit.")
    p_audit.add_argument("--base-dir", type=Path, default=None, help="Optional repo root for relative display paths.")
    p_audit.add_argument("--tokens-out", type=Path, default=None, help="Write deterministic aichat-theme-tokens.json artifact.")
    p_audit.add_argument("--json-out", type=Path, default=None, help="Write full JSON audit report.")
    p_audit.add_argument("--md-out", type=Path, default=None, help="Write Markdown audit summary.")
    p_audit.add_argument("--strict-aa", action="store_true", help="Treat sub-4.5:1 normal-text pairs as ERROR instead of WARN.")
    p_audit.add_argument("--fail-on", choices=("none", "error", "warn"), default="error", help="Exit non-zero threshold (default: error).")
    p_audit.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Stdout summary format.")

    p_tok = sub.add_parser("tokens", help="Extract design tokens and emit aichat-theme-tokens.json.")
    p_tok.add_argument("target", type=Path, help="Path to HTML file.")
    p_tok.add_argument("--base-dir", type=Path, default=None, help="Optional repo root for relative display paths.")
    p_tok.add_argument("--out", type=Path, default=None, help="Output JSON path (stdout if omitted).")

    p_con = sub.add_parser("contrast", help="Compute exact WCAG 2.1 luminance & contrast ratio for two CSS colors.")
    p_con.add_argument("fg", help="Foreground CSS color (hex, rgb/rgba, hsl/hsla, named).")
    p_con.add_argument("bg", help="Background CSS color.")
    p_con.add_argument("--over", default="#000000", help="Backdrop color for alpha compositing (default: #000000).")

    args = ap.parse_args(raw_argv)

    if args.cmd == "contrast":
        fg_c = parse_css_color(args.fg)
        bg_c = parse_css_color(args.bg)
        bd_c = parse_css_color(args.over)
        if fg_c is None or bg_c is None or bd_c is None:
            print("Error: unable to parse CSS color argument.", file=sys.stderr)
            return 2
        res = _eval_pair("cli", "cli", f"{args.fg} on {args.bg}", args.fg, args.bg, fg_c, bg_c, backdrop=bd_c)
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.aa_normal_pass else 1

    if args.cmd == "tokens":
        if not args.target.is_file():
            print(f"Error: target file not found: {args.target}", file=sys.stderr)
            return 2
        rep = audit_html_file(args.target, base_dir=args.base_dir)
        artifact = build_theme_tokens_artifact(rep)
        payload = json.dumps(artifact, indent=2) + "\n"
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(payload, encoding="utf-8")
        else:
            print(payload, end="")
        return 0

    if args.cmd == "audit":
        if not args.target.is_file():
            print(f"Error: target file not found: {args.target}", file=sys.stderr)
            return 2
        rep = audit_html_file(args.target, base_dir=args.base_dir, strict_aa=args.strict_aa)
        if args.tokens_out is not None:
            artifact = build_theme_tokens_artifact(rep)
            args.tokens_out.parent.mkdir(parents=True, exist_ok=True)
            args.tokens_out.write_text(json.dumps(artifact, indent=2) + "\n", encoding="utf-8")
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
        if args.md_out is not None:
            md = render_markdown_report(rep)
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(md, encoding="utf-8")

        if args.format == "json":
            print(json.dumps(rep, indent=2))
        else:
            print(render_markdown_report(rep))
        return _exit_code_for(rep, args.fail_on)

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
