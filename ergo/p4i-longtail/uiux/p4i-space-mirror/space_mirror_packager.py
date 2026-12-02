#!/usr/bin/env python3
"""Multi-Mirror Static Deploy Pack & Subresource Integrity Manifest Generator.

Pure Python 3 standard-library module and CLI (`p4i-space-mirror`) that packages
any single-file ``pay4inference_dash.html`` into four byte-identical, zero-custody
static mirrors simultaneously:

  1. ``aichat-fyi-infer``     — ``https://aichat.fyi/infer`` (``tools/web.py``)
  2. ``hf-space-pay4inference`` — Hugging Face Static Space ``staccs/pay4inference``
  3. ``github-pages``         — GitHub Pages / static edge mirror (``_headers`` + strict CSP)
  4. ``ipfs-static-archive``  — Content-addressed IPFS / offline archive manifest
                                with deterministic SHA-256/384/512 + base64 SRI pins,
                                raw-leaf CIDv1 (``bafkrei...``), binary Merkle root,
                                and ``candor_hygiene_gate`` compliance verification.

All generated artifacts are deterministic (zero wall-clock timestamps by default),
strictly offline, and verified fail-closed for zero-CDN, zero-dangerous-DOM-sink,
and candor-hygiene compliance.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import importlib.util
import json
import os
import re
import shutil
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Sequence

SCHEMA_VERSION = "p4i-space-mirror/1.0.0"
DEFAULT_HF_SPACE_ID = "staccs/pay4inference"
DEFAULT_AICHAT_URL = "https://aichat.fyi/infer"
DEFAULT_GITHUB_PAGES_URL = "https://staccdotsol.github.io/pay4inference"
DEFAULT_CONNECT_ORIGINS: tuple[str, ...] = (
    "https://aichat.fyi",
    "http://127.0.0.1:*",
    "http://localhost:*",
)
IPFS_DEFAULT_CHUNK_BYTES = 262_144  # 256 KiB standard UnixFS chunk size

HF_VALID_COLORS: frozenset[str] = frozenset(
    {"red", "yellow", "green", "blue", "indigo", "purple", "pink", "gray"}
)
HF_MAX_SHORT_DESCRIPTION_LEN = 60

# External resource URL pattern for zero-CDN enforcement (excluding XML SVG namespaces).
_EXTERNAL_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
_CSS_EXTERNAL_IMPORT_RE = re.compile(
    r"@import\s+(?:url\(\s*)?['\"]?https?://", re.IGNORECASE
)
_CSS_EXTERNAL_URL_RE = re.compile(
    r"url\(\s*['\"]?https?://", re.IGNORECASE
)

# Dangerous DOM / script execution sinks prohibited in zero-custody UI builds.
_DANGEROUS_DOM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("dom_innerHTML", re.compile(r"\.innerHTML\b")),
    ("dom_outerHTML", re.compile(r"\.outerHTML\b")),
    ("dom_insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("dom_document_write", re.compile(r"\bdocument\.write(?:ln)?\s*\(")),
    ("js_eval", re.compile(r"(?<![A-Za-z0-9_.$])eval\s*\(")),
    ("js_new_function", re.compile(r"\bnew\s+Function\s*\(")),
)

# Standalone secret & workstation path hygiene rules (built generically without
# embedding literal workstation paths or credentials).
_STANDALONE_HYGIENE_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("secret_hf_token", "secret", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("secret_gh_pat", "secret", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("secret_gh_fine_pat", "secret", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("secret_openai_key", "secret", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{24,}\b")),
    ("secret_aws_key", "secret", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("secret_pem_key", "secret", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("local_path_win", "local_path", re.compile(r"[A-Za-z]:\\Users\\[^\s`\"')>,;]+")),
    ("local_path_win_fwd", "local_path", re.compile(r"[A-Za-z]:/Users/[^\s`\"')>,;]+")),
    ("local_path_mac", "local_path", re.compile(r"(?<![A-Za-z0-9_.-])/Users/[A-Za-z0-9._-]+/")),
    ("local_path_linux", "local_path", re.compile(r"(?<![A-Za-z0-9_.-])/home/[A-Za-z0-9._-]+/")),
    ("local_path_wsl", "local_path", re.compile(r"(?<![A-Za-z0-9_.-])/mnt/[a-z]/Users/[A-Za-z0-9._-]+")),
)


class PackagingSafetyError(ValueError):
    """Raised when input HTML or generated artifacts fail fail-closed safety checks."""


class VerificationError(ValueError):
    """Raised when a packaged mirror bundle fails integrity or policy verification."""


# ---------------------------------------------------------------------------
# Cryptographic Digest, W3C SRI, IPFS CIDv1 & Merkle Primitives (Pure Stdlib)
# ---------------------------------------------------------------------------


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def sha512_hex(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def sri_digest(data: bytes, algorithm: str = "sha256") -> str:
    """Compute a W3C Subresource Integrity token (`sha256-<base64>` etc.)."""
    if algorithm not in ("sha256", "sha384", "sha512"):
        raise ValueError(f"Unsupported SRI algorithm: {algorithm}")
    digest = hashlib.new(algorithm, data).digest()
    encoded = base64.b64encode(digest).decode("ascii")
    return f"{algorithm}-{encoded}"


def sri_bundle(data: bytes) -> dict[str, Any]:
    """Return full deterministic digest + W3C SRI map for raw bytes."""
    return {
        "bytes": len(data),
        "sha256": sha256_hex(data),
        "sha384": sha384_hex(data),
        "sha512": sha512_hex(data),
        "sri_sha256": sri_digest(data, "sha256"),
        "sri_sha384": sri_digest(data, "sha384"),
        "sri_sha512": sri_digest(data, "sha512"),
        "integrity_attr": " ".join(
            (
                sri_digest(data, "sha256"),
                sri_digest(data, "sha384"),
                sri_digest(data, "sha512"),
            )
        ),
        "cid_v1_raw": ipfs_cid_v1_raw(data),
    }


def ipfs_cid_v1_raw(data: bytes) -> str:
    """Compute deterministic IPFS CIDv1 (raw codec 0x55, sha2-256 multihash, base32lower).

    Exact binary layout:
        0x01 (CIDv1) || 0x55 (raw multicodec) || 0x12 (sha2-256) || 0x20 (32 bytes) || SHA-256(data)
    Encoded as multibase RFC 4648 lowercase base32 without padding, prefixed with ``b``.
    Matches ``ipfs add --cid-version=1 --raw-leaves`` for single-chunk files (<= 256 KiB).
    """
    raw_cid = b"\x01\x55\x12\x20" + hashlib.sha256(data).digest()
    return "b" + base64.b32encode(raw_cid).decode("ascii").rstrip("=").lower()


def decode_ipfs_cid_v1_raw(cid: str) -> bytes:
    """Decode and validate a raw-leaf sha2-256 CIDv1 string, returning its 32-byte digest."""
    if not cid.startswith("b"):
        raise ValueError(f"CIDv1 must use base32lower multibase prefix 'b': {cid}")
    body = cid[1:].upper()
    pad_len = (-len(body)) % 8
    raw = base64.b32decode(body + ("=" * pad_len), casefold=False)
    if len(raw) != 36 or raw[:4] != b"\x01\x55\x12\x20":
        raise ValueError("Invalid CIDv1 raw sha2-256 header or digest length")
    return raw[4:]


def compute_chunk_manifest(data: bytes, chunk_size: int = IPFS_DEFAULT_CHUNK_BYTES) -> dict[str, Any]:
    """Split bytes into fixed-size deterministic chunks with per-chunk SHA-256 and CIDv1."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    chunks: list[dict[str, Any]] = []
    if not data:
        empty_digest = sha256_hex(b"")
        chunks.append(
            {
                "index": 0,
                "offset": 0,
                "bytes": 0,
                "sha256": empty_digest,
                "cid_v1_raw": ipfs_cid_v1_raw(b""),
            }
        )
    else:
        for idx, off in enumerate(range(0, len(data), chunk_size)):
            part = data[off : off + chunk_size]
            chunks.append(
                {
                    "index": idx,
                    "offset": off,
                    "bytes": len(part),
                    "sha256": sha256_hex(part),
                    "cid_v1_raw": ipfs_cid_v1_raw(part),
                }
            )
    leaf_hashes = [
        hashlib.sha256(
            f"p4i-chunk|{c['index']}|{c['offset']}|{c['bytes']}|{c['sha256']}".encode("utf-8")
        ).digest()
        for c in chunks
    ]
    return {
        "chunk_size_bytes": chunk_size,
        "chunk_count": len(chunks),
        "single_chunk_raw_cid_exact": len(data) <= chunk_size,
        "chunks_merkle_root": compute_merkle_root(leaf_hashes).hex(),
        "chunks": chunks,
    }


def compute_merkle_root(leaves: Sequence[bytes]) -> bytes:
    """Compute a domain-separated binary SHA-256 Merkle root over 32-byte leaves."""
    if not leaves:
        return hashlib.sha256(b"p4i-merkle-empty").digest()
    level = [hashlib.sha256(b"\x00" + leaf).digest() for leaf in leaves]
    while len(level) > 1:
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            next_level.append(hashlib.sha256(b"\x01" + left + right).digest())
        level = next_level
    return level[0]


def compute_file_tree_merkle_root(entries: Sequence[tuple[str, str, int]]) -> str:
    """Compute deterministic Merkle root over sorted ``(rel_posix_path, sha256_hex, size_bytes)``."""
    ordered = sorted(entries, key=lambda item: item[0])
    leaves = [
        hashlib.sha256(f"{path}|{digest}|{size}".encode("utf-8")).digest()
        for path, digest, size in ordered
    ]
    return compute_merkle_root(leaves).hex()


# ---------------------------------------------------------------------------
# HTML Inspection, Inline CSP Hash Extraction & Zero-CDN Safety Auditor
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class InlineBlockDigest:
    tag: str  # "script" | "style"
    index: int
    bytes_utf8_lf: int
    sha256_hex: str
    sri_sha256: str
    sri_sha384: str
    sri_sha512: str
    csp_hash_token: str  # "'sha256-...'"

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class HtmlInspection:
    title: str
    bytes_total: int
    has_crlf: bool
    sha256: str
    sri_sha256: str
    sri_sha384: str
    sri_sha512: str
    cid_v1_raw: str
    inline_scripts: tuple[InlineBlockDigest, ...]
    inline_styles: tuple[InlineBlockDigest, ...]
    inline_style_attr_count: int
    external_cdn_refs: tuple[str, ...]
    inline_event_handlers: tuple[str, ...]
    dangerous_dom_hits: tuple[str, ...]
    hygiene_hits: tuple[str, ...]

    @property
    def is_safe(self) -> bool:
        return (
            not self.external_cdn_refs
            and not self.inline_event_handlers
            and not self.dangerous_dom_hits
            and not self.hygiene_hits
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "bytes_total": self.bytes_total,
            "has_crlf": self.has_crlf,
            "sha256": self.sha256,
            "sri_sha256": self.sri_sha256,
            "sri_sha384": self.sri_sha384,
            "sri_sha512": self.sri_sha512,
            "cid_v1_raw": self.cid_v1_raw,
            "inline_script_count": len(self.inline_scripts),
            "inline_style_count": len(self.inline_styles),
            "inline_style_attr_count": self.inline_style_attr_count,
            "inline_scripts": [b.to_dict() for b in self.inline_scripts],
            "inline_styles": [b.to_dict() for b in self.inline_styles],
            "external_cdn_refs": list(self.external_cdn_refs),
            "inline_event_handlers": list(self.inline_event_handlers),
            "dangerous_dom_hits": list(self.dangerous_dom_hits),
            "hygiene_hits": list(self.hygiene_hits),
            "zero_cdn_verified": len(self.external_cdn_refs) == 0,
            "zero_inline_handlers_verified": len(self.inline_event_handlers) == 0,
            "zero_dangerous_dom_sinks_verified": len(self.dangerous_dom_hits) == 0,
            "zero_secret_or_local_path_verified": len(self.hygiene_hits) == 0,
            "is_safe": self.is_safe,
        }


class _HtmlSecurityParser(HTMLParser):
    """Stdlib HTML5-compatible parser extracting inline script/style bodies and safety findings."""

    _RESOURCE_TAGS: dict[str, tuple[str, ...]] = {
        "script": ("src",),
        "link": ("href",),
        "img": ("src", "srcset"),
        "iframe": ("src",),
        "embed": ("src",),
        "object": ("data",),
        "source": ("src", "srcset"),
        "video": ("src", "poster"),
        "audio": ("src",),
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self._active_tag: str | None = None
        self._active_chunks: list[str] = []
        self._in_title = False
        self._title_chunks: list[str] = []
        self.inline_scripts: list[str] = []
        self.inline_styles: list[str] = []
        self.inline_style_attr_count = 0
        self.external_cdn_refs: list[str] = []
        self.inline_event_handlers: list[str] = []

    @property
    def title(self) -> str:
        return "".join(self._title_chunks).strip()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ltag = tag.lower()
        attr_map: dict[str, str] = {}
        for raw_name, raw_val in attrs:
            name = raw_name.lower()
            val = raw_val or ""
            attr_map[name] = val
            if name.startswith("on") and len(name) > 2:
                self.inline_event_handlers.append(f"<{ltag} {name}=...>")
            if name == "style":
                self.inline_style_attr_count += 1
                if _CSS_EXTERNAL_URL_RE.search(val):
                    self.external_cdn_refs.append(f"<{ltag} style={val[:64]}>")

        check_attrs = self._RESOURCE_TAGS.get(ltag, ())
        for attr_name in check_attrs:
            val = attr_map.get(attr_name, "").strip()
            if val and _EXTERNAL_URL_RE.match(val):
                self.external_cdn_refs.append(f"<{ltag} {attr_name}={val}>")

        if ltag == "script" and "src" not in attr_map:
            self._active_tag = "script"
            self._active_chunks = []
        elif ltag == "style":
            self._active_tag = "style"
            self._active_chunks = []
        elif ltag == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        ltag = tag.lower()
        if self._active_tag == ltag:
            body = "".join(self._active_chunks)
            if ltag == "script":
                self.inline_scripts.append(body)
            elif ltag == "style":
                self.inline_styles.append(body)
            self._active_tag = None
            self._active_chunks = []
        elif ltag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._active_tag is not None:
            self._active_chunks.append(data)
        elif self._in_title:
            self._title_chunks.append(data)

    def handle_entityref(self, name: str) -> None:
        raw = f"&{name};"
        if self._active_tag is not None:
            self._active_chunks.append(raw)
        elif self._in_title:
            self._title_chunks.append(raw)

    def handle_charref(self, name: str) -> None:
        raw = f"&#{name};"
        if self._active_tag is not None:
            self._active_chunks.append(raw)
        elif self._in_title:
            self._title_chunks.append(raw)


def _digest_inline_block(tag: str, index: int, text: str) -> InlineBlockDigest:
    # HTML5 input stream preprocessing normalizes CRLF/CR to LF prior to CSP hashing.
    normalized = text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
    sri256 = sri_digest(normalized, "sha256")
    return InlineBlockDigest(
        tag=tag,
        index=index,
        bytes_utf8_lf=len(normalized),
        sha256_hex=sha256_hex(normalized),
        sri_sha256=sri256,
        sri_sha384=sri_digest(normalized, "sha384"),
        sri_sha512=sri_digest(normalized, "sha512"),
        csp_hash_token=f"'{sri256}'",
    )


def inspect_html(html_bytes: bytes) -> HtmlInspection:
    """Parse single-file HTML, extract inline CSP hashes, and run zero-CDN/DOM safety checks."""
    text = html_bytes.decode("utf-8")
    parser = _HtmlSecurityParser()
    parser.feed(text)
    parser.close()

    inline_scripts = tuple(
        _digest_inline_block("script", idx, body)
        for idx, body in enumerate(parser.inline_scripts)
    )
    inline_styles = tuple(
        _digest_inline_block("style", idx, body)
        for idx, body in enumerate(parser.inline_styles)
    )

    external_refs = list(parser.external_cdn_refs)
    for idx, css_body in enumerate(parser.inline_styles):
        if _CSS_EXTERNAL_IMPORT_RE.search(css_body):
            external_refs.append(f"<style[{idx}] @import external-url>")
        if _CSS_EXTERNAL_URL_RE.search(css_body):
            external_refs.append(f"<style[{idx}] url(external-url)>")

    dom_hits: list[str] = []
    for idx, js_body in enumerate(parser.inline_scripts):
        for rule_id, pat in _DANGEROUS_DOM_PATTERNS:
            if pat.search(js_body):
                dom_hits.append(f"script[{idx}]:{rule_id}")

    hygiene_hits: list[str] = []
    for line_no, line in enumerate(text.replace("\r\n", "\n").split("\n"), start=1):
        for rule_id, cat, pat in _STANDALONE_HYGIENE_PATTERNS:
            if pat.search(line):
                hygiene_hits.append(f"{cat}:{rule_id}:L{line_no}")

    return HtmlInspection(
        title=parser.title or "Pay4Inference Cockpit",
        bytes_total=len(html_bytes),
        has_crlf=(b"\r\n" in html_bytes),
        sha256=sha256_hex(html_bytes),
        sri_sha256=sri_digest(html_bytes, "sha256"),
        sri_sha384=sri_digest(html_bytes, "sha384"),
        sri_sha512=sri_digest(html_bytes, "sha512"),
        cid_v1_raw=ipfs_cid_v1_raw(html_bytes),
        inline_scripts=inline_scripts,
        inline_styles=inline_styles,
        inline_style_attr_count=parser.inline_style_attr_count,
        external_cdn_refs=tuple(sorted(set(external_refs))),
        inline_event_handlers=tuple(sorted(set(parser.inline_event_handlers))),
        dangerous_dom_hits=tuple(sorted(set(dom_hits))),
        hygiene_hits=tuple(sorted(set(hygiene_hits))),
    )


# ---------------------------------------------------------------------------
# Strict Per-Mirror CSP & Headers Builders
# ---------------------------------------------------------------------------


def build_strict_csp(
    inspection: HtmlInspection,
    *,
    frame_ancestors: str = "'none'",
    connect_origins: Sequence[str] = DEFAULT_CONNECT_ORIGINS,
    allow_local_ws: bool = False,
) -> str:
    """Build a strict hash-pinned Content-Security-Policy with zero unsafe script execution."""
    script_tokens = ["'self'"] + [blk.csp_hash_token for blk in inspection.inline_scripts]
    style_hashes = [blk.csp_hash_token for blk in inspection.inline_styles]

    connect_tokens = ["'self'"] + list(connect_origins)
    if allow_local_ws:
        connect_tokens.extend(["ws://127.0.0.1:*", "ws://localhost:*"])
    # Deduplicate preserving order
    dedup_connect = list(dict.fromkeys(connect_tokens))

    directives: list[str] = [
        "default-src 'none'",
        "base-uri 'none'",
        "object-src 'none'",
        "form-action 'self'",
        f"frame-ancestors {frame_ancestors}",
        f"script-src {' '.join(script_tokens)}",
    ]

    if inspection.inline_style_attr_count > 0:
        # Strict SHA-256 hash pinning for <style> elements (CSP3) while scoping
        # inline style="..." attributes cleanly without loosening script-src.
        style_elem_tokens = ["'self'"] + style_hashes
        directives.append("style-src 'self' 'unsafe-inline'")
        directives.append(f"style-src-elem {' '.join(style_elem_tokens)}")
        directives.append("style-src-attr 'unsafe-inline'")
    else:
        style_tokens = ["'self'"] + style_hashes
        directives.append(f"style-src {' '.join(style_tokens)}")

    directives.extend(
        [
            "img-src 'self' data: blob:",
            "font-src 'self' data:",
            f"connect-src {' '.join(dedup_connect)}",
        ]
    )
    return "; ".join(directives)


def render_github_pages_headers(csp: str) -> str:
    """Render deterministic ``_headers`` security header policy for static edge / Pages mirrors."""
    lines = [
        "# Multi-mirror static security headers for Pay4Inference zero-custody UI.",
        "# Applied natively by Cloudflare Pages / Netlify / edge proxies fronting GitHub Pages.",
        "/*",
        f"  Content-Security-Policy: {csp}",
        "  X-Content-Type-Options: nosniff",
        "  X-Frame-Options: DENY",
        "  Referrer-Policy: no-referrer",
        "  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        "  Cross-Origin-Opener-Policy: same-origin",
        "  Cache-Control: public, max-age=300, must-revalidate",
        "",
        "/index.html",
        "  Content-Type: text/html; charset=utf-8",
        "  Cache-Control: no-store",
        "",
        "/sri-manifest.json",
        "  Content-Type: application/json; charset=utf-8",
        "  Access-Control-Allow-Origin: *",
        "  Cache-Control: public, max-age=300, must-revalidate",
        "",
    ]
    return "\n".join(lines)


def parse_and_validate_headers_file(headers_text: str) -> dict[str, dict[str, str]]:
    """Parse a static ``_headers`` file and validate strict CSP and hardening headers."""
    routes: dict[str, dict[str, str]] = {}
    current_route: str | None = None
    for lineno, raw_line in enumerate(headers_text.replace("\r\n", "\n").split("\n"), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw_line[0].isspace():
            if not stripped.startswith("/"):
                raise VerificationError(f"_headers line {lineno}: route must start with '/': {stripped}")
            current_route = stripped
            routes.setdefault(current_route, {})
        else:
            if current_route is None:
                raise VerificationError(f"_headers line {lineno}: indented header before any route")
            if ":" not in stripped:
                raise VerificationError(f"_headers line {lineno}: malformed header line: {stripped}")
            name, value = stripped.split(":", 1)
            routes[current_route][name.strip()] = value.strip()

    root_headers = routes.get("/*", {})
    required_exact = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
    }
    for key, expected in required_exact.items():
        if root_headers.get(key) != expected:
            raise VerificationError(
                f"_headers missing or weak {key}: expected {expected!r}, got {root_headers.get(key)!r}"
            )

    csp = root_headers.get("Content-Security-Policy", "")
    if not csp:
        raise VerificationError("_headers missing Content-Security-Policy on '/*'")
    validate_csp_policy(csp, expected_script_hashes=None)
    return routes


def validate_csp_policy(
    csp: str,
    *,
    expected_script_hashes: Sequence[str] | None = None,
    require_frame_none: bool = False,
) -> dict[str, list[str]]:
    """Parse a CSP header string and assert strict zero-unsafe-script invariants."""
    directives: dict[str, list[str]] = {}
    for part in csp.split(";"):
        chunk = part.strip()
        if not chunk:
            continue
        tokens = chunk.split()
        directives[tokens[0].lower()] = tokens[1:]

    if directives.get("default-src") != ["'none'"]:
        raise VerificationError("CSP must set default-src 'none'")
    if directives.get("object-src") != ["'none'"]:
        raise VerificationError("CSP must set object-src 'none'")
    if directives.get("base-uri") != ["'none'"]:
        raise VerificationError("CSP must set base-uri 'none'")

    script_src = directives.get("script-src", [])
    if "'unsafe-inline'" in script_src or "'unsafe-eval'" in script_src:
        raise VerificationError("CSP script-src must never permit 'unsafe-inline' or 'unsafe-eval'")
    for tok in script_src:
        if tok.startswith("http://") or tok.startswith("https://") or tok == "*":
            raise VerificationError(f"CSP script-src must not allow external origins: {tok}")

    if expected_script_hashes is not None:
        for h_tok in expected_script_hashes:
            if h_tok not in script_src:
                raise VerificationError(f"CSP script-src missing pinned inline script hash {h_tok}")

    if require_frame_none and directives.get("frame-ancestors") != ["'none'"]:
        raise VerificationError("CSP must set frame-ancestors 'none' on non-iframed mirrors")

    return directives


# ---------------------------------------------------------------------------
# Hugging Face Static Space YAML Frontmatter Generator & Validator
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class MirrorPackConfig:
    """Configuration for generating all four static deploy mirrors."""

    aichat_infer_url: str = DEFAULT_AICHAT_URL
    hf_space_id: str = DEFAULT_HF_SPACE_ID
    hf_title: str = "Pay4Inference"
    hf_emoji: str = "\u26a1"
    hf_color_from: str = "blue"
    hf_color_to: str = "indigo"
    hf_license: str = "mit"
    hf_short_description: str = "Zero-custody Pay4Inference p4i/v2 verifiable UI mirror"
    github_pages_url: str = DEFAULT_GITHUB_PAGES_URL
    connect_origins: tuple[str, ...] = DEFAULT_CONNECT_ORIGINS
    strict_html: bool = True
    require_candor_pass: bool = True


def render_hf_space_readme(
    inspection: HtmlInspection,
    config: MirrorPackConfig,
    csp: str,
) -> str:
    """Render valid HF Static Space ``README.md`` passing ``candor_hygiene_gate`` (0/0/0)."""
    if len(config.hf_short_description) > HF_MAX_SHORT_DESCRIPTION_LEN:
        raise ValueError(
            f"hf_short_description exceeds {HF_MAX_SHORT_DESCRIPTION_LEN} chars: "
            f"{len(config.hf_short_description)}"
        )
    if config.hf_color_from not in HF_VALID_COLORS or config.hf_color_to not in HF_VALID_COLORS:
        raise ValueError("Invalid HF Space colorFrom/colorTo value")

    lines = [
        "---",
        f"title: {config.hf_title}",
        f"emoji: {config.hf_emoji}",
        f"colorFrom: {config.hf_color_from}",
        f"colorTo: {config.hf_color_to}",
        "sdk: static",
        "app_file: index.html",
        "pinned: false",
        f"license: {config.hf_license}",
        f"short_description: {config.hf_short_description}",
        "---",
        "",
        f"# {config.hf_title} — Zero-Custody Static Mirror (`{config.hf_space_id}`)",
        "",
        "> **In Plain English:** This page is a static, read-only browser interface for "
        "inspecting verifiable AI job receipts and composing local inference requests. "
        "It holds no private keys, runs no server backend, loads zero external scripts, "
        "and serves the exact same verified HTML file across four independent mirrors.",
        "",
        "> **Research & Candor Notice:** Experimental, unaudited open-source research software "
        "targeting a small-scale unaudited beta network — **not financial or investment advice**, "
        "and no promise of price, liquidity, or return. **Explicit non-claims:** a valid QWork "
        "hash proves the work-function output, not which GPU ran chat; valid signatures do not "
        "prove distinct human operators; public addresses do not prove real-world identity.",
        "",
        "## Integrity Pins (Byte-Identical Across All 4 Mirrors)",
        "",
        "| Field | Deterministic Value |",
        "|---|---|",
        f"| `index.html` bytes | `{inspection.bytes_total}` |",
        f"| SHA-256 | `{inspection.sha256}` |",
        f"| W3C SRI (`sha256`) | `{inspection.sri_sha256}` |",
        f"| IPFS CIDv1 (`raw`) | `{inspection.cid_v1_raw}` |",
        f"| Inline Scripts / Styles | `{len(inspection.inline_scripts)}` / `{len(inspection.inline_styles)}` |",
        "| External CDNs / Trackers | `0` |",
        "",
        "## Mirror Parity",
        "",
        f"- Primary node explorer mirror: `{config.aichat_infer_url}` (`tools/web.py`)",
        f"- Hugging Face Static Space mirror: `https://huggingface.co/spaces/{config.hf_space_id}`",
        f"- Static Pages mirror: `{config.github_pages_url}` (`_headers` strict policy)",
        f"- Offline content-addressed archive pin: `{inspection.cid_v1_raw}`",
        "",
        "## Verification Scope & Beta Candor",
        "",
        "- **Verified locally:** Deterministic SHA-256, W3C Subresource Integrity digests, "
        "inline script hash pinning, zero external script references, and static candor hygiene.",
        "- **Hosted infrastructure boundary:** Hugging Face Spaces, static pages hosts, and "
        "public seed explorers remain operator-run distribution mirrors; users can always open "
        "`index.html` offline and verify its SHA-256 digest locally.",
        "",
        "```text",
        f"Content-Security-Policy: {csp}",
        "```",
        "",
    ]
    return "\n".join(lines)


def validate_hf_space_frontmatter(readme_text: str) -> dict[str, Any]:
    """Parse and strictly validate HF Static Space YAML frontmatter using pure stdlib."""
    text = readme_text.replace("\r\n", "\n")
    if not text.startswith("---\n"):
        raise VerificationError("HF Space README.md must begin with YAML frontmatter '---'")
    end_idx = text.find("\n---\n", 4)
    if end_idx == -1:
        raise VerificationError("HF Space README.md frontmatter is missing closing '---'")

    block = text[4:end_idx]
    parsed: dict[str, Any] = {}
    for lineno, raw_line in enumerate(block.split("\n"), start=2):
        if "\t" in raw_line:
            raise VerificationError(f"HF frontmatter line {lineno} contains raw tab character")
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ":" not in stripped:
            raise VerificationError(f"HF frontmatter line {lineno} is not a valid key: value pair")
        key, raw_val = stripped.split(":", 1)
        key = key.strip()
        val = raw_val.strip()
        if key in parsed:
            raise VerificationError(f"Duplicate YAML frontmatter key: {key}")
        if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
            val = val[1:-1]
        if val.lower() == "true":
            parsed[key] = True
        elif val.lower() == "false":
            parsed[key] = False
        else:
            parsed[key] = val

    if parsed.get("sdk") != "static":
        raise VerificationError(f"HF Space frontmatter must set sdk: static, got {parsed.get('sdk')!r}")
    if parsed.get("app_file") != "index.html":
        raise VerificationError(
            f"HF Space frontmatter must set app_file: index.html, got {parsed.get('app_file')!r}"
        )
    if not parsed.get("title"):
        raise VerificationError("HF Space frontmatter missing non-empty title")
    if parsed.get("colorFrom") not in HF_VALID_COLORS:
        raise VerificationError(f"Invalid HF Space colorFrom: {parsed.get('colorFrom')!r}")
    if parsed.get("colorTo") not in HF_VALID_COLORS:
        raise VerificationError(f"Invalid HF Space colorTo: {parsed.get('colorTo')!r}")
    if not isinstance(parsed.get("pinned"), bool):
        raise VerificationError("HF Space frontmatter pinned must be a boolean")
    short_desc = parsed.get("short_description", "")
    if short_desc and len(str(short_desc)) > HF_MAX_SHORT_DESCRIPTION_LEN:
        raise VerificationError(
            f"HF Space short_description exceeds {HF_MAX_SHORT_DESCRIPTION_LEN} chars"
        )
    return parsed


# ---------------------------------------------------------------------------
# Companion Mirror Documentation Renderers (Candor 0/0/0 Compliant)
# ---------------------------------------------------------------------------


def _render_aichat_mirror_readme(inspection: HtmlInspection, config: MirrorPackConfig) -> str:
    return "\n".join(
        [
            "# `aichat.fyi/infer` Static Mirror Staging Pack (`tools/web.py`)",
            "",
            "> **In Plain English:** This folder stages the exact HTML dashboard file and "
            "header contract for mounting `/infer` inside a read-only node web server. "
            "It never holds funds, never signs transactions, and leaves every existing route untouched.",
            "",
            "> **Research & Candor Notice:** Experimental, unaudited open-source research software "
            "for a small-scale beta explorer — **not financial or investment advice**, and no "
            "promise of price, liquidity, or return.",
            "",
            "## Staged Files",
            "",
            f"- `tools/pay4inference_dash.html` (`{inspection.bytes_total}` bytes, SHA-256 `{inspection.sha256}`)",
            "- `web_py_route_contract.json` (route table, strict CSP with pinned inline script hashes, and SRI pins)",
            "",
            "## Verification Scope & Beta Candor",
            "",
            f"- Mount target: `{config.aichat_infer_url}` (`GET /infer` and `GET /infer/`).",
            "- Existing explorer routes (`/`, `/graph`, `/post/*`, `/u/*`, `/ord`, `/fun/`, `/llms.txt`) remain unchanged.",
            "- Public explorers remain operator-hosted mirrors; users can verify the HTML digest offline.",
            "",
        ]
    )


def _render_github_pages_readme(inspection: HtmlInspection, config: MirrorPackConfig) -> str:
    return "\n".join(
        [
            "# GitHub Pages & Static Edge Mirror Pack",
            "",
            "> **In Plain English:** This folder contains a self-contained static website copy "
            "of the browser dashboard plus a strict security header policy (`_headers`) and "
            "`.nojekyll` marker so static hosts serve the file unchanged.",
            "",
            "> **Research & Candor Notice:** Experimental, unaudited open-source research software — "
            "**not financial or investment advice**, and no promise of price, liquidity, or return.",
            "",
            "## Contents & Integrity",
            "",
            f"- `index.html` — `{inspection.bytes_total}` bytes, SHA-256 `{inspection.sha256}`, SRI `{inspection.sri_sha256}`",
            "- `.nojekyll` — disables Jekyll template rewriting on GitHub Pages",
            "- `_headers` — strict hash-pinned Content-Security-Policy, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`",
            "- `sri-manifest.json` — machine-readable integrity pins",
            "",
            "## Verification Scope & Beta Candor",
            "",
            "- Native GitHub Pages serves `index.html` and respects `.nojekyll`, but ignores `_headers` unless fronted by Cloudflare Pages, Netlify, or an edge proxy that enforces `_headers`.",
            f"- Target mirror URL: `{config.github_pages_url}`.",
            "- All four mirrors publish the exact same `index.html` bytes so users can cross-check digests locally.",
            "",
        ]
    )


def _render_ipfs_verify_md(
    inspection: HtmlInspection,
    cid_v1: str,
    archive_merkle_root: str,
    chunk_manifest: dict[str, Any],
) -> str:
    chunk_count = chunk_manifest["chunk_count"]
    single_chunk = chunk_manifest["single_chunk_raw_cid_exact"]
    cid_note = (
        "Single-chunk file (<= 256 KiB): `ipfs add --cid-version=1 --raw-leaves --only-hash index.html` "
        "reproduces the exact `cid_v1_raw` above."
        if single_chunk
        else (
            f"Multi-chunk file ({chunk_count} x 256 KiB chunks): `cid_v1_raw` pins the whole-file "
            "raw sha2-256 multihash (`ipfs add --cid-version=1 --raw-leaves --chunker=size-1048576`), "
            "while `ipfs-archive-manifest.json` pins every 256 KiB chunk CIDv1 and Merkle root."
        )
    )
    return "\n".join(
        [
            "# IPFS & Offline Static Archive Verification Guide",
            "",
            "> **In Plain English:** This folder lets anyone verify that their downloaded copy "
            "of the browser dashboard matches the exact cryptographic fingerprints published "
            "across all four mirrors without trusting any single web host.",
            "",
            "> **Research & Candor Notice:** Experimental, unaudited open-source research software — "
            "**not financial or investment advice**, and no promise of price, liquidity, or return.",
            "",
            "## Pinned Fingerprints",
            "",
            f"- File: `index.html` (`{inspection.bytes_total}` bytes)",
            f"- SHA-256: `{inspection.sha256}`",
            f"- W3C SRI (`sha256`): `{inspection.sri_sha256}`",
            f"- W3C SRI (`sha384`): `{inspection.sri_sha384}`",
            f"- W3C SRI (`sha512`): `{inspection.sri_sha512}`",
            f"- IPFS CIDv1 (`raw`, `sha2-256`, `base32lower`): `{cid_v1}`",
            f"- 256 KiB Chunks / Chunk Merkle Root: `{chunk_count}` / `{chunk_manifest['chunks_merkle_root']}`",
            f"- Archive Tree Merkle Root: `{archive_merkle_root}`",
            "",
            "## Verification Scope & Beta Candor",
            "",
            "- Compare `sha256sum index.html` against `ipfs-archive-manifest.json` and `../../SHA256SUMS.txt`.",
            f"- {cid_note}",
            "- Content addressing verifies exact file bytes only; it does not audit browser extensions or remote RPC endpoints.",
            "",
        ]
    )


# ---------------------------------------------------------------------------
# Candor Hygiene Gate Discovery & Integration (Zero Hardcoded Local Paths)
# ---------------------------------------------------------------------------


def discover_candor_hygiene_gate(start_dir: Path | None = None) -> Path | None:
    """Walk upward from ``start_dir`` (or this file) to locate ``candor_hygiene_gate.py``."""
    anchor = (start_dir or Path(__file__).resolve().parent).resolve()
    for parent in (anchor, *anchor.parents):
        candidate = parent / "ethos-merge" / "candor-hygiene-gate" / "candor_hygiene_gate.py"
        if candidate.is_file():
            return candidate
    return None


def run_candor_compliance_check(
    target_paths: Sequence[Path],
    *,
    base_dir: Path | None = None,
    candor_gate_path: Path | None = None,
) -> dict[str, Any]:
    """Run ``candor_hygiene_gate.py`` read-only when available, plus standalone hygiene checks."""
    gate_path = candor_gate_path or discover_candor_hygiene_gate()
    if gate_path is not None and gate_path.is_file():
        prev_dont_write = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        mod_name = "_p4i_space_mirror_candor_ro"
        try:
            spec = importlib.util.spec_from_file_location(mod_name, str(gate_path))
            if spec is None or spec.loader is None:
                raise RuntimeError("Unable to load candor_hygiene_gate module")
            mod = importlib.util.module_from_spec(spec)
            sys.modules[mod_name] = mod
            spec.loader.exec_module(mod)
            report = mod.audit_paths(list(target_paths), base_dir=base_dir)
            return {
                "engine": "candor_hygiene_gate",
                "verdict": report.verdict,
                "files_scanned": report.files_scanned,
                "total_blockers": report.total_blockers,
                "total_warnings": report.total_warnings,
                "total_infos": report.total_infos,
                "summary_by_category": report.summary_by_category,
                "pass_strict": report.total_blockers == 0 and report.total_warnings == 0,
            }
        finally:
            sys.modules.pop(mod_name, None)
            sys.dont_write_bytecode = prev_dont_write

    # Standalone fallback when packaged outside the monorepo: scan all text files
    # for secrets and workstation paths.
    findings: list[dict[str, Any]] = []
    files_scanned = 0
    for target in target_paths:
        paths = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
        for fpath in paths:
            if "__pycache__" in fpath.parts:
                continue
            try:
                raw = fpath.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw[:4096]:
                continue
            files_scanned += 1
            text = raw.decode("utf-8", errors="replace")
            rel = fpath.name
            if base_dir is not None:
                try:
                    rel = fpath.resolve().relative_to(base_dir.resolve()).as_posix()
                except ValueError:
                    rel = fpath.name
            for lineno, line in enumerate(text.replace("\r\n", "\n").split("\n"), start=1):
                for rule_id, cat, pat in _STANDALONE_HYGIENE_PATTERNS:
                    if pat.search(line):
                        findings.append(
                            {"rule_id": rule_id, "category": cat, "path": rel, "line": lineno}
                        )
    blockers = len(findings)
    return {
        "engine": "standalone_hygiene_fallback",
        "verdict": "PASS" if blockers == 0 else "BLOCKED",
        "files_scanned": files_scanned,
        "total_blockers": blockers,
        "total_warnings": 0,
        "total_infos": 0,
        "findings": findings,
        "pass_strict": blockers == 0,
    }


# ---------------------------------------------------------------------------
# Multi-Mirror Packager & Fail-Closed Verifier
# ---------------------------------------------------------------------------


def _write_deterministic_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _write_deterministic_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("\r\n", "\n").encode("utf-8"))


def _dump_canonical_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def package_mirrors(
    html_source: Path | bytes,
    output_dir: Path,
    *,
    config: MirrorPackConfig | None = None,
    candor_gate_path: Path | None = None,
) -> dict[str, Any]:
    """Package a single-file ``pay4inference_dash.html`` into all 4 zero-custody mirrors.

    Args:
        html_source: Path to ``pay4inference_dash.html`` or raw UTF-8 HTML bytes.
        output_dir: Destination directory for the 4 mirror packs and root manifests.
        config: Optional ``MirrorPackConfig``.
        candor_gate_path: Optional explicit path to ``candor_hygiene_gate.py``.

    Returns:
        Deterministic top-level ``SPACE-MIRROR-MANIFEST.json`` dictionary.
    """
    cfg = config or MirrorPackConfig()
    if isinstance(html_source, bytes):
        html_bytes = html_source
        source_label = "pay4inference_dash.html"
    else:
        src_path = Path(html_source)
        html_bytes = src_path.read_bytes()
        source_label = src_path.name

    inspection = inspect_html(html_bytes)
    if cfg.strict_html and not inspection.is_safe:
        reasons: list[str] = []
        if inspection.external_cdn_refs:
            reasons.append(f"external_cdn_refs={list(inspection.external_cdn_refs)}")
        if inspection.inline_event_handlers:
            reasons.append(f"inline_event_handlers={list(inspection.inline_event_handlers)}")
        if inspection.dangerous_dom_hits:
            reasons.append(f"dangerous_dom_hits={list(inspection.dangerous_dom_hits)}")
        if inspection.hygiene_hits:
            reasons.append(f"hygiene_hits={list(inspection.hygiene_hits)}")
        raise PackagingSafetyError(
            "Source HTML failed fail-closed zero-custody safety gate: " + "; ".join(reasons)
        )

    out_root = Path(output_dir)
    mirrors_root = out_root / "mirrors"
    m1_dir = mirrors_root / "aichat-fyi-infer"
    m2_dir = mirrors_root / "hf-space-pay4inference"
    m3_dir = mirrors_root / "github-pages"
    m4_dir = mirrors_root / "ipfs-static-archive"

    # Clean only the 4 known mirror staging subdirectories for idempotent rebuilds.
    for target_dir in (m1_dir, m2_dir, m3_dir, m4_dir):
        if target_dir.exists():
            shutil.rmtree(target_dir)

    # Build strict hash-pinned CSP tailored to each mirror surface.
    csp_aichat = build_strict_csp(
        inspection,
        frame_ancestors="'none'",
        connect_origins=cfg.connect_origins,
        allow_local_ws=True,
    )
    csp_hf = build_strict_csp(
        inspection,
        frame_ancestors="https://huggingface.co https://*.hf.space",
        connect_origins=cfg.connect_origins,
        allow_local_ws=False,
    )
    csp_gh = build_strict_csp(
        inspection,
        frame_ancestors="'none'",
        connect_origins=cfg.connect_origins,
        allow_local_ws=False,
    )
    csp_ipfs = build_strict_csp(
        inspection,
        frame_ancestors="'none'",
        connect_origins=cfg.connect_origins,
        allow_local_ws=False,
    )

    canonical_html_digests = sri_bundle(html_bytes)
    chunk_manifest = compute_chunk_manifest(html_bytes)

    # ------------------------------------------------------------------
    # Mirror 1: https://aichat.fyi/infer (tools/web.py)
    # ------------------------------------------------------------------
    m1_html_path = m1_dir / "tools" / "pay4inference_dash.html"
    _write_deterministic_bytes(m1_html_path, html_bytes)

    web_py_contract = {
        "schema_version": SCHEMA_VERSION,
        "mirror_id": "aichat-fyi-infer",
        "mirror_url": cfg.aichat_infer_url,
        "server_module": "tools/web.py",
        "staged_html_path": "tools/pay4inference_dash.html",
        "routes": [
            {
                "method": "GET",
                "paths": ["/infer", "/infer/"],
                "serves": "tools/pay4inference_dash.html",
                "headers": {
                    "Content-Type": "text/html; charset=utf-8",
                    "Cache-Control": "no-store",
                    "Content-Security-Policy": csp_aichat,
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": "no-referrer",
                    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
                    "Cross-Origin-Opener-Policy": "same-origin",
                },
            },
            {
                "method": "GET",
                "paths": [
                    "/infer/status.json",
                    "/infer/jobs.json",
                    "/infer/providers.json",
                    "/infer/feed.json",
                ],
                "serves": "tools/p4i_web_index.py (read-only)",
                "headers": {
                    "Content-Type": "application/json; charset=utf-8",
                    "Access-Control-Allow-Origin": "*",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                },
            },
        ],
        "existing_routes_untouched": [
            "/",
            "/graph",
            "/post/*",
            "/u/*",
            "/ord",
            "/fun/",
            "/graph/feed.json",
            "/graph/status.json",
            "/graph/agents.txt",
            "/llms.txt",
        ],
        "html_integrity": canonical_html_digests,
        "inline_script_csp_hashes": [b.csp_hash_token for b in inspection.inline_scripts],
        "inline_style_csp_hashes": [b.csp_hash_token for b in inspection.inline_styles],
    }
    _write_deterministic_text(
        m1_dir / "web_py_route_contract.json", _dump_canonical_json(web_py_contract)
    )
    _write_deterministic_text(
        m1_dir / "README.md", _render_aichat_mirror_readme(inspection, cfg)
    )

    # ------------------------------------------------------------------
    # Mirror 2: Hugging Face Static Space staccs/pay4inference
    # ------------------------------------------------------------------
    _write_deterministic_bytes(m2_dir / "index.html", html_bytes)
    hf_readme = render_hf_space_readme(inspection, cfg, csp_hf)
    # Fail-closed frontmatter verification immediately upon generation
    hf_frontmatter = validate_hf_space_frontmatter(hf_readme)
    _write_deterministic_text(m2_dir / "README.md", hf_readme)
    hf_sri_manifest = {
        "schema_version": SCHEMA_VERSION,
        "mirror_id": "hf-space-pay4inference",
        "space_id": cfg.hf_space_id,
        "mirror_url": f"https://huggingface.co/spaces/{cfg.hf_space_id}",
        "sdk": "static",
        "app_file": "index.html",
        "frontmatter": hf_frontmatter,
        "recommended_csp": csp_hf,
        "html_integrity": canonical_html_digests,
        "inline_scripts": [b.to_dict() for b in inspection.inline_scripts],
        "inline_styles": [b.to_dict() for b in inspection.inline_styles],
    }
    _write_deterministic_text(
        m2_dir / "sri-manifest.json", _dump_canonical_json(hf_sri_manifest)
    )

    # ------------------------------------------------------------------
    # Mirror 3: GitHub Pages (_headers + strict CSP + .nojekyll)
    # ------------------------------------------------------------------
    _write_deterministic_bytes(m3_dir / "index.html", html_bytes)
    _write_deterministic_bytes(m3_dir / ".nojekyll", b"")
    gh_headers = render_github_pages_headers(csp_gh)
    parse_and_validate_headers_file(gh_headers)
    _write_deterministic_text(m3_dir / "_headers", gh_headers)
    gh_sri_manifest = {
        "schema_version": SCHEMA_VERSION,
        "mirror_id": "github-pages",
        "mirror_url": cfg.github_pages_url,
        "entrypoint": "index.html",
        "headers_file": "_headers",
        "nojekyll": True,
        "content_security_policy": csp_gh,
        "header_enforcement_note": (
            "Native GitHub Pages honors .nojekyll but requires Cloudflare Pages, Netlify, "
            "or a reverse proxy/Worker to apply _headers at the HTTP response layer."
        ),
        "html_integrity": canonical_html_digests,
        "inline_scripts": [b.to_dict() for b in inspection.inline_scripts],
        "inline_styles": [b.to_dict() for b in inspection.inline_styles],
    }
    _write_deterministic_text(
        m3_dir / "sri-manifest.json", _dump_canonical_json(gh_sri_manifest)
    )
    _write_deterministic_text(
        m3_dir / "README.md", _render_github_pages_readme(inspection, cfg)
    )

    # ------------------------------------------------------------------
    # Mirror 4: IPFS / Offline Static Archive Manifest + SRI Pins
    # ------------------------------------------------------------------
    _write_deterministic_bytes(m4_dir / "index.html", html_bytes)
    sri_integrity_doc = {
        "schema_version": SCHEMA_VERSION,
        "mirror_id": "ipfs-static-archive",
        "canonical_entrypoint": "index.html",
        "html_integrity": canonical_html_digests,
        "inline_scripts": [b.to_dict() for b in inspection.inline_scripts],
        "inline_styles": [b.to_dict() for b in inspection.inline_styles],
        "strict_csp": csp_ipfs,
    }
    sri_integrity_text = _dump_canonical_json(sri_integrity_doc)
    _write_deterministic_text(m4_dir / "sri-integrity.json", sri_integrity_text)

    sri_integrity_bytes = sri_integrity_text.encode("utf-8")
    ipfs_file_entries = [
        ("index.html", canonical_html_digests["sha256"], len(html_bytes)),
        ("sri-integrity.json", sha256_hex(sri_integrity_bytes), len(sri_integrity_bytes)),
    ]
    ipfs_archive_merkle_root = compute_file_tree_merkle_root(ipfs_file_entries)

    ipfs_manifest = {
        "schema_version": SCHEMA_VERSION,
        "mirror_id": "ipfs-static-archive",
        "archive_format": "p4i-ipfs-static-archive/1",
        "entrypoint": "index.html",
        "entrypoint_cid_v1_raw": canonical_html_digests["cid_v1_raw"],
        "entrypoint_integrity": canonical_html_digests,
        "chunking": chunk_manifest,
        "archive_core_merkle_root": ipfs_archive_merkle_root,
        "files": [
            {
                "path": "index.html",
                **canonical_html_digests,
            },
            {
                "path": "sri-integrity.json",
                **sri_bundle(sri_integrity_bytes),
            },
        ],
        "mirror_parity_urls": {
            "aichat_fyi_infer": cfg.aichat_infer_url,
            "hf_space": f"https://huggingface.co/spaces/{cfg.hf_space_id}",
            "github_pages": cfg.github_pages_url,
            "ipfs_raw_uri": f"ipfs://{canonical_html_digests['cid_v1_raw']}",
        },
        "strict_csp": csp_ipfs,
    }
    _write_deterministic_text(
        m4_dir / "ipfs-archive-manifest.json", _dump_canonical_json(ipfs_manifest)
    )
    _write_deterministic_text(
        m4_dir / "VERIFY.md",
        _render_ipfs_verify_md(
            inspection,
            canonical_html_digests["cid_v1_raw"],
            ipfs_archive_merkle_root,
            chunk_manifest,
        ),
    )

    # ------------------------------------------------------------------
    # Candor Hygiene Compliance Check over all 4 staged mirrors
    # ------------------------------------------------------------------
    candor_result = run_candor_compliance_check(
        [mirrors_root],
        base_dir=out_root,
        candor_gate_path=candor_gate_path,
    )
    if cfg.require_candor_pass and not candor_result.get("pass_strict", False):
        raise PackagingSafetyError(
            f"Generated mirror pack failed candor hygiene gate: {candor_result}"
        )

    # ------------------------------------------------------------------
    # Root Deterministic Checksums & Cross-Mirror Integrity Manifest
    # ------------------------------------------------------------------
    mirror_files: list[dict[str, Any]] = []
    tree_tuples: list[tuple[str, str, int]] = []
    sha256sum_lines: list[str] = []

    for fpath in sorted(p for p in mirrors_root.rglob("*") if p.is_file()):
        rel = fpath.relative_to(out_root).as_posix()
        data = fpath.read_bytes()
        bundle = sri_bundle(data)
        mirror_files.append({"path": rel, **bundle})
        tree_tuples.append((rel, bundle["sha256"], bundle["bytes"]))
        sha256sum_lines.append(f"{bundle['sha256']}  {rel}")

    pack_merkle_root = compute_file_tree_merkle_root(tree_tuples)

    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "deterministic": True,
        "source_filename": source_label,
        "canonical_html": {
            "title": inspection.title,
            **canonical_html_digests,
            "inline_script_count": len(inspection.inline_scripts),
            "inline_style_count": len(inspection.inline_styles),
            "inline_style_attr_count": inspection.inline_style_attr_count,
            "inline_scripts": [b.to_dict() for b in inspection.inline_scripts],
            "inline_styles": [b.to_dict() for b in inspection.inline_styles],
            "safety": {
                "zero_cdn_verified": True,
                "zero_inline_handlers_verified": True,
                "zero_dangerous_dom_sinks_verified": True,
                "zero_secret_or_local_path_verified": True,
            },
        },
        "mirrors": {
            "aichat_fyi_infer": {
                "mirror_dir": "mirrors/aichat-fyi-infer",
                "html_path": "mirrors/aichat-fyi-infer/tools/pay4inference_dash.html",
                "url": cfg.aichat_infer_url,
                "csp": csp_aichat,
            },
            "hf_space_pay4inference": {
                "mirror_dir": "mirrors/hf-space-pay4inference",
                "html_path": "mirrors/hf-space-pay4inference/index.html",
                "readme_path": "mirrors/hf-space-pay4inference/README.md",
                "space_id": cfg.hf_space_id,
                "url": f"https://huggingface.co/spaces/{cfg.hf_space_id}",
                "sdk": "static",
                "app_file": "index.html",
                "csp": csp_hf,
            },
            "github_pages": {
                "mirror_dir": "mirrors/github-pages",
                "html_path": "mirrors/github-pages/index.html",
                "headers_path": "mirrors/github-pages/_headers",
                "url": cfg.github_pages_url,
                "csp": csp_gh,
            },
            "ipfs_static_archive": {
                "mirror_dir": "mirrors/ipfs-static-archive",
                "html_path": "mirrors/ipfs-static-archive/index.html",
                "manifest_path": "mirrors/ipfs-static-archive/ipfs-archive-manifest.json",
                "cid_v1_raw": canonical_html_digests["cid_v1_raw"],
                "archive_core_merkle_root": ipfs_archive_merkle_root,
                "csp": csp_ipfs,
            },
        },
        "candor_hygiene": candor_result,
        "pack_merkle_root": pack_merkle_root,
        "file_count": len(mirror_files),
        "files": mirror_files,
    }

    _write_deterministic_text(out_root / "SHA256SUMS.txt", "\n".join(sha256sum_lines) + "\n")
    _write_deterministic_text(
        out_root / "SPACE-MIRROR-MANIFEST.json", _dump_canonical_json(manifest)
    )
    return manifest


def verify_pack(
    output_dir: Path,
    *,
    candor_gate_path: Path | None = None,
    require_candor_pass: bool = True,
) -> dict[str, Any]:
    """Fail-closed verifier auditing every mirror file, SRI pin, CSP, YAML frontmatter, CID, and candor gate."""
    out_root = Path(output_dir)
    manifest_path = out_root / "SPACE-MIRROR-MANIFEST.json"
    sums_path = out_root / "SHA256SUMS.txt"
    if not manifest_path.is_file():
        raise VerificationError("Missing SPACE-MIRROR-MANIFEST.json")
    if not sums_path.is_file():
        raise VerificationError("Missing SHA256SUMS.txt")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise VerificationError(f"Unsupported schema_version: {manifest.get('schema_version')!r}")

    # 1. Verify exact mirror file tree matches manifest + SHA256SUMS.txt (no missing/extra/tampered files)
    mirrors_root = out_root / "mirrors"
    actual_rel_paths = sorted(
        p.relative_to(out_root).as_posix() for p in mirrors_root.rglob("*") if p.is_file()
    )
    manifest_entries = manifest.get("files", [])
    expected_rel_paths = sorted(entry["path"] for entry in manifest_entries)
    if actual_rel_paths != expected_rel_paths:
        raise VerificationError(
            f"Mirror file set mismatch: disk={actual_rel_paths} vs manifest={expected_rel_paths}"
        )

    sums_map: dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            raise VerificationError(f"Malformed SHA256SUMS line: {line}")
        sums_map[parts[1]] = parts[0]

    tree_tuples: list[tuple[str, str, int]] = []
    for entry in manifest_entries:
        rel = entry["path"]
        data = (out_root / rel).read_bytes()
        actual_sha = sha256_hex(data)
        if actual_sha != entry["sha256"]:
            raise VerificationError(f"SHA-256 mismatch on {rel}")
        if sums_map.get(rel) != actual_sha:
            raise VerificationError(f"SHA256SUMS mismatch on {rel}")
        for alg in ("sha256", "sha384", "sha512"):
            if sri_digest(data, alg) != entry[f"sri_{alg}"]:
                raise VerificationError(f"SRI {alg} mismatch on {rel}")
        if ipfs_cid_v1_raw(data) != entry["cid_v1_raw"]:
            raise VerificationError(f"CIDv1 mismatch on {rel}")
        tree_tuples.append((rel, actual_sha, len(data)))

    if set(sums_map.keys()) != set(expected_rel_paths):
        raise VerificationError("SHA256SUMS.txt file list does not match manifest")

    recomputed_pack_root = compute_file_tree_merkle_root(tree_tuples)
    if recomputed_pack_root != manifest.get("pack_merkle_root"):
        raise VerificationError("Pack Merkle root mismatch")

    # 2. Verify 4-way cross-mirror HTML byte parity + safety + inline script hashes
    canonical_sha = manifest["canonical_html"]["sha256"]
    canonical_sri = manifest["canonical_html"]["sri_sha256"]
    canonical_cid = manifest["canonical_html"]["cid_v1_raw"]
    mirror_html_paths = [
        manifest["mirrors"]["aichat_fyi_infer"]["html_path"],
        manifest["mirrors"]["hf_space_pay4inference"]["html_path"],
        manifest["mirrors"]["github_pages"]["html_path"],
        manifest["mirrors"]["ipfs_static_archive"]["html_path"],
    ]
    reference_bytes: bytes | None = None
    for rel_html in mirror_html_paths:
        raw = (out_root / rel_html).read_bytes()
        if reference_bytes is None:
            reference_bytes = raw
        elif raw != reference_bytes:
            raise VerificationError(f"Cross-mirror HTML byte drift detected in {rel_html}")
        if sha256_hex(raw) != canonical_sha or sri_digest(raw, "sha256") != canonical_sri:
            raise VerificationError(f"Canonical HTML digest mismatch in {rel_html}")
        if ipfs_cid_v1_raw(raw) != canonical_cid:
            raise VerificationError(f"Canonical HTML CIDv1 mismatch in {rel_html}")

    assert reference_bytes is not None
    inspection = inspect_html(reference_bytes)
    if not inspection.is_safe:
        raise VerificationError("Packaged HTML failed zero-CDN / DOM safety verification")
    expected_script_hashes = [b.csp_hash_token for b in inspection.inline_scripts]

    # 3. Verify Mirror 1 (aichat.fyi/infer web_py_route_contract.json)
    m1_contract = json.loads(
        (out_root / "mirrors/aichat-fyi-infer/web_py_route_contract.json").read_text(
            encoding="utf-8"
        )
    )
    m1_csp = m1_contract["routes"][0]["headers"]["Content-Security-Policy"]
    validate_csp_policy(
        m1_csp, expected_script_hashes=expected_script_hashes, require_frame_none=True
    )

    # 4. Verify Mirror 2 (HF Static Space YAML frontmatter + CSP)
    hf_readme = (out_root / "mirrors/hf-space-pay4inference/README.md").read_text(encoding="utf-8")
    hf_fm = validate_hf_space_frontmatter(hf_readme)
    hf_sri = json.loads(
        (out_root / "mirrors/hf-space-pay4inference/sri-manifest.json").read_text(encoding="utf-8")
    )
    validate_csp_policy(
        hf_sri["recommended_csp"],
        expected_script_hashes=expected_script_hashes,
        require_frame_none=False,
    )

    # 5. Verify Mirror 3 (GitHub Pages _headers + .nojekyll + strict CSP)
    if not (out_root / "mirrors/github-pages/.nojekyll").is_file():
        raise VerificationError("GitHub Pages mirror missing .nojekyll")
    gh_headers_text = (out_root / "mirrors/github-pages/_headers").read_text(encoding="utf-8")
    gh_routes = parse_and_validate_headers_file(gh_headers_text)
    validate_csp_policy(
        gh_routes["/*"]["Content-Security-Policy"],
        expected_script_hashes=expected_script_hashes,
        require_frame_none=True,
    )

    # 6. Verify Mirror 4 (IPFS archive manifest, CIDv1 decoding, chunk Merkle root, archive Merkle root)
    ipfs_doc = json.loads(
        (out_root / "mirrors/ipfs-static-archive/ipfs-archive-manifest.json").read_text(
            encoding="utf-8"
        )
    )
    decoded_digest = decode_ipfs_cid_v1_raw(ipfs_doc["entrypoint_cid_v1_raw"])
    if decoded_digest.hex() != canonical_sha:
        raise VerificationError("Decoded IPFS CIDv1 raw digest does not match HTML SHA-256")
    recomputed_chunks = compute_chunk_manifest(reference_bytes)
    if recomputed_chunks["chunks_merkle_root"] != ipfs_doc["chunking"]["chunks_merkle_root"]:
        raise VerificationError("IPFS chunk Merkle root mismatch")
    validate_csp_policy(
        ipfs_doc["strict_csp"],
        expected_script_hashes=expected_script_hashes,
        require_frame_none=True,
    )
    sri_int_bytes = (out_root / "mirrors/ipfs-static-archive/sri-integrity.json").read_bytes()
    recomputed_archive_root = compute_file_tree_merkle_root(
        [
            ("index.html", canonical_sha, len(reference_bytes)),
            ("sri-integrity.json", sha256_hex(sri_int_bytes), len(sri_int_bytes)),
        ]
    )
    if recomputed_archive_root != ipfs_doc["archive_core_merkle_root"]:
        raise VerificationError("IPFS archive core Merkle root mismatch")

    # 7. Run candor hygiene check across all mirrors
    candor = run_candor_compliance_check(
        [mirrors_root],
        base_dir=out_root,
        candor_gate_path=candor_gate_path,
    )
    if require_candor_pass and not candor.get("pass_strict", False):
        raise VerificationError(f"Candor hygiene check failed: {candor}")

    return {
        "verdict": "VERIFIED_PASS",
        "schema_version": SCHEMA_VERSION,
        "mirrors_verified": 4,
        "files_verified": len(manifest_entries),
        "canonical_html_sha256": canonical_sha,
        "canonical_html_sri_sha256": canonical_sri,
        "canonical_html_cid_v1_raw": canonical_cid,
        "pack_merkle_root": recomputed_pack_root,
        "hf_space_sdk": hf_fm["sdk"],
        "hf_space_app_file": hf_fm["app_file"],
        "candor_hygiene": candor,
    }


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Multi-Mirror Static Deploy Pack & Subresource Integrity Manifest Generator "
            "(pure Python stdlib)."
        )
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pkg = sub.add_parser("package", help="Package single-file HTML for all 4 zero-custody mirrors.")
    p_pkg.add_argument("--html", required=True, help="Path to single-file pay4inference_dash.html.")
    p_pkg.add_argument("--out", required=True, help="Output directory for generated mirror packs.")
    p_pkg.add_argument("--hf-space", default=DEFAULT_HF_SPACE_ID, help="HF Static Space repo id.")
    p_pkg.add_argument("--aichat-url", default=DEFAULT_AICHAT_URL, help="Primary aichat.fyi/infer URL.")
    p_pkg.add_argument("--gh-pages-url", default=DEFAULT_GITHUB_PAGES_URL, help="GitHub Pages URL.")
    p_pkg.add_argument("--candor-gate", default=None, help="Optional path to candor_hygiene_gate.py.")

    p_ver = sub.add_parser("verify", help="Verify an existing 4-mirror pack fail-closed.")
    p_ver.add_argument("--pack-dir", required=True, help="Pack directory containing SPACE-MIRROR-MANIFEST.json.")
    p_ver.add_argument("--candor-gate", default=None, help="Optional path to candor_hygiene_gate.py.")

    p_ins = sub.add_parser("inspect", help="Inspect HTML SRI digests, CIDv1, inline CSP hashes, and safety.")
    p_ins.add_argument("--html", required=True, help="Path to single-file HTML document.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.command == "inspect":
        inspection = inspect_html(Path(args.html).read_bytes())
        print(_dump_canonical_json(inspection.to_dict()), end="")
        return 0 if inspection.is_safe else 1

    if args.command == "package":
        cfg = MirrorPackConfig(
            aichat_infer_url=args.aichat_url,
            hf_space_id=args.hf_space,
            github_pages_url=args.gh_pages_url,
        )
        gate_path = Path(args.candor_gate) if args.candor_gate else None
        manifest = package_mirrors(
            Path(args.html),
            Path(args.out),
            config=cfg,
            candor_gate_path=gate_path,
        )
        summary = {
            "verdict": "PACKAGED_PASS",
            "mirrors": sorted(manifest["mirrors"].keys()),
            "file_count": manifest["file_count"],
            "canonical_html_sha256": manifest["canonical_html"]["sha256"],
            "canonical_html_sri_sha256": manifest["canonical_html"]["sri_sha256"],
            "canonical_html_cid_v1_raw": manifest["canonical_html"]["cid_v1_raw"],
            "pack_merkle_root": manifest["pack_merkle_root"],
            "candor_hygiene": manifest["candor_hygiene"],
        }
        print(_dump_canonical_json(summary), end="")
        return 0

    if args.command == "verify":
        gate_path = Path(args.candor_gate) if args.candor_gate else None
        result = verify_pack(Path(args.pack_dir), candor_gate_path=gate_path)
        print(_dump_canonical_json(result), end="")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
