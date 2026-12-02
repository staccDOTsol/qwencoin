# `p4i-space-mirror` — Multi-Mirror Static Deploy Pack & SRI Manifest Generator

> **In Plain English:** This pure Python standard-library tool takes any single-file `pay4inference_dash.html` browser dashboard and packages byte-identical copies for four independent static hosting mirrors at once, complete with strict browser security headers, Hugging Face Space frontmatter, cryptographic Subresource Integrity fingerprints, and offline verification manifests.

> **Research & Candor Notice:** Experimental, unaudited open-source research software for a small-scale unaudited beta network — **not financial or investment advice**, and no promise of price, liquidity, or return. **Explicit non-claims:** a valid QWork hash proves the work-function output, not which GPU ran chat; valid signatures do not prove distinct human operators; public addresses do not prove real-world identity.

## Four Simultaneous Zero-Custody Mirrors

Every mirror receives the exact same canonical HTML bytes (identical SHA-256, W3C Subresource Integrity digests, and raw IPFS CIDv1):

| Mirror | Directory | Target Surface | Generated Artifacts |
|---|---|---|---|
| **1. Node Web Explorer** | `mirrors/aichat-fyi-infer/` | `https://aichat.fyi/infer` (`tools/web.py`) | `tools/pay4inference_dash.html`, `web_py_route_contract.json`, `README.md` |
| **2. HF Static Space** | `mirrors/hf-space-pay4inference/` | `staccs/pay4inference` | `index.html`, validated YAML `README.md` (`sdk: static`, `app_file: index.html`), `sri-manifest.json` |
| **3. GitHub Pages / Edge** | `mirrors/github-pages/` | Static Pages / Cloudflare Pages | `index.html`, `.nojekyll`, strict `_headers` CSP, `sri-manifest.json`, `README.md` |
| **4. IPFS / Static Archive** | `mirrors/ipfs-static-archive/` | Offline & content-addressed archive | `index.html`, `ipfs-archive-manifest.json` (`bafkrei...` CIDv1 + 256 KiB chunk Merkle root), `sri-integrity.json`, `VERIFY.md` |

Root outputs: deterministic `SPACE-MIRROR-MANIFEST.json` (with cross-mirror tree Merkle root) and `SHA256SUMS.txt`.

## Fail-Closed Safety & Integrity Guarantees

- **Zero-CDN & Zero-Dangerous-Sink Gate:** Parses HTML with stdlib `html.parser` and rejects external `http(s)://` script/stylesheet/CSS `@import` URLs, inline `on*=` event handlers, `.innerHTML`/`.outerHTML`/`.insertAdjacentHTML`/`document.write`/`eval`/`new Function`, leaked secrets, and workstation paths before writing any mirror.
- **Strict Hash-Pinned CSP:** Computes exact HTML5-normalized `'sha256-...'` hashes for every inline `<script>` and `<style>` block; `script-src` never permits `'unsafe-inline'` or `'unsafe-eval'`. Automatically sets `frame-ancestors https://huggingface.co https://*.hf.space` for the HF Space mirror and `frame-ancestors 'none'` for the other three mirrors.
- **Deterministic Outputs:** Zero wall-clock timestamps, sorted JSON keys, LF line endings, and idempotent staging directories ensure bit-for-bit reproducible builds.
- **Candor Gate Integration:** Automatically discovers and runs `candor_hygiene_gate.py` read-only (with a standalone secret/path fallback outside the monorepo) and fails closed if any blocker or warning appears.

## CLI Usage

```bash
# Inspect a single-file dashboard (SHA-256, W3C SRI, CIDv1, inline CSP hashes, safety checks)
python -B space_mirror_packager.py inspect --html path/to/pay4inference_dash.html

# Package all 4 mirrors deterministically
python -B space_mirror_packager.py package \
  --html path/to/pay4inference_dash.html \
  --out ./staged-mirrors

# Verify an existing 4-mirror bundle fail-closed (cross-mirror parity, SRI, CSP, YAML, CIDv1, candor)
python -B space_mirror_packager.py verify --pack-dir ./staged-mirrors

# Run the full test suite (pure stdlib, zero __pycache__)
python -B test_space_mirror.py
```

## Verification Scope & Beta Candor

- **Verified locally:** Deterministic SHA-256/384/512 + base64 SRI pins, raw-leaf IPFS CIDv1 round-trip decoding, HF Space YAML frontmatter syntax (`sdk: static`, `app_file: index.html`), `_headers` CSP hardening, fail-closed tamper detection, zero-CDN/DOM-sink rejection, and `candor_hygiene_gate.py --fail-on warn` compliance.
- **Mirror hosting note:** Native GitHub Pages respects `.nojekyll` but ignores `_headers` unless fronted by Cloudflare Pages, Netlify, or an edge proxy. Public web mirrors remain operator-run distribution hosts; users can always verify `index.html` locally against `SHA256SUMS.txt` and `ipfs-archive-manifest.json`.
