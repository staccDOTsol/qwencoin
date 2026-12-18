# Qwencoin Hugging Face Card Bookender (`card-bookender`)

> **In Plain English:** This small helper tool adds a consistent summary banner at the top and a quick-start guide, model comparison ladder, and honesty notice at the bottom of every Qwencoin Hugging Face page without altering existing technical tables or licenses.
>
> **Research & Candor Notice:** Experimental, unaudited open-source research software on a small-scale beta network — **not financial or investment advice**, and no promise of price, liquidity, or return. **Explicit non-claims:** a valid QWork hash proves the work-function output, not which GPU or program ran chat; valid signatures do not prove distinct human operators; public addresses do not prove real-world identity.

Idempotent, zero-dependency (stdlib-only for local/staged README files) applicator and automated validator for unified **top & bottom pitch/marketing bookends** across all Qwencoin / QWork Hugging Face repositories (`models`, `datasets`, and `spaces`).

## Guarantees

1. **Strict Line-1 YAML Frontmatter Preservation:** Never inserts text above `---` and preserves the exact `--- ... ---` YAML frontmatter byte-for-byte (including `license:`, `license_name:`, `license_link:`, `base_model:`, `sdk:`, `app_file:`).
2. **Idempotent Markers (0-Byte Double-Apply Diff):** Uses `<!-- QWENCOIN_BOOKEND_TOP_START -->` / `<!-- QWENCOIN_BOOKEND_TOP_END -->` immediately after YAML frontmatter and `<!-- QWENCOIN_BOOKEND_BOTTOM_START -->` / `<!-- QWENCOIN_BOOKEND_BOTTOM_END -->` at the end of `README.md`. Re-applying produces an exact 0-byte diff; updating ecosystem links replaces only the marker blocks while preserving all technical tables, benchmarks, honesty notices, and verbatim license sections byte-for-byte.
3. **100%-Factual Tailored Copy:** Highlights verified unified 252-tensor circuit provenance (`164` SHA-256 + `72` QWork/1 + `16` `aichat.fyi` baked tables, `55.55×` FP32 headroom, zero `hashlib`, ablation-verified) and `145` live `aichat.fyi` mid-thought actions, while tailoring each repo's release summary, verification command, `**You are here**` ladder row, and exact license reminder.

## Local / Staged Usage (Zero Third-Party Dependencies)

```bash
# Dry-run + validate a staged README before publishing
python -B bookend_hf_cards.py --file path/to/README.md --repo-id staccs/Qwen3.8-32B-Qwencoin --dry-run

# Apply bookends in-place (idempotent)
python -B bookend_hf_cards.py --file path/to/README.md --repo-id staccs/Qwen3.8-32B-Qwencoin --apply

# Verify an already-bookended README
python -B bookend_hf_cards.py --file path/to/README.md --repo-id staccs/Qwen3.8-32B-Qwencoin --verify
```

Python library API:

```python
from bookend_hf_cards import apply_bookends, validate_bookended_card

updated = apply_bookends(readme_text, repo_id="staccs/My-Model-Qwencoin", repo_type="model")
res = validate_bookended_card(updated, before=readme_text, repo_id="staccs/My-Model-Qwencoin", repo_type="model")
assert res.ok and res.idempotent_diff_bytes == 0
```

## Live Hugging Face Hub Usage

Requires `huggingface_hub` and a standard HF write token (`HF_TOKEN`, `~/.cache/huggingface/token`, or `--token-file`):

```bash
# Dry-run across all public staccs Qwencoin/QWork/Inkling/Ergo models, datasets, and spaces
python -B bookend_hf_cards.py --discover --author staccs --dry-run

# Apply live (skips repos whose live README is already byte-identical)
python -B bookend_hf_cards.py --discover --author staccs --apply

# Verify live downloaded READMEs
python -B bookend_hf_cards.py --discover --author staccs --verify
```

## Run Unit & Hygiene Tests

```bash
python -B test_bookend_hf_cards.py
```
