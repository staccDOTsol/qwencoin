#!/usr/bin/env python3
"""Radical-Candor, Plain-English (10% Ceiling) & Anti-Hype Hygiene Gate.

Pure Python 3 stdlib CLI and library for open-source cryptographic, AI, and
DeFi research repositories. Audits Markdown, README, HTML, JSON, Python, and
config/template files (strictly read-only) across five hygiene dimensions:

  1. Financial-promotion & token-hype phrases (severity: BLOCKER)
  2. Overstated cryptographic / decentralization claims (severity: BLOCKER)
  3. Secrets & local workstation path leaks (severity: BLOCKER)
  4. Missing non-investment / unaudited beta / non-claim candor notices (WARN)
  5. 10%-Ceiling plain-English jargon density + automated glossary suggestions

Usage:
    python -B candor_hygiene_gate.py README.md docs/ --base-dir . \\
        --json-out CANDOR-AUDIT-REPORT.json --md-out CANDOR-AUDIT-REPORT.md
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import hashlib
import importlib.util
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Iterable, Sequence

SCHEMA_VERSION = "1.0.0"
DEFAULT_JARGON_CEILING_PCT = 10.0

TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".md",
        ".markdown",
        ".txt",
        ".rst",
        ".html",
        ".htm",
        ".json",
        ".py",
        ".jinja",
        ".j2",
        ".yaml",
        ".yml",
        ".toml",
        ".sh",
        ".ps1",
        ".js",
        ".ts",
        ".css",
    }
)

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)

DOC_EXTENSIONS: frozenset[str] = frozenset({".md", ".markdown", ".txt", ".rst", ".html", ".htm"})

# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Finding:
    """Single hygiene finding with exact location and actionable remediation."""

    rule_id: str
    category: str  # hype | overclaim | disclosure | jargon | secret | local_path
    severity: str  # BLOCKER | WARN | INFO
    path: str
    line: int  # 1-based; 0 for document-level findings
    excerpt: str
    message: str
    suggested_replacement: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class GlossarySuggestion:
    """Automated plain-English translation suggestion for a jargon term."""

    term: str
    count: int
    plain_english: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class JargonMetrics:
    """10%-Ceiling plain-English readability & jargon density metrics."""

    applicable: bool
    total_prose_words: int
    jargon_word_hits: int
    jargon_density_pct: float
    ceiling_pct: float
    exceeds_ceiling: bool
    has_plain_english_section: bool
    unique_terms_matched: int
    glossary_suggestions: list[GlossarySuggestion]

    def to_dict(self) -> dict[str, Any]:
        data = dataclasses.asdict(self)
        data["glossary_suggestions"] = [g.to_dict() for g in self.glossary_suggestions]
        return data


@dataclasses.dataclass
class FileAuditResult:
    """Complete hygiene audit result for a single file or virtual rendered card."""

    path: str
    file_type: str
    is_protocol_or_model_card: bool
    bytes_scanned: int
    sha256: str
    blocker_count: int
    warn_count: int
    info_count: int
    status: str  # PASS | WARN | FAIL
    jargon: JargonMetrics
    findings: list[Finding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "file_type": self.file_type,
            "is_protocol_or_model_card": self.is_protocol_or_model_card,
            "bytes_scanned": self.bytes_scanned,
            "sha256": self.sha256,
            "blocker_count": self.blocker_count,
            "warn_count": self.warn_count,
            "info_count": self.info_count,
            "status": self.status,
            "jargon": self.jargon.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclasses.dataclass
class AuditReport:
    """Aggregate audit report across a release surface or repository."""

    schema_version: str
    generated_utc: str
    jargon_ceiling_pct: float
    files_scanned: int
    virtual_cards_scanned: int
    total_blockers: int
    total_warnings: int
    total_infos: int
    verdict: str  # PASS | PASS_WITH_WARNINGS | BLOCKED
    summary_by_category: dict[str, dict[str, int]]
    files: list[FileAuditResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "generated_utc": self.generated_utc,
            "jargon_ceiling_pct": self.jargon_ceiling_pct,
            "files_scanned": self.files_scanned,
            "virtual_cards_scanned": self.virtual_cards_scanned,
            "total_blockers": self.total_blockers,
            "total_warnings": self.total_warnings,
            "total_infos": self.total_infos,
            "verdict": self.verdict,
            "summary_by_category": self.summary_by_category,
            "files": [f.to_dict() for f in self.files],
        }


# ---------------------------------------------------------------------------
# Rule Catalogs (100% Generic Open-Source Engineering Hygiene)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class PatternRule:
    rule_id: str
    category: str
    severity: str
    pattern: re.Pattern[str]
    message: str
    suggested_replacement: str
    respect_negation: bool = True
    skip_regex_def_lines: bool = True


# Negation / disclaimer context cues preventing false positives on explicit
# non-claims (e.g., "Not LLM inference in consensus", "no guarantee of price").
_NEGATION_CONTEXT_RE = re.compile(
    r"(?:"
    r"\b(?:not|no|never|neither|nor|cannot|can't|does\s+not|doesn't|do\s+not|don't|"
    r"is\s+not|isn't|are\s+not|aren't|without|forbid(?:s|den)?|prohibit(?:s|ed)?|"
    r"flag(?:s|ged)?|avoid(?:s|ing)?|non[\s-]+claim|disclaimer|anti[\s-]+hype)\b"
    r")",
    re.IGNORECASE,
)

# Regex-definition lines inside Python scanners/validators that define patterns
# rather than making user-facing claims.
_PY_REGEX_DEF_RE = re.compile(
    r"^\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*=\s*|\"[^\"]+\"\s*,\s*)?re\.compile\s*\("
)

HYPE_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        rule_id="hype_up_only",
        category="hype",
        severity="BLOCKER",
        pattern=re.compile(
            r"\b(?:floor\s+(?:only\s+)?goes?\s+up|up[\s-]+only|number\s+go\s+up|"
            r"price\s+only\s+goes?\s+up|only\s+goes?\s+up)\b",
            re.IGNORECASE,
        ),
        message="Forbidden price-direction / 'up-only' financial-promotion phrase.",
        suggested_replacement=(
            "Describe the exact deterministic pricing formula and explicitly note "
            "that market prices can fall to zero with no price floor."
        ),
    ),
    PatternRule(
        rule_id="hype_paying_holders",
        category="hype",
        severity="BLOCKER",
        pattern=re.compile(
            r"\b(?:pay(?:s|ing)?\s+(?:their|its|token|coin)\s+holders?|"
            r"pays?\s+holders?\s+(?:yield|dividends?|rewards?|btc|qwen|sats))\b",
            re.IGNORECASE,
        ),
        message=(
            "Forbidden yield/dividend-like holder-payout marketing phrase "
            "('paying their holders')."
        ),
        suggested_replacement=(
            "Replace with neutral mechanism wording: 'protocol-defined block-reward "
            "routing proven on-chain (experimental; not a yield, dividend, or return promise)'."
        ),
    ),
    PatternRule(
        rule_id="hype_anti_rug_guarantee",
        category="hype",
        severity="BLOCKER",
        pattern=re.compile(
            r"\b(?:anti[\s-]+rug\s+guarantee|guaranteed\s+anti[\s-]+rug|"
            r"rug[\s-]*proof|100%\s+(?:safe|rug[\s-]*free)\s+(?:token|coin|launch|investment))\b",
            re.IGNORECASE,
        ),
        message="Forbidden 'anti-rug guarantee' / 'rug-proof' safety promotion claim.",
        suggested_replacement=(
            "State the exact on-chain constraint mechanically (e.g., locked spend "
            "conditions or open-source script rules) and note unaudited beta risk."
        ),
    ),
    PatternRule(
        rule_id="hype_apr_apy_promise",
        category="hype",
        severity="BLOCKER",
        pattern=re.compile(
            r"(?:"
            r"\b\d+(?:\.\d+)?\s*%?\s*(?:annualized\s+)?(?:APR|APY)\b|"
            r"\b(?:APR|APY)\s*(?:of|up\s+to|at|:)?\s*\d+(?:\.\d+)?\s*%|"
            r"\bannualized\s+(?:APR|APY|yield|return|returns|payout)s?\b|"
            r"\b(?:guaranteed|fixed|target)\s+(?:APR|APY|yield|return|returns|dividend|profit|income)s?\b|"
            r"\bpassive\s+income\b"
            r")",
            re.IGNORECASE,
        ),
        message="Forbidden annualized APR/APY, yield, or passive-income return promise.",
        suggested_replacement=(
            "Remove APR/APY/yield language entirely; describe only protocol block "
            "subsidies or fee rules with no expected return."
        ),
    ),
    PatternRule(
        rule_id="hype_price_liquidity_guarantee",
        category="hype",
        severity="BLOCKER",
        pattern=re.compile(
            r"\b(?:"
            r"price\s+(?:floor\s+)?guarantee|"
            r"liquidity\s+guarantee|"
            r"return\s+guarantee|"
            r"guaranteed\s+(?:price|floor|liquidity|upside|gains?|profit|profits|returns?|moon|10x|100x)|"
            r"risk[\s-]+free\s+(?:return|yield|profit|trading|staking|investment)|"
            r"cannot\s+lose\s+money|"
            r"guaranteed\s+to\s+(?:rise|pump|moon|appreciate|increase\s+in\s+value)"
            r")\b",
            re.IGNORECASE,
        ),
        message="Forbidden price, liquidity, or investment-return guarantee.",
        suggested_replacement=(
            "State explicitly that tokens/assets carry full loss risk with no "
            "guaranteed liquidity, floor, or return."
        ),
    ),
    PatternRule(
        rule_id="hype_buy_now_slogan",
        category="hype",
        severity="BLOCKER",
        pattern=re.compile(
            r"\b(?:"
            r"buy\s+now|"
            r"ape\s+in|"
            r"don'?t\s+miss\s+(?:out|the\s+pump|this\s+gem)|"
            r"next\s+(?:10x|100x|1000x)|"
            r"to\s+the\s+moon|"
            r"generational\s+wealth|"
            r"financial\s+freedom\s+guaranteed|"
            r"get\s+rich\s+quick"
            r")\b",
            re.IGNORECASE,
        ),
        message="Forbidden promotional solicitation / 'buy now' slogan.",
        suggested_replacement=(
            "Remove promotional calls to buy and replace with neutral technical "
            "verification instructions."
        ),
    ),
)

OVERCLAIM_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        rule_id="overclaim_pow_proves_chat",
        category="overclaim",
        severity="BLOCKER",
        pattern=re.compile(
            r"\b(?:"
            r"(?:valid\s+)?(?:qwork|pow|proof[\s-]+of[\s-]+work|work)\s+"
            r"(?:hash|receipt|proof)\s+proves?\s+(?:which\s+gpu|chat\s+(?:forward\s+pass|inference)|"
            r"llm\s+(?:forward\s+pass|inference|chat)|that\s+the\s+(?:chat|llm)\s+ran)|"
            r"proves?\s+(?:which\s+gpu\s+ran\s+chat|chat\s+forward\s+pass|llm\s+inference\s+ran)|"
            r"llm\s+inference\s+in\s+consensus|"
            r"proof[\s-]+of[\s-]+thinking"
            r")\b",
            re.IGNORECASE,
        ),
        message=(
            "Overstated cryptographic claim: a valid QWork/PoW hash proves the "
            "deterministic work-table output, NOT which GPU ran chat or LLM inference."
        ),
        suggested_replacement=(
            "State candidly: 'A valid QWork hash proves the deterministic work-table "
            "evaluation output for a header and nonce; it does not prove which GPU, "
            "runtime, or chat forward pass produced surrounding text.'"
        ),
    ),
    PatternRule(
        rule_id="overclaim_sig_proves_identity",
        category="overclaim",
        severity="BLOCKER",
        pattern=re.compile(
            r"\b(?:"
            r"(?:valid\s+)?signatures?\s+proves?\s+(?:distinct\s+human|unique\s+human|"
            r"real[\s-]+world\s+identity|one\s+person\s+one\s+vote)|"
            r"public\s+address(?:es)?\s+proves?\s+(?:real[\s-]+world\s+)?identity"
            r")\b",
            re.IGNORECASE,
        ),
        message=(
            "Overstated identity claim: cryptographic signatures prove key possession "
            "only, not distinct human operators or real-world identity."
        ),
        suggested_replacement=(
            "Clarify: 'Valid signatures prove possession of a private key only; they "
            "do not prove distinct human operators, and public addresses do not prove "
            "real-world identity.'"
        ),
    ),
    PatternRule(
        rule_id="overclaim_sybil_proof_absolute",
        category="overclaim",
        severity="BLOCKER",
        pattern=re.compile(r"\bsybil[\s-]+proof\b", re.IGNORECASE),
        message=(
            "Overstated decentralization/identity claim ('sybil-proof'): stake-bonded "
            "slashing raises economic cost per identity, but valid signatures do not "
            "prove distinct human operators."
        ),
        suggested_replacement=(
            "Replace 'sybil-proof' with 'stake-weighted (economically Sybil-resistant)' "
            "and note that valid signatures do not prove distinct human operators."
        ),
    ),
    PatternRule(
        rule_id="overclaim_unqualified_immutability_or_decentralization",
        category="overclaim",
        severity="BLOCKER",
        pattern=re.compile(
            r"\b(?:"
            r"(?:fully|completely|100%|truly)\s+(?:decentralized|immutable|trustless|unstoppable)|"
            r"immutable\s+unfuckable[\s-]+with|"
            r"unfuckable[\s-]+with|"
            r"zero\s+single\s+points?\s+of\s+failure|"
            r"cannot\s+be\s+(?:stopped|censored|shut\s+down)\s+by\s+anyone"
            r")\b",
            re.IGNORECASE,
        ),
        message=(
            "Overstated decentralization/immutability boast (or unprofessional phrasing) "
            "incompatible with an experimental small-scale beta network."
        ),
        suggested_replacement=(
            "Use measured engineering phrasing: 'tamper-evident local ledger design "
            "(note: this small-scale experimental beta network currently relies on "
            "limited peer hashpower and hosted seed/explorer infrastructure)'."
        ),
    ),
    PatternRule(
        rule_id="overclaim_no_operator_off_switch",
        category="overclaim",
        severity="BLOCKER",
        pattern=re.compile(
            r"\b(?:no\s+operator[\s-]+held\s+off\s+switch|"
            r"no\s+admin\s+or\s+operator\s+control|"
            r"completely\s+operator[\s-]+free)\b",
            re.IGNORECASE,
        ),
        message=(
            "Overstated operator-independence claim: local open weights have no remote "
            "API kill switch, but beta seed nodes, explorers, and distribution hosts "
            "still have operator dependencies."
        ),
        suggested_replacement=(
            "Distinguish local weights from hosted infra: 'Downloaded open weights run "
            "offline with no remote API kill switch; however, the beta seed node, "
            "public explorer, and package hosts remain operator-run infrastructure.'"
        ),
    ),
    PatternRule(
        rule_id="overclaim_unqualified_audit",
        category="overclaim",
        severity="BLOCKER",
        pattern=re.compile(
            r"\b(?:"
            r"(?:fully|completely|independently)\s+audited|"
            r"100%\s+bug[\s-]+free|"
            r"formally\s+verified\s+end[\s-]+to[\s-]+end|"
            r"battle[\s-]+tested\s+production\s+mainnet"
            r")\b",
            re.IGNORECASE,
        ),
        message="Overstated security/audit claim on unaudited experimental beta software.",
        suggested_replacement=(
            "State exact machine-checked test scope (e.g., unit/ablation/golden-vector "
            "receipts) and disclose that the codebase is unaudited beta research software."
        ),
    ),
)

# Document-level conflict check: claiming "decentralized" or "immutable" in a
# document that also references beta/admin/multisig/seed-pod keys without
# explicitly qualifying beta/experimental scope.
_DECENTRALIZED_WORD_RE = re.compile(r"\b(?:decentralized|immutable)\b", re.IGNORECASE)
_BETA_KEY_OR_SEED_RE = re.compile(
    r"\b(?:admin\s+key|beta\s+key|upgrade\s+key|multisig|rented\s+pod|"
    r"single\s+(?:pod|seed|operator)|centralized\s+seed|owner\s+key)\b",
    re.IGNORECASE,
)
_BETA_SCOPE_QUALIFIER_RE = re.compile(
    r"\b(?:experimental|unaudited|beta\s+(?:network|testnet|release|software)|"
    r"small[\s-]+scale|research\s+prototype|not\s+(?:yet\s+)?audited)\b",
    re.IGNORECASE,
)

# Secret & local workstation path rules (patterns carefully crafted so they do
# NOT match their own regex source strings).
SECRET_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        rule_id="secret_hf_token",
        category="secret",
        severity="BLOCKER",
        pattern=re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
        message="Leaked Hugging Face access token detected.",
        suggested_replacement="Revoke token immediately and read from HF_TOKEN env var.",
        respect_negation=False,
    ),
    PatternRule(
        rule_id="secret_gh_pat",
        category="secret",
        severity="BLOCKER",
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        message="Leaked GitHub personal access token detected.",
        suggested_replacement="Revoke token immediately and use GH_TOKEN / GITHUB_TOKEN env var.",
        respect_negation=False,
    ),
    PatternRule(
        rule_id="secret_gh_fine_pat",
        category="secret",
        severity="BLOCKER",
        pattern=re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        message="Leaked GitHub fine-grained personal access token detected.",
        suggested_replacement="Revoke token immediately and load from environment.",
        respect_negation=False,
    ),
    PatternRule(
        rule_id="secret_openai_key",
        category="secret",
        severity="BLOCKER",
        pattern=re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{24,}\b"),
        message="Leaked API secret key (sk-...) detected.",
        suggested_replacement="Revoke secret key and load from environment variables.",
        respect_negation=False,
    ),
    PatternRule(
        rule_id="secret_aws_access_key",
        category="secret",
        severity="BLOCKER",
        pattern=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        message="Leaked AWS access key ID detected.",
        suggested_replacement="Revoke IAM credential and use runtime credential providers.",
        respect_negation=False,
    ),
    PatternRule(
        rule_id="secret_private_key_pem",
        category="secret",
        severity="BLOCKER",
        pattern=re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        message="Leaked PEM private key material detected.",
        suggested_replacement="Remove private key from repository and rotate compromised keys.",
        respect_negation=False,
    ),
    PatternRule(
        rule_id="secret_credentialed_url",
        category="secret",
        severity="BLOCKER",
        pattern=re.compile(
            r"\b(?:https?|electrums?|ftp)://"
            r"(?!(?:user|username|rpcuser|placeholder|example|your_user):"
            r"(?:pass|password|rpcpass|placeholder|example|your_pass)@)"
            r"[A-Za-z0-9._-]{2,}:[A-Za-z0-9._!#$%^&*-]{6,}@"
        ),
        message="Credentialed URL with embedded password detected.",
        suggested_replacement="Use placeholder credentials (user:pass) in docs or env vars in code.",
        respect_negation=False,
    ),
)

LOCAL_PATH_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        rule_id="local_path_windows_users",
        category="local_path",
        severity="BLOCKER",
        pattern=re.compile(r"[A-Za-z]:\\Users\\[^\s`\"')>,;]+"),
        message="Hardcoded Windows workstation user path detected.",
        suggested_replacement="Replace with a repo-relative path or environment variable.",
        respect_negation=False,
    ),
    PatternRule(
        rule_id="local_path_windows_users_fwd",
        category="local_path",
        severity="BLOCKER",
        pattern=re.compile(r"[A-Za-z]:/Users/[^\s`\"')>,;]+"),
        message="Hardcoded Windows workstation user path (forward slash) detected.",
        suggested_replacement="Replace with a repo-relative path or environment variable.",
        respect_negation=False,
    ),
    PatternRule(
        rule_id="local_path_macos_users",
        category="local_path",
        severity="BLOCKER",
        pattern=re.compile(r"(?<![A-Za-z0-9_.-])/Users/[A-Za-z0-9._-]+/"),
        message="Hardcoded macOS workstation /Users/<name>/ path detected.",
        suggested_replacement="Replace with '~/' or a repo-relative path.",
        respect_negation=False,
    ),
    PatternRule(
        rule_id="local_path_linux_home",
        category="local_path",
        severity="BLOCKER",
        pattern=re.compile(r"(?<![A-Za-z0-9_.-])/home/[A-Za-z0-9._-]+/"),
        message="Hardcoded Linux workstation /home/<name>/ path detected.",
        suggested_replacement="Replace with '~/' or a repo-relative path.",
        respect_negation=False,
    ),
    PatternRule(
        rule_id="local_path_wsl_users",
        category="local_path",
        severity="BLOCKER",
        pattern=re.compile(r"(?<![A-Za-z0-9_.-])/mnt/[a-z]/Users/[A-Za-z0-9._-]+"),
        message="Hardcoded WSL Windows-mount user path detected.",
        suggested_replacement="Replace with a repo-relative path or CLI argument.",
        respect_negation=False,
    ),
)

# ---------------------------------------------------------------------------
# 10%-Ceiling Plain-English Glossary & Jargon Catalog
# ---------------------------------------------------------------------------

# Each entry: (canonical_label, compiled_regex, 1-sentence plain-English explanation)
PLAIN_ENGLISH_GLOSSARY: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "bonding curve",
        re.compile(r"\bbonding\s+curves?\b", re.IGNORECASE),
        "an automated token vending machine whose mathematical formula adjusts price as supply changes",
    ),
    (
        "sparse MoE",
        re.compile(r"\b(?:sparse\s+MoE|mixture[\s-]+of[\s-]+experts|MoE)\b", re.IGNORECASE),
        "an AI model activating only a small fraction of specialist sub-networks per word",
    ),
    (
        "weight-resident circuit",
        re.compile(r"\bweight[\s-]+(?:resident|baked)(?:\s+(?:circuit|circuits|tables?|tensors?))?\b", re.IGNORECASE),
        "verification math stored directly inside the model's weight file instead of external helper code",
    ),
    (
        "Lean 4",
        re.compile(r"\bLean\s*4\b", re.IGNORECASE),
        "an academic math proof checker that verifies formal statements mechanically",
    ),
    (
        "QWork/1",
        re.compile(r"\bQWork(?:/1)?\b", re.IGNORECASE),
        "a proof-of-work puzzle computed by running fixed neural-network weight matrices on a block header",
    ),
    (
        "safetensors",
        re.compile(r"\bsafetensors\b", re.IGNORECASE),
        "a safe file format that stores AI weight arrays without runnable code",
    ),
    (
        "MXFP4 / MXFP8 / BF16",
        re.compile(r"\b(?:MXFP4|MXFP8|BF16|FP32|INT16|INT32|INT8)\b"),
        "compact number formats trading numeric precision for lower GPU memory use",
    ),
    (
        "speculative decoding (DSpark)",
        re.compile(r"\b(?:speculative\s+decoding|DSpark(?:DraftModel)?)\b", re.IGNORECASE),
        "a smaller helper model that drafts several words ahead for the large model to check in one pass",
    ),
    (
        "BIP-340 / Schnorr",
        re.compile(r"\b(?:BIP[\s-]*340|Schnorr|secp256k1)\b", re.IGNORECASE),
        "a compact digital signature standard proving a message was signed by a matching cryptographic key",
    ),
    (
        "covenant (CTV / CSFS / OP_CAT)",
        re.compile(r"\b(?:covenants?|CTV|CSFS|OP_CAT|ANYPREVOUT|TEMPLATEHASH)\b"),
        "on-chain spending rules that constrain how locked coins may be spent or burned",
    ),
    (
        "ordinals / inscriptions",
        re.compile(r"\b(?:ordinals?|inscriptions?)\b", re.IGNORECASE),
        "a method for attaching data payloads directly to individual coin units on-chain",
    ),
    (
        "CLOB / perps",
        re.compile(r"\b(?:CLOB|perps|perpetual\s+futures?)\b", re.IGNORECASE),
        "an order-book exchange matching buyers and sellers, and price-tracking contracts with no expiry date",
    ),
    (
        "AMM / liquidity pool",
        re.compile(r"\b(?:AMM|liquidity\s+pools?)\b", re.IGNORECASE),
        "an automated swap pool pricing trades from token reserves instead of a traditional order book",
    ),
    (
        "HTLC / atomic swap",
        re.compile(r"\b(?:HTLC|atomic\s+swaps?)\b", re.IGNORECASE),
        "a timed hash lock letting two parties trade across chains so either both legs settle or neither does",
    ),
    (
        "Bech32m / Base58Check",
        re.compile(r"\b(?:Bech32m?|Base58Check|CashAddr)\b", re.IGNORECASE),
        "error-detecting address encodings that catch typos before a transfer is broadcast",
    ),
    (
        "equivocation / slashing",
        re.compile(r"\b(?:equivocation|slashing|slashable)\b", re.IGNORECASE),
        "burning a locked deposit when cryptographic proof shows one key signed two conflicting claims",
    ),
    (
        "ablation",
        re.compile(r"\bablations?\b", re.IGNORECASE),
        "intentionally corrupting one part of a model or circuit to prove the output truly depends on it",
    ),
    (
        "dual-index layout",
        re.compile(r"\bdual[\s-]+index\b", re.IGNORECASE),
        "separate file maps so standard AI loaders read only base weights while verifiers load circuit tensors",
    ),
    (
        "sparse CSR / predicate-step",
        re.compile(r"\b(?:predicate[\s-]+step|sparse\s+CSR|\bCSR\b)\b", re.IGNORECASE),
        "a compact table representing binary logic gates as simple threshold math inside weights",
    ),
    (
        "E2EE / Tor v3",
        re.compile(r"\b(?:E2EE|Tor\s+v3|\.onion)\b", re.IGNORECASE),
        "end-to-end encrypted messaging and onion routing that conceals network locations",
    ),
    (
        "Merkle root",
        re.compile(r"\bMerkle(?:\s+(?:root|step|tree|proof))?\b", re.IGNORECASE),
        "a single cryptographic fingerprint summarizing an entire list of records",
    ),
    (
        "SFT / DPO",
        re.compile(r"\b(?:SFT|DPO)\b"),
        "fine-tuning examples teaching step-by-step habits (SFT) and preferred vs rejected replies (DPO)",
    ),
    (
        "KV cache / SWA / GQA",
        re.compile(r"\b(?:KV[\s-]+cache|\bSWA\b|\bGQA\b|NoPE)\b"),
        "working memory keeping recent context states so the AI avoids recomputing every past word",
    ),
    (
        "ROCm / HIP / WMMA",
        re.compile(r"\b(?:ROCm|WMMA|SGEMV|DeepGEMM|gfx1151)\b"),
        "GPU math libraries that accelerate matrix operations far faster than a CPU",
    ),
)

# Additional dense technical tokens counted toward the 10%-ceiling jargon density
# metric (all-caps protocol/hardware acronyms or dtype abbreviations in prose).
_EXTRA_JARGON_TOKEN_RE = re.compile(
    r"\b(?:"
    r"SHA-?256d?|OP_SHA256|FNV-?64|BIP-?34|BIP-?54|BIP-?380|"
    r"LUTs?|E2M1|E4M3|E8M0|GGUF|ONNX|MLX|WebGPU|vLLM|SGLang|"
    r"U64|I32|I16|F32|U8|IQ4_NL|Q8_0|PoW|RPC|P2P|OTC|WAL|UDF|"
    r"HBM3e|LPDDR5X|NVMe|AVX-512|SwiGLU|DeltaNet|ReLU|RMSNorm"
    r")\b"
)

# ---------------------------------------------------------------------------
# Protocol / Model Card & Candor Disclosure Detection Patterns
# ---------------------------------------------------------------------------

_CARD_SIGNAL_RE = re.compile(
    r"\b(?:base_model|pipeline_tag|model-qwencoin-circuits|qwencoin|hashfun|"
    r"bonding\s+curve|mainnet|clob|perps|amm|qwork|safetensors|model\s+card|"
    r"dataset|staking\s+graph)\b",
    re.IGNORECASE,
)

_ECONOMIC_OR_PROTOCOL_RE = re.compile(
    r"\b(?:coin|coins|token|tokens|memecoin|bonding\s+curve|hashfun|hashfund|clob|perps|"
    r"amm|exchange|swap|swaps|stake|staked|staking|mining|mine|miner|wallet|"
    r"mainnet|market|markets|pricing|priced|sats|qwen|qwork|proof[\s-]+of[\s-]+work)\b",
    re.IGNORECASE,
)

_NETWORK_OR_CONSENSUS_RE = re.compile(
    r"\b(?:mainnet|consensus|proof[\s-]+of[\s-]+work|qwork|qwencoind|social\s+graph|"
    r"slashing|covenant|hashfun|child\s+chain)\b",
    re.IGNORECASE,
)

_NON_INVESTMENT_DISCLOSURE_RE = re.compile(
    r"(?:"
    r"\bnot\s+(?:an?\s+)?(?:investment|financial|trading|legal)"
    r"(?:\s*(?:,|/|or)\s*(?:investment|financial|trading|legal))*\s+"
    r"(?:advice|offer|solicitation|product|promise)\b|"
    r"\bnon[\s-]+investment\b|"
    r"\bno\s+(?:financial|investment)\s+(?:advice|promise|guarantee)\b|"
    r"\bno\s+(?:promise|guarantee)\s+of\s+(?:price|liquidity|return|yield|profit)\b|"
    r"\bexperimental(?:,\s*|\s+)(?:unaudited\s+)?(?:open[\s-]+source\s+)?"
    r"(?:research\s+)?(?:software|prototype|beta|release|protocol|engineering)\b|"
    r"\bunaudited\s+(?:experimental|beta|open[\s-]+source|research)\b|"
    r"\bfor\s+(?:research|educational|experimental)\s+(?:purposes|use)\s+only\b"
    r")",
    re.IGNORECASE,
)

_BETA_SCOPE_CANDOR_RE = re.compile(
    r"(?:"
    r"##+\s*(?:Verification\s+Scope|What\s+it\s+is\s+not|Honesty|Scope\s*&\s*Candor|Scope\s+and\s+Limitations|Beta\s+Scope|Research\s*&?\s*Candor)|"
    r"\b(?:unaudited\s+beta|small[\s-]+scale\s+(?:unaudited\s+)?beta|verification\s+boundary|"
    r"honesty\s+(?:matrix|notice|boundary)|not\s+run\s+locally|verified\s+locally)\b"
    r")",
    re.IGNORECASE,
)

_NON_CLAIMS_POW_RE = re.compile(
    r"(?:"
    r"proves?\s+(?:the\s+)?(?:weights|work[\s-]+function|work[\s-]+table)\b.{0,80}\bnot\s+which\s+(?:gpu|program|machine|runtime)|"
    r"not\s+llm\s+inference\s+in\s+consensus|"
    r"does\s+not\s+prove\s+which\s+(?:gpu|model|program)\s+ran\s+chat"
    r")",
    re.IGNORECASE,
)

_NON_CLAIMS_IDENTITY_RE = re.compile(
    r"(?:"
    r"signatures?\s+(?:do\s+not\s+prove|prove\s+key\s+possession\s+only,?\s+not)\s+(?:distinct|unique)\s+human|"
    r"public\s+address(?:es)?\s+do\s+not\s+prove\s+real[\s-]+world\s+identity|"
    r"keys?\s+do\s+not\s+prove\s+(?:distinct\s+human|real[\s-]+world)"
    r")",
    re.IGNORECASE,
)

_PLAIN_ENGLISH_SECTION_RE = re.compile(
    r"(?:"
    r"##+\s*(?:In\s+Plain\s+English|Plain[\s-]+English|Plain\s+Language|Glossary|What\s+This\s+Means|For\s+Non[\s-]+Specialists)|"
    r"\*\*(?:In\s+Plain\s+English|Plain[\s-]+English\s+Summary|Plain\s+English)\s*:?\*\*"
    r")",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Prose Extraction & Jargon Density Engine (10% Ceiling)
# ---------------------------------------------------------------------------

_FRONTMATTER_RE = re.compile(r"\A---\r?\n.*?\r?\n---\r?\n?", re.DOTALL)
_FENCED_CODE_RE = re.compile(r"```.*?```", re.DOTALL)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_URL_RE = re.compile(r"https?://[^\s)>\]]+")
_HEX_HASH_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_MD_TABLE_SEP_RE = re.compile(r"^\s*\|?[\s:|-]+\|[\s:|-]*$", re.MULTILINE)
_PROSE_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_./-]*")


def extract_prose(text: str, ext: str) -> str:
    """Extract readable prose from Markdown/HTML/text for jargon-density scoring."""
    cleaned = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = _FRONTMATTER_RE.sub("\n", cleaned)
    cleaned = _FENCED_CODE_RE.sub("\n", cleaned)
    if ext in (".html", ".htm"):
        cleaned = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", " ", cleaned, flags=re.IGNORECASE | re.DOTALL)
        cleaned = _HTML_TAG_RE.sub(" ", cleaned)
    else:
        # Remove HTML comments such as bookend markers
        cleaned = re.sub(r"<!--.*?-->", " ", cleaned, flags=re.DOTALL)
    cleaned = _MD_TABLE_SEP_RE.sub(" ", cleaned)
    cleaned = _URL_RE.sub(" ", cleaned)
    cleaned = _HEX_HASH_RE.sub(" ", cleaned)
    return cleaned


def compute_jargon_metrics(
    text: str,
    ext: str,
    *,
    ceiling_pct: float = DEFAULT_JARGON_CEILING_PCT,
) -> JargonMetrics:
    """Measure jargon density against the 10%-ceiling and generate glossary suggestions."""
    if ext not in DOC_EXTENSIONS:
        return JargonMetrics(
            applicable=False,
            total_prose_words=0,
            jargon_word_hits=0,
            jargon_density_pct=0.0,
            ceiling_pct=ceiling_pct,
            exceeds_ceiling=False,
            has_plain_english_section=False,
            unique_terms_matched=0,
            glossary_suggestions=[],
        )

    prose = extract_prose(text, ext)
    word_matches = list(_PROSE_WORD_RE.finditer(prose))
    total_words = len(word_matches)

    if total_words == 0:
        return JargonMetrics(
            applicable=True,
            total_prose_words=0,
            jargon_word_hits=0,
            jargon_density_pct=0.0,
            ceiling_pct=ceiling_pct,
            exceeds_ceiling=False,
            has_plain_english_section=bool(_PLAIN_ENGLISH_SECTION_RE.search(text)),
            unique_terms_matched=0,
            glossary_suggestions=[],
        )

    # Track character spans that belong to jargon terms so multi-word matches
    # (e.g. "bonding curve") and extra acronym tokens are never double-counted.
    jargon_spans: list[tuple[int, int]] = []
    suggestions: list[GlossarySuggestion] = []

    for label, pat, plain in PLAIN_ENGLISH_GLOSSARY:
        hits = list(pat.finditer(prose))
        if hits:
            suggestions.append(GlossarySuggestion(term=label, count=len(hits), plain_english=plain))
            for m in hits:
                jargon_spans.append((m.start(), m.end()))

    for m in _EXTRA_JARGON_TOKEN_RE.finditer(prose):
        jargon_spans.append((m.start(), m.end()))

    # Merge overlapping spans
    jargon_spans.sort()
    merged_spans: list[tuple[int, int]] = []
    for start, end in jargon_spans:
        if not merged_spans or start > merged_spans[-1][1]:
            merged_spans.append((start, end))
        else:
            merged_spans[-1] = (merged_spans[-1][0], max(merged_spans[-1][1], end))

    # Count how many prose words fall inside merged jargon spans
    jargon_words = 0
    span_idx = 0
    for wm in word_matches:
        ws, we = wm.start(), wm.end()
        while span_idx < len(merged_spans) and merged_spans[span_idx][1] <= ws:
            span_idx += 1
        if span_idx < len(merged_spans):
            ms, me = merged_spans[span_idx]
            if ws < me and we > ms:
                jargon_words += 1

    density_pct = round(100.0 * jargon_words / total_words, 2)
    suggestions.sort(key=lambda s: (-s.count, s.term.lower()))
    has_plain = bool(_PLAIN_ENGLISH_SECTION_RE.search(text))

    return JargonMetrics(
        applicable=True,
        total_prose_words=total_words,
        jargon_word_hits=jargon_words,
        jargon_density_pct=density_pct,
        ceiling_pct=ceiling_pct,
        exceeds_ceiling=density_pct > ceiling_pct,
        has_plain_english_section=has_plain,
        unique_terms_matched=len(suggestions),
        glossary_suggestions=suggestions,
    )


# ---------------------------------------------------------------------------
# Core Scanner Logic
# ---------------------------------------------------------------------------


def _is_negated_context(line: str, match_start: int, match_end: int) -> bool:
    """Return True if a matched phrase appears inside an explicit same-clause negation/non-claim."""
    # Restrict prefix lookback to the current sentence/clause so prior sentences
    # (e.g. "No API keys. No operator-held off switch.") never mask an affirmative claim.
    prefix_raw = line[max(0, match_start - 70) : match_start]
    clause_splits = re.split(r"[.!?;]\s+", prefix_raw)
    prefix = clause_splits[-1] if clause_splits else prefix_raw

    suffix_raw = line[match_end : min(len(line), match_end + 45)]
    suffix = re.split(r"[.!?;]\s+", suffix_raw)[0]
    local = prefix + line[match_start:match_end] + suffix

    if _NEGATION_CONTEXT_RE.search(prefix):
        return True
    if re.search(
        r"\b(?:is|are)\s+not\b|\bnot\s+a\s+(?:promise|guarantee|yield|claim)\b",
        local,
        re.IGNORECASE,
    ):
        return True
    return False


def _is_protocol_or_model_card(path_str: str, ext: str, text: str) -> bool:
    """Identify whether a document is a protocol/model/dataset/space card or top-level README."""
    if ext not in DOC_EXTENSIONS:
        return False
    name = Path(path_str).name.lower()
    if name in ("license.md", "copying.md", "changelog.md"):
        return False
    has_yaml_fm = bool(_FRONTMATTER_RE.match(text))
    if has_yaml_fm:
        return True
    if name == "readme.md" or any(tok in name for tok in ("spec", "runbook", "section", "card", "overview")):
        return bool(_CARD_SIGNAL_RE.search(text))
    return False


def _clip_excerpt(line: str, max_len: int = 180) -> str:
    stripped = line.strip()
    if len(stripped) <= max_len:
        return stripped
    return stripped[: max_len - 3] + "..."


def scan_text(
    text: str,
    *,
    display_path: str,
    ext: str | None = None,
    jargon_ceiling_pct: float = DEFAULT_JARGON_CEILING_PCT,
) -> FileAuditResult:
    """Run all five radical-candor & hygiene checks against an in-memory text document."""
    norm_ext = (ext if ext is not None else Path(display_path).suffix).lower() or ".txt"
    is_python = norm_ext == ".py"
    raw_bytes = text.encode("utf-8", errors="replace")
    digest = hashlib.sha256(raw_bytes).hexdigest()

    findings: list[Finding] = []
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    # Track fenced code blocks in markdown so code snippets aren't misread as prose
    # (note: secrets & local paths ARE still scanned inside fenced code blocks!).
    in_fenced_code = False

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if norm_ext in (".md", ".markdown") and stripped.startswith("```"):
            in_fenced_code = not in_fenced_code
            continue

        is_regex_def = is_python and bool(_PY_REGEX_DEF_RE.match(line))

        # 1. Secrets & local workstation path leaks (scanned everywhere, even inside code blocks)
        for rule in (*SECRET_RULES, *LOCAL_PATH_RULES):
            if is_regex_def and rule.skip_regex_def_lines:
                continue
            m = rule.pattern.search(line)
            if m:
                # Redact secret match value in report excerpt for safety
                excerpt = _clip_excerpt(line)
                if rule.category == "secret":
                    matched = m.group(0)
                    redacted = matched[:4] + "...[REDACTED]" if len(matched) > 8 else "[REDACTED]"
                    excerpt = _clip_excerpt(line.replace(matched, redacted))
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        severity=rule.severity,
                        path=display_path,
                        line=line_no,
                        excerpt=excerpt,
                        message=rule.message,
                        suggested_replacement=rule.suggested_replacement,
                    )
                )

        # Skip prose hype/overclaim matching inside Python regex definitions or markdown code blocks
        if is_regex_def:
            continue
        if in_fenced_code:
            continue

        # 2. Financial-promotion / hype phrases (BLOCKER)
        for rule in HYPE_RULES:
            m = rule.pattern.search(line)
            if not m:
                continue
            if rule.respect_negation and _is_negated_context(line, m.start(), m.end()):
                continue
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    path=display_path,
                    line=line_no,
                    excerpt=_clip_excerpt(line),
                    message=rule.message,
                    suggested_replacement=rule.suggested_replacement,
                )
            )

        # 3. Overstated cryptographic & decentralization claims (BLOCKER)
        for rule in OVERCLAIM_RULES:
            m = rule.pattern.search(line)
            if not m:
                continue
            if rule.respect_negation and _is_negated_context(line, m.start(), m.end()):
                continue
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    path=display_path,
                    line=line_no,
                    excerpt=_clip_excerpt(line),
                    message=rule.message,
                    suggested_replacement=rule.suggested_replacement,
                )
            )

    # 3b. Cross-document conflict check: claiming "decentralized" or "immutable"
    # alongside beta/admin/seed-pod keys without qualifying beta/experimental scope.
    if norm_ext in DOC_EXTENSIONS:
        prose_for_conflict = extract_prose(text, norm_ext)
        dec_match = _DECENTRALIZED_WORD_RE.search(prose_for_conflict)
        beta_key_match = _BETA_KEY_OR_SEED_RE.search(prose_for_conflict)
        has_beta_qual = bool(_BETA_SCOPE_QUALIFIER_RE.search(prose_for_conflict))
        if dec_match and beta_key_match and not has_beta_qual:
            # Find first line containing the decentralized/immutable claim
            hit_line = 0
            hit_excerpt = dec_match.group(0)
            for idx, ln in enumerate(lines, start=1):
                if _DECENTRALIZED_WORD_RE.search(ln) and not _is_negated_context(ln, 0, len(ln)):
                    hit_line = idx
                    hit_excerpt = _clip_excerpt(ln)
                    break
            if hit_line > 0:
                findings.append(
                    Finding(
                        rule_id="overclaim_decentralized_with_beta_keys",
                        category="overclaim",
                        severity="BLOCKER",
                        path=display_path,
                        line=hit_line,
                        excerpt=hit_excerpt,
                        message=(
                            f"Document claims '{dec_match.group(0)}' while also referencing "
                            f"operator/beta infrastructure ('{beta_key_match.group(0)}') "
                            "without qualifying experimental/unaudited beta scope."
                        ),
                        suggested_replacement=(
                            "Qualify clearly as an unaudited, small-scale experimental beta "
                            "network and explicitly list remaining operator/key dependencies."
                        ),
                    )
                )

    # 4. Missing non-investment / beta-scope / explicit non-claims on protocol & model cards (WARN)
    is_card = _is_protocol_or_model_card(display_path, norm_ext, text)
    if is_card:
        mentions_econ = bool(_ECONOMIC_OR_PROTOCOL_RE.search(text))
        mentions_net = bool(_NETWORK_OR_CONSENSUS_RE.search(text))
        has_non_inv = bool(_NON_INVESTMENT_DISCLOSURE_RE.search(text))
        has_beta_candor = bool(_BETA_SCOPE_CANDOR_RE.search(text))

        if mentions_econ and not has_non_inv:
            findings.append(
                Finding(
                    rule_id="missing_non_investment_disclosure",
                    category="disclosure",
                    severity="WARN",
                    path=display_path,
                    line=0,
                    excerpt="(document-level check)",
                    message=(
                        "Protocol/model card discusses coins, mining, bonding curves, or "
                        "exchange/market surfaces without an explicit non-investment & "
                        "experimental research software disclosure."
                    ),
                    suggested_replacement=(
                        "Add a crisp notice: '> **Research & Candor Notice:** Experimental, "
                        "unaudited open-source research software — not financial or investment "
                        "advice, and no promise of price, liquidity, or return.'"
                    ),
                )
            )

        if mentions_net and not has_beta_candor:
            findings.append(
                Finding(
                    rule_id="missing_beta_scope_candor",
                    category="disclosure",
                    severity="WARN",
                    path=display_path,
                    line=0,
                    excerpt="(document-level check)",
                    message=(
                        "Protocol/model card references live mainnet or consensus layers "
                        "without a Verification Scope / Beta Candor section distinguishing "
                        "machine-checked local receipts from unaudited small-scale beta networks."
                    ),
                    suggested_replacement=(
                        "Add a concise 'Verification Scope & Beta Candor' block distinguishing "
                        "(a) machine-checked local receipts, (b) small-scale unaudited beta "
                        "network status, and (c) explicit non-claims."
                    ),
                )
            )

        # Check explicit cryptographic non-claims on cards covering PoW/QWork or signed identities
        discusses_pow = bool(re.search(r"\b(?:qwork|proof[\s-]+of[\s-]+work)\b", text, re.IGNORECASE))
        discusses_graph = bool(re.search(r"\b(?:social\s+graph|bonded\s+identit|schnorr|bip[\s-]*340|slashing)\b", text, re.IGNORECASE))
        missing_non_claims: list[str] = []
        if discusses_pow and not _NON_CLAIMS_POW_RE.search(text):
            missing_non_claims.append(
                "a valid QWork hash proves the work-function output, not which GPU ran chat"
            )
        if discusses_graph and not _NON_CLAIMS_IDENTITY_RE.search(text):
            missing_non_claims.append(
                "valid signatures do not prove distinct human operators; public addresses do not prove real-world identity"
            )
        if missing_non_claims:
            findings.append(
                Finding(
                    rule_id="missing_explicit_non_claims",
                    category="disclosure",
                    severity="WARN",
                    path=display_path,
                    line=0,
                    excerpt="(document-level check)",
                    message=(
                        "Protocol/model card omits explicit cryptographic non-claims: "
                        + "; ".join(missing_non_claims)
                        + "."
                    ),
                    suggested_replacement=(
                        "Add an explicit Non-Claims bullet: 'Explicit non-claims: "
                        + "; ".join(missing_non_claims)
                        + ".'"
                    ),
                )
            )

    # 5. 10%-Ceiling Plain-English Jargon Density & Automated Glossary Suggester
    jargon = compute_jargon_metrics(text, norm_ext, ceiling_pct=jargon_ceiling_pct)
    if jargon.applicable and jargon.total_prose_words >= 40:
        top_terms = jargon.glossary_suggestions[:6]
        glossary_hint = "; ".join(f"{g.term} = {g.plain_english}" for g in top_terms)
        if jargon.exceeds_ceiling and not jargon.has_plain_english_section:
            findings.append(
                Finding(
                    rule_id="jargon_above_10pct_ceiling",
                    category="jargon",
                    severity="WARN",
                    path=display_path,
                    line=0,
                    excerpt=(
                        f"jargon_density={jargon.jargon_density_pct:.2f}% "
                        f"({jargon.jargon_word_hits}/{jargon.total_prose_words} prose words; "
                        f"ceiling={jargon.ceiling_pct:.1f}%)"
                    ),
                    message=(
                        f"Prose jargon density ({jargon.jargon_density_pct:.2f}%) exceeds "
                        f"the {jargon.ceiling_pct:.1f}% plain-English ceiling and lacks an "
                        "'In Plain English' summary or glossary."
                    ),
                    suggested_replacement=(
                        "Add a 2-sentence 'In Plain English' callout translating top terms: "
                        + (glossary_hint or "replace unexplained acronyms with 1-sentence plain-English definitions")
                        + "."
                    ),
                )
            )
        elif jargon.glossary_suggestions and not jargon.has_plain_english_section and is_card:
            findings.append(
                Finding(
                    rule_id="plain_english_glossary_recommended",
                    category="jargon",
                    severity="INFO",
                    path=display_path,
                    line=0,
                    excerpt=(
                        f"jargon_density={jargon.jargon_density_pct:.2f}% "
                        f"({jargon.unique_terms_matched} glossary terms matched)"
                    ),
                    message=(
                        "Card stays within the 10% jargon ceiling, but adding a short "
                        "plain-English glossary makes specialist terms accessible to general readers."
                    ),
                    suggested_replacement=f"Suggested glossary entries: {glossary_hint}.",
                )
            )

    blockers = sum(1 for f in findings if f.severity == "BLOCKER")
    warns = sum(1 for f in findings if f.severity == "WARN")
    infos = sum(1 for f in findings if f.severity == "INFO")

    if blockers > 0:
        status = "FAIL"
    elif warns > 0:
        status = "WARN"
    else:
        status = "PASS"

    return FileAuditResult(
        path=display_path,
        file_type=norm_ext,
        is_protocol_or_model_card=is_card,
        bytes_scanned=len(raw_bytes),
        sha256=digest,
        blocker_count=blockers,
        warn_count=warns,
        info_count=infos,
        status=status,
        jargon=jargon,
        findings=findings,
    )


def _is_binary_file(path: Path) -> bool:
    """Fast NUL-byte check so binary artifacts are never scanned as text."""
    try:
        with path.open("rb") as fh:
            chunk = fh.read(4096)
        return b"\x00" in chunk
    except OSError:
        return True


def _relative_display_path(path: Path, base_dir: Path | None) -> str:
    """Return a clean repo-relative POSIX path with zero workstation prefixes."""
    resolved = path.resolve()
    if base_dir is not None:
        try:
            return resolved.relative_to(base_dir.resolve()).as_posix()
        except ValueError:
            pass
    # Fallback: never emit home/user prefixes; use basename or last 2 segments
    parts = resolved.parts
    if len(parts) >= 2:
        return "/".join(parts[-2:])
    return resolved.name


def collect_target_files(targets: Sequence[Path]) -> list[Path]:
    """Collect sorted unique text files from target file/directory paths (read-only)."""
    collected: list[Path] = []
    seen: set[Path] = set()

    for target in targets:
        if not target.exists():
            raise FileNotFoundError(f"Scan target does not exist: {target}")
        if target.is_file():
            res = target.resolve()
            if res not in seen and not _is_binary_file(res):
                seen.add(res)
                collected.append(res)
            continue

        for root, dirs, files in os.walk(target):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            for fname in sorted(files):
                fpath = Path(root) / fname
                if fpath.suffix.lower() not in TEXT_EXTENSIONS:
                    continue
                res = fpath.resolve()
                if res in seen or _is_binary_file(res):
                    continue
                seen.add(res)
                collected.append(res)

    return collected


def render_bookended_virtual_cards(
    bookender_script: Path,
    card_specs: Sequence[tuple[str, str, Path]],
) -> list[tuple[str, str]]:
    """Read-only render of bookended HF cards via card-bookender/bookend_hf_cards.py.

    Args:
        bookender_script: Path to `bookend_hf_cards.py`.
        card_specs: Sequence of (repo_type, repo_id, readme_path).

    Returns:
        List of (virtual_display_path, rendered_markdown).
    """
    prev_dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("_candor_bookender_ro", str(bookender_script))
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Could not load bookender module from {bookender_script}")
        mod = importlib.util.module_from_spec(spec)
        # Register in sys.modules before exec_module for Python 3.14 dataclass resolution
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop("_candor_bookender_ro", None)
        sys.dont_write_bytecode = prev_dont_write

    rendered: list[tuple[str, str]] = []
    for repo_type, repo_id, card_path in card_specs:
        raw_md = card_path.read_text(encoding="utf-8", errors="replace")
        bookended = mod.apply_bookends(raw_md, repo_id=repo_id, repo_type=repo_type)
        vpath = f"virtual-bookend/{repo_type}/{repo_id}/README.md"
        rendered.append((vpath, bookended))
    return rendered


def audit_paths(
    targets: Sequence[Path],
    *,
    base_dir: Path | None = None,
    jargon_ceiling_pct: float = DEFAULT_JARGON_CEILING_PCT,
    virtual_cards: Sequence[tuple[str, str]] = (),
) -> AuditReport:
    """Audit all target files/directories plus optional in-memory rendered cards."""
    files = collect_target_files(targets)
    results: list[FileAuditResult] = []

    for fpath in files:
        disp = _relative_display_path(fpath, base_dir)
        text = fpath.read_text(encoding="utf-8", errors="replace")
        results.append(
            scan_text(
                text,
                display_path=disp,
                ext=fpath.suffix.lower(),
                jargon_ceiling_pct=jargon_ceiling_pct,
            )
        )

    for vpath, vtext in virtual_cards:
        results.append(
            scan_text(
                vtext,
                display_path=vpath,
                ext=".md",
                jargon_ceiling_pct=jargon_ceiling_pct,
            )
        )

    summary_by_category: dict[str, dict[str, int]] = {}
    total_blockers = 0
    total_warnings = 0
    total_infos = 0

    for res in results:
        total_blockers += res.blocker_count
        total_warnings += res.warn_count
        total_infos += res.info_count
        for f in res.findings:
            cat_bucket = summary_by_category.setdefault(
                f.category, {"BLOCKER": 0, "WARN": 0, "INFO": 0}
            )
            cat_bucket[f.severity] = cat_bucket.get(f.severity, 0) + 1

    if total_blockers > 0:
        verdict = "BLOCKED"
    elif total_warnings > 0:
        verdict = "PASS_WITH_WARNINGS"
    else:
        verdict = "PASS"

    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return AuditReport(
        schema_version=SCHEMA_VERSION,
        generated_utc=now_utc,
        jargon_ceiling_pct=jargon_ceiling_pct,
        files_scanned=len(files),
        virtual_cards_scanned=len(virtual_cards),
        total_blockers=total_blockers,
        total_warnings=total_warnings,
        total_infos=total_infos,
        verdict=verdict,
        summary_by_category=dict(sorted(summary_by_category.items())),
        files=results,
    )


# ---------------------------------------------------------------------------
# Markdown Report Generator (Actionable Line-by-Line Replacements + Glossary)
# ---------------------------------------------------------------------------


def render_markdown_report(report: AuditReport) -> str:
    """Render a crisp, actionable Markdown audit report with clean replacements."""
    lines: list[str] = [
        "# Radical-Candor, Plain-English (10% Ceiling) & Anti-Hype Audit Report",
        "",
        "> **In Plain English:** This automated gate checks public documentation, model cards, "
        "and scripts for token-hype or return promises, overstated crypto/decentralization claims, "
        "leaked secrets or workstation paths, missing experimental/non-investment notices, and "
        "specialist jargon density above a 10% ceiling.",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Gate Verdict | **`{report.verdict}`** |",
        f"| On-Disk Files Scanned (Read-Only) | `{report.files_scanned}` |",
        f"| Live Bookended Virtual Cards Audited | `{report.virtual_cards_scanned}` |",
        f"| Total `BLOCKER` Findings | **`{report.total_blockers}`** |",
        f"| Total `WARN` Findings | `{report.total_warnings}` |",
        f"| Total `INFO` Suggestions | `{report.total_infos}` |",
        f"| Plain-English Jargon Ceiling | `{report.jargon_ceiling_pct:.1f}%` |",
        f"| Generated (UTC) | `{report.generated_utc}` |",
        "",
        "### Findings by Category",
        "",
        "| Category | BLOCKER | WARN | INFO |",
        "|---|---:|---:|---:|",
    ]

    if report.summary_by_category:
        for cat, counts in report.summary_by_category.items():
            lines.append(
                f"| `{cat}` | `{counts.get('BLOCKER', 0)}` | "
                f"`{counts.get('WARN', 0)}` | `{counts.get('INFO', 0)}` |"
            )
    else:
        lines.append("| *(none)* | `0` | `0` | `0` |")

    # Section 1: BLOCKER findings (must fix before publish/republish)
    blockers: list[Finding] = [
        f for res in report.files for f in res.findings if f.severity == "BLOCKER"
    ]
    lines.extend(["", "## 1. BLOCKER Findings (Action Required Before Republish)", ""])
    if not blockers:
        lines.append("Zero `BLOCKER` findings detected across all audited files and virtual cards.")
    else:
        for idx, b in enumerate(blockers, start=1):
            loc = f"`{b.path}:{b.line}`" if b.line > 0 else f"`{b.path}`"
            lines.extend(
                [
                    f"### B{idx}. `{b.rule_id}` — {loc}",
                    f"- **Category:** `{b.category}` | **Severity:** `BLOCKER`",
                    f"- **Matched Line:** `{b.excerpt}`",
                    f"- **Why Flagged:** {b.message}",
                    f"- **Clean Replacement:** {b.suggested_replacement}",
                    "",
                ]
            )

    # Section 2: WARN findings (missing disclosures, beta candor, >10% jargon density)
    warns_by_file = [
        (res, [f for f in res.findings if f.severity == "WARN"])
        for res in report.files
        if any(f.severity == "WARN" for f in res.findings)
    ]
    lines.extend(["## 2. WARN Findings (Candor Disclosures & 10%-Ceiling Plain-English)", ""])
    if not warns_by_file:
        lines.append("Zero `WARN` findings detected.")
    else:
        lines.extend(
            [
                "| File / Card | Jargon Density | Warnings | Top Action |",
                "|---|---:|---|---|",
            ]
        )
        for res, wlist in warns_by_file:
            jstr = f"{res.jargon.jargon_density_pct:.2f}%" if res.jargon.applicable else "n/a"
            rules = ", ".join(f"`{w.rule_id}`" for w in wlist)
            first_fix = wlist[0].suggested_replacement.replace("|", "\\|")
            if len(first_fix) > 150:
                first_fix = first_fix[:147] + "..."
            lines.append(f"| `{res.path}` | `{jstr}` | {rules} | {first_fix} |")

    # Section 3: Jargon Density & Automated Plain-English Glossary Table
    doc_results = [r for r in report.files if r.jargon.applicable and r.jargon.total_prose_words >= 40]
    lines.extend(["", "## 3. 10%-Ceiling Plain-English Readability Scorecard", ""])
    if not doc_results:
        lines.append("No Markdown/HTML prose documents scanned.")
    else:
        lines.extend(
            [
                "| Document | Prose Words | Jargon Words | Density | >10% Ceiling? | Plain-English Block? | Top Glossary Terms |",
                "|---|---:|---:|---:|:---:|:---:|---|",
            ]
        )
        for r in sorted(doc_results, key=lambda x: -x.jargon.jargon_density_pct):
            top3 = ", ".join(f"`{g.term}` ({g.count})" for g in r.jargon.glossary_suggestions[:3]) or "-"
            lines.append(
                f"| `{r.path}` | {r.jargon.total_prose_words} | {r.jargon.jargon_word_hits} | "
                f"**{r.jargon.jargon_density_pct:.2f}%** | "
                f"{'YES' if r.jargon.exceeds_ceiling else 'no'} | "
                f"{'yes' if r.jargon.has_plain_english_section else 'no'} | {top3} |"
            )

    # Aggregate top glossary terms across the entire surface
    agg_glossary: dict[str, tuple[int, str]] = {}
    for r in doc_results:
        for g in r.jargon.glossary_suggestions:
            prev_cnt, desc = agg_glossary.get(g.term, (0, g.plain_english))
            agg_glossary[g.term] = (prev_cnt + g.count, desc)

    if agg_glossary:
        lines.extend(
            [
                "",
                "## 4. Drop-In Plain-English Glossary & Radical-Candor Notice",
                "",
                "Ready-to-paste notice for `card-bookender/bookend_hf_cards.py` (covers all 25 HF cards) "
                "and top-level `README.md`:",
                "",
                "```markdown",
                "> **In Plain English:** This open-weight AI checkpoint bundles verification math directly "
                "inside its weight files (a *weight-resident circuit*) alongside a *sparse MoE* model "
                "(an AI that activates only a small fraction of specialists per word) so users can verify "
                "hashes and proof-of-work math locally without trusting a remote API.",
                ">",
                "> **Research & Candor Notice:** Experimental, unaudited open-source research software on a "
                "small-scale beta network — **not financial or investment advice**, and no promise of price, "
                "liquidity, or return. **Explicit non-claims:** a valid QWork hash proves the work-function "
                "output, not which GPU ran chat; valid signatures do not prove distinct human operators; "
                "public addresses do not prove real-world identity.",
                "```",
                "",
                "### Automated Plain-English Glossary (Most Frequent Terms Detected)",
                "",
                "| Term | Mentions | 1-Sentence Plain-English Translation |",
                "|---|---:|---|",
            ]
        )
        for term, (cnt, desc) in sorted(agg_glossary.items(), key=lambda kv: (-kv[1][0], kv[0].lower()))[:15]:
            lines.append(f"| **{term}** | {cnt} | {desc} |")

    virtual_warns = [
        r for r in report.files
        if r.path.startswith("virtual-bookend/") and (r.blocker_count > 0 or r.warn_count > 0)
    ]
    if virtual_warns:
        lines.extend(
            [
                "",
                "## 5. Live Bookended Card Summary (Automated Template Polish)",
                "",
                f"Audited `{len(virtual_warns)}` live bookended card render(s). "
                "Because the shared top/bottom bookend template wraps every published Hugging Face card, "
                "adding the 2-line **In Plain English** + **Research & Candor Notice** block above directly "
                "into the shared card bookender template clears disclosure, non-claim, and 10%-ceiling "
                "warnings across the entire Hugging Face fleet in one idempotent republish.",
                "",
                "| Virtual Bookended Card | Blockers | Warnings | Jargon Density |",
                "|---|---:|---:|---:|",
            ]
        )
        for r in virtual_warns:
            lines.append(
                f"| `{r.path}` | `{r.blocker_count}` | `{r.warn_count}` | `{r.jargon.jargon_density_pct:.2f}%` |"
            )

    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------


def _parse_bookend_card_arg(spec: str) -> tuple[str, str, Path]:
    """Parse '[repo_type:]owner/repo=path/to/README.md'."""
    if "=" not in spec:
        raise ValueError(f"--bookend-card expects '[type:]owner/repo=PATH', got: {spec}")
    left, right = spec.split("=", 1)
    repo_type = "model"
    repo_id = left.strip()
    for prefix in ("model:", "dataset:", "space:"):
        if repo_id.lower().startswith(prefix):
            repo_type = prefix[:-1]
            repo_id = repo_id[len(prefix) :]
            break
    return repo_type, repo_id, Path(right.strip())


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Radical-Candor, Plain-English (10% Ceiling) & Anti-Hype Hygiene Gate "
            "(pure Python stdlib, read-only scanner)."
        )
    )
    p.add_argument(
        "targets",
        nargs="+",
        help="One or more files or directories to scan (read-only).",
    )
    p.add_argument(
        "--base-dir",
        default=None,
        help="Repository root used to emit clean repo-relative paths (zero workstation paths).",
    )
    p.add_argument(
        "--jargon-ceiling",
        type=float,
        default=DEFAULT_JARGON_CEILING_PCT,
        help="Plain-English jargon density ceiling in percent (default: 10.0).",
    )
    p.add_argument(
        "--bookender-script",
        default=None,
        help="Optional path to card-bookender/bookend_hf_cards.py for in-memory live card auditing.",
    )
    p.add_argument(
        "--bookend-card",
        action="append",
        default=[],
        help="Card to render via --bookender-script in memory: '[type:]owner/repo=path/to/README.md'.",
    )
    p.add_argument(
        "--json-out",
        default=None,
        help="Optional output path for machine-readable JSON audit report.",
    )
    p.add_argument(
        "--md-out",
        default=None,
        help="Optional output path for human-readable Markdown audit report.",
    )
    p.add_argument(
        "--fail-on",
        choices=("blocker", "warn", "none"),
        default="blocker",
        help="Exit with code 1 if findings at or above this level exist (default: blocker).",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    target_paths = [Path(t) for t in args.targets]
    base_dir = Path(args.base_dir) if args.base_dir else None

    virtual_cards: list[tuple[str, str]] = []
    if args.bookender_script and args.bookend_card:
        card_specs = [_parse_bookend_card_arg(s) for s in args.bookend_card]
        virtual_cards = render_bookended_virtual_cards(Path(args.bookender_script), card_specs)
    elif args.bookend_card and not args.bookender_script:
        print("ERROR: --bookend-card requires --bookender-script", file=sys.stderr)
        return 2

    try:
        report = audit_paths(
            target_paths,
            base_dir=base_dir,
            jargon_ceiling_pct=args.jargon_ceiling,
            virtual_cards=virtual_cards,
        )
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    json_payload = json.dumps(report.to_dict(), indent=2) + "\n"
    if args.json_out:
        out_p = Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json_payload, encoding="utf-8", newline="\n")

    if args.md_out:
        md_p = Path(args.md_out)
        md_p.parent.mkdir(parents=True, exist_ok=True)
        md_p.write_text(render_markdown_report(report), encoding="utf-8", newline="\n")

    summary = {
        "verdict": report.verdict,
        "files_scanned": report.files_scanned,
        "virtual_cards_scanned": report.virtual_cards_scanned,
        "total_blockers": report.total_blockers,
        "total_warnings": report.total_warnings,
        "total_infos": report.total_infos,
        "summary_by_category": report.summary_by_category,
    }
    print(json.dumps(summary, indent=2))

    if args.fail_on == "blocker" and report.total_blockers > 0:
        return 1
    if args.fail_on == "warn" and (report.total_blockers > 0 or report.total_warnings > 0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
