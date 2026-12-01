#!/usr/bin/env python3
"""10%-Ceiling Plain-English Auto-Translator & Technical Jargon Scorer.

Pure Python standard-library CLI and library for translating technical
AI/LLM, cryptography, and DeFi/consensus Markdown documentation into crisp
plain English, computing exact Flesch-Kincaid grade levels and jargon density,
identifying top untranslated jargon triggers, and emitting side-by-side
Technical <-> Plain-English Markdown or JSON reports.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys
from typing import Sequence


DEFAULT_JARGON_CEILING_PCT: float = 10.0

CATEGORY_LABELS: dict[str, str] = {
    "ai_llm": "AI / LLM Weights",
    "cryptography": "Cryptography",
    "defi_consensus": "DeFi / Consensus",
}


@dataclass(frozen=True)
class GlossaryEntry:
    """Single curated technical term with a 5-to-12-word plain-English mapping."""

    term: str
    category: str
    plain_english: str
    inline_plain: str
    aliases: tuple[str, ...] = ()
    case_sensitive_aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReadabilityMetrics:
    """Deterministic readability summary using the Flesch-Kincaid formula."""

    word_count: int
    sentence_count: int
    syllable_count: int
    avg_words_per_sentence: float
    avg_syllables_per_word: float
    flesch_kincaid_grade: float
    flesch_reading_ease: float


@dataclass(frozen=True)
class TermOccurrence:
    """Aggregated occurrences of a matched glossary term in a document."""

    term: str
    category: str
    plain_english: str
    count: int
    matched_forms: tuple[str, ...]


@dataclass(frozen=True)
class JargonTrigger:
    """Detected jargon term or out-of-glossary trigger with frequency metadata."""

    token: str
    count: int
    reason: str
    in_glossary: bool
    plain_english: str | None = None


@dataclass(frozen=True)
class SectionTranslation:
    """Side-by-side comparison for one logical section of a Markdown document."""

    heading: str
    original_text: str
    plain_english_text: str
    grade_before: float
    grade_after: float
    jargon_pct_before: float
    jargon_pct_after: float


@dataclass(frozen=True)
class DocumentReport:
    """Full readability, jargon-scoring, and plain-English translation report."""

    source_label: str
    ceiling_pct: float
    before_metrics: ReadabilityMetrics
    after_metrics: ReadabilityMetrics
    jargon_density_before_pct: float
    jargon_density_after_pct: float
    passes_ceiling_before: bool
    passes_ceiling_after: bool
    grade_reduction: float
    jargon_reduction_pct: float
    matched_terms: tuple[TermOccurrence, ...]
    top_source_triggers: tuple[JargonTrigger, ...]
    untranslated_triggers: tuple[JargonTrigger, ...]
    executive_summary: str
    sections: tuple[SectionTranslation, ...]
    plain_english_document: str


# Curated 94-term technical glossary spanning AI/LLM weights, cryptography,
# and DeFi/consensus. Every `plain_english` value is strictly 5 to 12 words.
GLOSSARY: tuple[GlossaryEntry, ...] = (
    # --- AI / LLM Weights (34 terms) ---
    GlossaryEntry(
        term="sparse MoE",
        category="ai_llm",
        plain_english="AI model activating only a few expert parts per word",
        inline_plain="smart expert model",
        aliases=(
            "Mixture of Experts",
            "Mixture-of-Experts",
            "routed experts",
            "routed expert",
            "shared expert",
            "MoE",
        ),
    ),
    GlossaryEntry(
        term="MXFP4",
        category="ai_llm",
        plain_english="Compact 4-bit block number format shrinking huge AI weight files",
        inline_plain="compact 4-bit math",
        aliases=("mxfp4", "microscaling FP4"),
    ),
    GlossaryEntry(
        term="MXFP8",
        category="ai_llm",
        plain_english="Compact 8-bit block number format balancing AI speed and accuracy",
        inline_plain="compact 8-bit math",
        aliases=("mxfp8", "microscaling FP8", "FP8 E4M3", "E8M0"),
    ),
    GlossaryEntry(
        term="speculative draft model",
        category="ai_llm",
        plain_english="Small fast helper AI that guesses words for bigger AI",
        inline_plain="fast helper model",
        aliases=(
            "speculative decoding",
            "speculative draft",
            "draft model",
            "DSpark",
            "num_speculative_tokens",
        ),
    ),
    GlossaryEntry(
        term="weight-resident circuit",
        category="ai_llm",
        plain_english="Exact math rules stored directly inside AI model weight files",
        inline_plain="built-in math circuit",
        aliases=(
            "weight-resident",
            "consensus circuits",
            "consensus circuit",
            "circuit shard",
            "weight-baked",
        ),
    ),
    GlossaryEntry(
        term="ablation proof",
        category="ai_llm",
        plain_english="Test removing specific model parts to prove they do work",
        inline_plain="part-removal test",
        aliases=(
            "stage ablations",
            "stage ablation",
            "weight ablation",
            "ablation test",
            "ablations",
            "ablation",
        ),
    ),
    GlossaryEntry(
        term="Jinja chat template",
        category="ai_llm",
        plain_english="Text layout script formatting messages and tool calls for AI",
        inline_plain="chat format script",
        aliases=(
            "chat_template.jinja",
            "chat template",
            "Jinja2",
            "ImmutableSandboxedEnvironment",
        ),
    ),
    GlossaryEntry(
        term="KV cache",
        category="ai_llm",
        plain_english="Short-term memory storing past conversation math so AI replies faster",
        inline_plain="chat memory",
        aliases=("key-value cache", "kv-cache"),
    ),
    GlossaryEntry(
        term="BF16",
        category="ai_llm",
        plain_english="Standard 16-bit AI number format keeping wide range and detail",
        inline_plain="full 16-bit math",
        aliases=("bfloat16", "brain float 16"),
    ),
    GlossaryEntry(
        term="INT16",
        category="ai_llm",
        plain_english="Exact whole-number format preventing rounding errors in math tables",
        inline_plain="exact 16-bit numbers",
        aliases=("16-bit integer", "I16"),
    ),
    GlossaryEntry(
        term="FP32",
        category="ai_llm",
        plain_english="Full 32-bit decimal number format used for exact math precision",
        inline_plain="full 32-bit math",
        aliases=("float32", "single precision", "F32"),
    ),
    GlossaryEntry(
        term="quantization",
        category="ai_llm",
        plain_english="Shrinking AI numbers to smaller sizes so models run faster",
        inline_plain="number shrinking",
        aliases=("post-training quantization", "quantized"),
    ),
    GlossaryEntry(
        term="unquantized",
        category="ai_llm",
        plain_english="Stored at full original number detail without lossy size shrinking",
        inline_plain="full-size",
        aliases=("unquantized weights", "full precision"),
    ),
    GlossaryEntry(
        term="safetensors",
        category="ai_llm",
        plain_english="Safe, fast file format storing AI weights without runnable code",
        inline_plain="safe weight file",
        aliases=("safetensors shard", "safetensors index", ".safetensors"),
    ),
    GlossaryEntry(
        term="GGUF",
        category="ai_llm",
        plain_english="Single-file AI model format built for fast local computer running",
        inline_plain="local model file",
        aliases=(".gguf", "gguf"),
    ),
    GlossaryEntry(
        term="tensor",
        category="ai_llm",
        plain_english="Multi-dimensional grid of numbers storing learned patterns inside an AI",
        inline_plain="number grid",
        aliases=(
            "predicate-step tensors",
            "predicate-step tensor",
            "sparse tensors",
            "sparse tensor",
            "tensors",
        ),
    ),
    GlossaryEntry(
        term="model shard",
        category="ai_llm",
        plain_english="One numbered slice of a large split AI weight file",
        inline_plain="weight slice",
        aliases=("sharded weights", "dual-index", "shards", "shard"),
    ),
    GlossaryEntry(
        term="context window",
        category="ai_llm",
        plain_english="Maximum amount of text an AI can read at once",
        inline_plain="reading limit",
        aliases=("context length", "1M context"),
    ),
    GlossaryEntry(
        term="autoregressive",
        category="ai_llm",
        plain_english="Generating text one word at a time from prior words",
        inline_plain="word-by-word",
        aliases=(
            "autoregressive text generation",
            "autoregressive generation",
            "autoregressive decoding",
        ),
    ),
    GlossaryEntry(
        term="causal language model",
        category="ai_llm",
        plain_english="AI predicting each next word using only earlier context text",
        inline_plain="next-word AI",
        aliases=("ErgoForCausalLM", "CausalLM", "decoder-only"),
    ),
    GlossaryEntry(
        term="active parameters",
        category="ai_llm",
        plain_english="Portion of AI model weights actually used on one word",
        inline_plain="active weights",
        aliases=("total parameters", "parameter count", "1.1T-parameter", "55B active"),
    ),
    GlossaryEntry(
        term="lookup table",
        category="ai_llm",
        plain_english="Pre-computed answer chart letting software find exact values instantly",
        inline_plain="answer chart",
        aliases=("baked lookup tables", "lookup tables", "LUTs", "LUT"),
    ),
    GlossaryEntry(
        term="tool calling",
        category="ai_llm",
        plain_english="AI asking external programs to run checks and fetch facts",
        inline_plain="tool use",
        aliases=("function calling", "tool_definitions", "tool-call", "multi-hop"),
    ),
    GlossaryEntry(
        term="mantissa",
        category="ai_llm",
        plain_english="Precision digits inside a decimal number that set exact detail",
        inline_plain="detail digits",
        aliases=("mantissa bits", "block-32 scales", "power-of-2 scale"),
    ),
    GlossaryEntry(
        term="vLLM",
        category="ai_llm",
        plain_english="High-speed open-source server engine for running large AI models efficiently",
        inline_plain="vLLM server",
        aliases=("vllm",),
    ),
    GlossaryEntry(
        term="SGLang",
        category="ai_llm",
        plain_english="Fast serving runtime built for structured prompts and AI tool loops",
        inline_plain="SGLang server",
        aliases=("sglang",),
    ),
    GlossaryEntry(
        term="Hugging Face Transformers",
        category="ai_llm",
        plain_english="Popular open-source Python library for loading and running AI models",
        inline_plain="Transformers library",
        aliases=(),
    ),
    GlossaryEntry(
        term="open-weight model",
        category="ai_llm",
        plain_english="AI model whose trained numbers are publicly shared for inspection",
        inline_plain="open-weight",
        aliases=("open-weights", "open-weight"),
    ),
    GlossaryEntry(
        term="attention head",
        category="ai_llm",
        plain_english="AI mechanism matching related words across long spans of text",
        inline_plain="word-linking unit",
        aliases=("grouped-query attention", "multi-head attention", "self-attention", "GQA"),
    ),
    GlossaryEntry(
        term="tokenizer",
        category="ai_llm",
        plain_english="Tool splitting raw text into numbered word pieces for AI",
        inline_plain="text splitter",
        aliases=("tokenization", "subword token", "BPE"),
    ),
    GlossaryEntry(
        term="LoRA",
        category="ai_llm",
        plain_english="Small add-on weight layer tuning an AI without full retraining",
        inline_plain="small tuning layer",
        aliases=("Low-Rank Adaptation", "adapter weights"),
    ),
    GlossaryEntry(
        term="inference throughput",
        category="ai_llm",
        plain_english="How many words per second an AI server can produce",
        inline_plain="reply speed",
        aliases=("tokens per second", "decode latency", "throughput", "prefill"),
    ),
    GlossaryEntry(
        term="dot product",
        category="ai_llm",
        plain_english="Multiply-and-add math step comparing two lists of model numbers",
        inline_plain="list math step",
        aliases=("matrix multiplication", "matmul", "GEMM"),
    ),
    GlossaryEntry(
        term="router gating",
        category="ai_llm",
        plain_english="Traffic cop picking which expert sub-networks handle each input word",
        inline_plain="expert picker",
        aliases=("expert routing", "top-k routing", "load balancing"),
    ),
    # --- Cryptography (30 terms) ---
    GlossaryEntry(
        term="SHA-256",
        category="cryptography",
        plain_english="One-way digital fingerprint turning any data into 64 hex characters",
        inline_plain="data stamp",
        aliases=("double_sha256", "SHA256", "sha256"),
    ),
    GlossaryEntry(
        term="QWork",
        category="cryptography",
        plain_english="Exact matrix math puzzle proving real compute work was done",
        inline_plain="work-proof math",
        aliases=("QWork/1", "qwork_eval", "qwork.bin", "qwork"),
    ),
    GlossaryEntry(
        term="BIP-340 Schnorr",
        category="cryptography",
        plain_english="Compact Bitcoin signature standard allowing fast batch checks and key combining",
        inline_plain="compact signature",
        aliases=("Schnorr signatures", "Schnorr signature", "BIP-340", "Schnorr"),
    ),
    GlossaryEntry(
        term="Bech32m",
        category="cryptography",
        plain_english="Modern wallet address format with strong built-in typo error checks",
        inline_plain="typo-safe address",
        aliases=("bech32m", "Bech32"),
    ),
    GlossaryEntry(
        term="Taproot",
        category="cryptography",
        plain_english="Bitcoin upgrade hiding complex spending rules inside normal-looking payments",
        inline_plain="private spend rule",
        aliases=("tapscript", "BIP-341", "P2TR"),
    ),
    GlossaryEntry(
        term="Merkle root",
        category="cryptography",
        plain_english="Single top fingerprint summarizing an entire tree of verified records",
        inline_plain="top tree stamp",
        aliases=("Merkle tree", "Merkle proof", "Merkle branch"),
    ),
    GlossaryEntry(
        term="Tor v3 .onion",
        category="cryptography",
        plain_english="Encrypted anonymous network address hiding both user and server locations",
        inline_plain="private onion link",
        aliases=("onion service", "hidden service", "Tor v3", ".onion"),
    ),
    GlossaryEntry(
        term="Base58Check",
        category="cryptography",
        plain_english="Classic Bitcoin address text format removing confusing look-alike letters",
        inline_plain="classic address format",
        aliases=("base58check", "Base58"),
    ),
    GlossaryEntry(
        term="CashAddr",
        category="cryptography",
        plain_english="Checksummed payment address format preventing accidental cross-network coin sends",
        inline_plain="safe cash address",
        aliases=("cashaddr",),
    ),
    GlossaryEntry(
        term="output descriptor",
        category="cryptography",
        plain_english="Human-readable recipe listing exact keys and scripts controlling wallet funds",
        inline_plain="wallet key recipe",
        aliases=("wallet descriptor", "descriptor"),
    ),
    GlossaryEntry(
        term="proof-of-work",
        category="cryptography",
        plain_english="Verifiable math puzzle proving real computing effort secured a block",
        inline_plain="work proof",
        aliases=("verify_pow", "hash puzzle"),
        case_sensitive_aliases=("PoW",),
    ),
    GlossaryEntry(
        term="cryptographic provenance",
        category="cryptography",
        plain_english="Tamper-evident hash receipt proving exactly where a file came from",
        inline_plain="file origin proof",
        aliases=("provenance receipts", "provenance receipt", "checksums", "checksum"),
    ),
    GlossaryEntry(
        term="golden vector",
        category="cryptography",
        plain_english="Known input-output test case proving math code gives exact answers",
        inline_plain="exact test case",
        aliases=(
            "golden vectors",
            "boundary vectors",
            "boundary vector",
            "test vectors",
            "test vector",
            "NIST vector",
        ),
    ),
    GlossaryEntry(
        term="bit-exact parity",
        category="cryptography",
        plain_english="Matching every single binary bit identically against the reference system",
        inline_plain="exact bit match",
        aliases=("consensus parity", "upstream parity", "bit-exact", "round-trip"),
    ),
    GlossaryEntry(
        term="public-key cryptography",
        category="cryptography",
        plain_english="Security system pairing a public address key with a secret key",
        inline_plain="two-key security",
        aliases=("asymmetric encryption", "public key", "keypair"),
    ),
    GlossaryEntry(
        term="private key",
        category="cryptography",
        plain_english="Secret master number proving ownership and authorizing signed actions",
        inline_plain="secret master key",
        aliases=("signing key", "secret key"),
    ),
    GlossaryEntry(
        term="elliptic curve",
        category="cryptography",
        plain_english="Compact mathematical curve powering fast digital signatures and key exchange",
        inline_plain="key-math curve",
        aliases=("secp256k1", "Ed25519", "ECDSA"),
    ),
    GlossaryEntry(
        term="zero-knowledge proof",
        category="cryptography",
        plain_english="Math proof confirming a statement is true without revealing secrets",
        inline_plain="secret-safe proof",
        aliases=("zk-SNARK", "zk-STARK", "ZK proof", "ZKP"),
    ),
    GlossaryEntry(
        term="hash collision",
        category="cryptography",
        plain_english="Rare flaw where two different inputs produce the same fingerprint",
        inline_plain="stamp clash",
        aliases=("collision resistance", "preimage resistance"),
    ),
    GlossaryEntry(
        term="HMAC",
        category="cryptography",
        plain_english="Keyed hash tag proving a message came from someone trusted",
        inline_plain="keyed stamp",
        aliases=("message authentication code",),
    ),
    GlossaryEntry(
        term="AEAD",
        category="cryptography",
        plain_english="Encryption mode keeping data both secret and protected against tampering",
        inline_plain="sealed encryption",
        aliases=("ChaCha20-Poly1305", "authenticated encryption", "AES-GCM"),
    ),
    GlossaryEntry(
        term="HD wallet",
        category="cryptography",
        plain_english="Wallet generating unlimited addresses from one backup recovery word phrase",
        inline_plain="tree-key wallet",
        aliases=("derivation path", "seed phrase", "BIP-32", "BIP-39"),
    ),
    GlossaryEntry(
        term="multisig",
        category="cryptography",
        plain_english="Shared vault requiring several separate key holders to approve spending",
        inline_plain="shared-key vault",
        aliases=("threshold signature", "multi-signature", "MuSig2"),
    ),
    GlossaryEntry(
        term="nonce",
        category="cryptography",
        plain_english="One-time random or counter number preventing replay and mining repeats",
        inline_plain="one-time number",
        aliases=("cryptographic nonce", "number used once"),
    ),
    GlossaryEntry(
        term="hash digest",
        category="cryptography",
        plain_english="Fixed-length output string created by running data through a hash",
        inline_plain="data stamp",
        aliases=("cryptographic hash", "hashlib"),
    ),
    GlossaryEntry(
        term="canonical encoding",
        category="cryptography",
        plain_english="One strict standard byte layout so identical data hashes identically",
        inline_plain="standard byte layout",
        aliases=("deterministic serialization", "canonical UTF-8", "DER encoding"),
    ),
    GlossaryEntry(
        term="key derivation",
        category="cryptography",
        plain_english="Process turning a password or seed into strong cryptographic keys",
        inline_plain="key stretching",
        aliases=("cryptographic salt", "PBKDF2", "Argon2", "HKDF"),
    ),
    GlossaryEntry(
        term="commit-reveal",
        category="cryptography",
        plain_english="Two-step protocol locking in a secret choice before unveiling it",
        inline_plain="lock-then-show step",
        aliases=("cryptographic commitment", "Pedersen commitment"),
    ),
    GlossaryEntry(
        term="sandboxed environment",
        category="cryptography",
        plain_english="Locked safety box restricting code from touching files or networks",
        inline_plain="locked safety box",
        aliases=("execution sandbox", "sandbox"),
    ),
    GlossaryEntry(
        term="verifiable random function",
        category="cryptography",
        plain_english="Unpredictable random number generator with built-in proof of fair creation",
        inline_plain="fair random proof",
        aliases=("VRF",),
    ),
    # --- DeFi / Consensus (30 terms) ---
    GlossaryEntry(
        term="bonding curve",
        category="defi_consensus",
        plain_english="Automatic math formula raising a token price as supply grows",
        inline_plain="auto price curve",
        aliases=("bonding-curve", "pricing curve"),
    ),
    GlossaryEntry(
        term="upgrade authority",
        category="defi_consensus",
        plain_english="Special admin key allowed to alter live smart contract code",
        inline_plain="code-change key",
        aliases=("program upgrade authority", "immutable program", "admin key"),
    ),
    GlossaryEntry(
        term="CLMM",
        category="defi_consensus",
        plain_english="Trading pool focusing deposited funds into narrow active price ranges",
        inline_plain="focused trade pool",
        aliases=("concentrated liquidity market maker", "concentrated liquidity"),
    ),
    GlossaryEntry(
        term="LVR",
        category="defi_consensus",
        plain_english="Hidden cost pool providers lose when market prices move faster",
        inline_plain="stale-price loss",
        aliases=("loss-versus-rebalancing", "loss versus rebalancing"),
    ),
    GlossaryEntry(
        term="TWAP",
        category="defi_consensus",
        plain_english="Average asset price across set time windows resisting sudden spikes",
        inline_plain="time-average price",
        aliases=("time-weighted average price", "TWAP oracle"),
    ),
    GlossaryEntry(
        term="Block-0 bundling",
        category="defi_consensus",
        plain_english="Coordinated insiders secretly buying huge token shares at launch block",
        inline_plain="launch-block scoop",
        aliases=("Block-0 bundle", "genesis sniping", "launch bundle", "block-0"),
    ),
    GlossaryEntry(
        term="Lean 4 formal proof",
        category="defi_consensus",
        plain_english="Machine-checked math proof verifying software rules have zero logical bugs",
        inline_plain="machine math proof",
        aliases=("formal verification", "theorem prover", "formal proof", "Lean 4"),
    ),
    GlossaryEntry(
        term="SlotReferenceFee",
        category="defi_consensus",
        plain_english="Baseline network fee benchmark set per block slot for pricing",
        inline_plain="slot base fee",
        aliases=("slot reference fee", "reference fee"),
    ),
    GlossaryEntry(
        term="AMM",
        category="defi_consensus",
        plain_english="Automated trading pool swapping tokens by formula without human brokers",
        inline_plain="auto trade pool",
        aliases=("automated market maker", "constant-product", "AMM/Hashfun"),
    ),
    GlossaryEntry(
        term="liquidity pool",
        category="defi_consensus",
        plain_english="Shared pot of paired tokens enabling instant decentralized swaps",
        inline_plain="shared trade pot",
        aliases=("liquidity provider", "pool reserves", "LP token"),
    ),
    GlossaryEntry(
        term="slippage",
        category="defi_consensus",
        plain_english="Difference between expected trade price and final executed fill price",
        inline_plain="price drift",
        aliases=("slippage tolerance", "price impact"),
    ),
    GlossaryEntry(
        term="impermanent loss",
        category="defi_consensus",
        plain_english="Value gap pool depositors face compared to simply holding tokens",
        inline_plain="pool hold gap",
        aliases=("divergence loss",),
    ),
    GlossaryEntry(
        term="MEV",
        category="defi_consensus",
        plain_english="Extra profit block builders capture by reordering or inserting trades",
        inline_plain="trade-order profit",
        aliases=("maximal extractable value", "sandwich attack", "front-running"),
    ),
    GlossaryEntry(
        term="mempool",
        category="defi_consensus",
        plain_english="Waiting room holding pending transactions before inclusion in a block",
        inline_plain="pending queue",
        aliases=("transaction pool", "txpool"),
    ),
    GlossaryEntry(
        term="genesis block",
        category="defi_consensus",
        plain_english="First founding block anchoring a blockchain history from block zero",
        inline_plain="first chain block",
        aliases=("chain genesis", "genesis"),
    ),
    GlossaryEntry(
        term="consensus rules",
        category="defi_consensus",
        plain_english="Shared network laws every node enforces to agree on state",
        inline_plain="shared network rules",
        aliases=("consensus params", "chain consensus", "fork choice"),
    ),
    GlossaryEntry(
        term="UTXO",
        category="defi_consensus",
        plain_english="Unspent digital coin chunk waiting to be spent in full",
        inline_plain="unspent coin chunk",
        aliases=("unspent transaction output", "UTXO set"),
    ),
    GlossaryEntry(
        term="ordinals inscription",
        category="defi_consensus",
        plain_english="Permanent data or artwork etched directly onto individual coin units",
        inline_plain="on-chain etch",
        aliases=("inscription", "ordinals", "ord_cli"),
    ),
    GlossaryEntry(
        term="gas fee",
        category="defi_consensus",
        plain_english="Small network toll paid to process and include a transaction",
        inline_plain="network fee",
        aliases=("transaction fee", "priority fee", "fee market"),
    ),
    GlossaryEntry(
        term="finality",
        category="defi_consensus",
        plain_english="Point where confirmed blockchain transactions can no longer be reversed",
        inline_plain="lock-in point",
        aliases=("deterministic finality", "probabilistic finality", "block confirmation"),
    ),
    GlossaryEntry(
        term="reorg",
        category="defi_consensus",
        plain_english="Temporary chain rollback replacing recent blocks with a heavier branch",
        inline_plain="chain rollback",
        aliases=("chain reorganization", "blockchain reorg"),
    ),
    GlossaryEntry(
        term="oracle",
        category="defi_consensus",
        plain_english="Trusted data feed delivering outside market prices to smart contracts",
        inline_plain="price feed",
        aliases=("price oracle", "on-chain oracle"),
    ),
    GlossaryEntry(
        term="flash loan",
        category="defi_consensus",
        plain_english="Uncollateralized instant loan borrowed and repaid inside one single transaction",
        inline_plain="one-step loan",
        aliases=("atomic arbitrage", "flash-loan"),
    ),
    GlossaryEntry(
        term="timelock",
        category="defi_consensus",
        plain_english="Rule freezing funds or code changes until a preset time",
        inline_plain="time freeze",
        aliases=("CheckLockTimeVerify", "time-lock", "CLTV"),
    ),
    GlossaryEntry(
        term="slashing",
        category="defi_consensus",
        plain_english="Automatic financial penalty burning validator stake for cheating or downtime",
        inline_plain="cheater fine",
        aliases=("equivocation penalty", "stake slashing"),
    ),
    GlossaryEntry(
        term="governance multisig",
        category="defi_consensus",
        plain_english="Group vote or shared key set controlling protocol rule changes",
        inline_plain="group vote control",
        aliases=("on-chain governance", "DAO governance", "quorum"),
    ),
    GlossaryEntry(
        term="order book",
        category="defi_consensus",
        plain_english="Live ranked list matching buyer bids against seller asking prices",
        inline_plain="bid-ask list",
        aliases=("market maker", "limit order", "CLOB"),
    ),
    GlossaryEntry(
        term="tokenomics",
        category="defi_consensus",
        plain_english="Economic design governing how tokens are created, shared, and spent",
        inline_plain="token supply rules",
        aliases=("emission schedule", "mint authority", "token supply"),
    ),
    GlossaryEntry(
        term="rug pull",
        category="defi_consensus",
        plain_english="Scam where project creators suddenly drain pool funds and vanish",
        inline_plain="fund-drain scam",
        aliases=("honeypot contract", "liquidity drain"),
    ),
    GlossaryEntry(
        term="approval-gated write",
        category="defi_consensus",
        plain_english="State-changing action paused until a human explicitly approves it",
        inline_plain="approval-checked edit",
        aliases=("human-in-the-loop", "approval-gated", "read-only action"),
    ),
)


# General dense Latinate / bureaucratic word replacements for plain-English prose.
PLAIN_WORD_SIMPLIFICATIONS: tuple[tuple[str, str], ...] = (
    ("character-for-character identically", "the exact same"),
    ("character-for-character", "exact"),
    ("byte-for-byte", "exact"),
    ("predicate-step", "step-by-step"),
    ("microscaling", "block-scaled"),
    ("interoperability", "cross-tool use"),
    ("reproducibility", "repeat checks"),
    ("reproducible", "repeatable"),
    ("specifications", "guides"),
    ("specification", "guide"),
    ("modifications", "changes"),
    ("modification", "change"),
    ("redistribution", "sharing"),
    ("documentation", "docs"),
    ("configuration", "setup"),
    ("implementation", "build"),
    ("authentication", "login check"),
    ("authorization", "access check"),
    ("serialization", "data layout"),
    ("verification", "check"),
    ("architecture", "design"),
    ("deterministic", "exact"),
    ("cryptographic", "secure"),
    ("distribution", "release"),
    ("transparency", "clarity"),
    ("computational", "math"),
    ("computation", "math work"),
    ("unmodified", "untouched"),
    ("parameters", "settings"),
    ("parameter", "setting"),
    ("regulatory", "legal"),
    ("commercial", "paid"),
    ("derivative", "custom"),
    ("mandatory", "required"),
    ("identically", "the same"),
    ("identical", "the same"),
    ("verbatim", "word for word"),
    ("dedicated", "separate"),
    ("preserves", "keeps"),
    ("preserve", "keep"),
    ("standalone", "single"),
    ("metadata", "extra info"),
    ("compliance", "rule fit"),
    ("acceptable", "allowed"),
    ("upstream", "base"),
    ("unified", "combined"),
    ("additive", "added"),
    ("canonical", "standard"),
    ("lossless", "exact"),
    ("boundary", "edge"),
    ("threshold", "limit"),
    ("distributes", "shares"),
    ("distribute", "share"),
    ("provides", "gives"),
    ("provide", "give"),
    ("requires", "needs"),
    ("require", "need"),
    ("approximately", "about"),
    ("simultaneously", "at once"),
    ("consequently", "so"),
    ("furthermore", "also"),
    ("subsequently", "then"),
    ("nevertheless", "still"),
    ("utilizing", "using"),
    ("utilizes", "uses"),
    ("utilize", "use"),
    ("facilitates", "helps"),
    ("facilitate", "help"),
    ("demonstrates", "shows"),
    ("demonstrate", "show"),
    ("sufficient", "enough"),
    ("components", "parts"),
    ("component", "part"),
    ("mechanisms", "methods"),
    ("mechanism", "method"),
    ("execution", "running"),
    ("protocol", "rule set"),
    ("directory", "folder"),
    ("repository", "code repo"),
    ("infrastructure", "core setup"),
    ("vulnerability", "weak spot"),
    ("immutability", "fixed state"),
    ("immutable", "locked"),
    ("decentralized", "shared-network"),
    ("collateralized", "asset-backed"),
    ("liquidation", "forced sale"),
    ("arbitrage", "price-gap trade"),
    ("rebalancing", "pool reset"),
    ("explicitly", "clearly"),
    ("explicit", "clear"),
    ("comply", "follow"),
    ("whereas", "while"),
    ("alongside", "with"),
    ("covering", "with"),
    ("including", "with"),
    ("natively", "built-in"),
    ("atomic", "single-step"),
    ("directive", "rule"),
    ("framing", "format"),
    ("exhibit", "section"),
    ("precision", "detail"),
    ("integer", "whole-number"),
    ("integers", "whole numbers"),
    ("matrices", "number grids"),
    ("matrix", "number grid"),
    ("schemas", "layouts"),
    ("schema", "layout"),
    ("catalog", "list"),
    ("indices", "lists"),
    ("indexes", "lists"),
    ("index", "list"),
    ("variant", "edition"),
    ("variants", "editions"),
    ("flagship", "main"),
    ("hardware", "chips"),
    ("summary", "overview"),
    ("privacy", "data safety"),
)


# Exact syllable counts for tricky English words and technical terms.
SYLLABLE_OVERRIDES: dict[str, int] = {
    "ablation": 3,
    "ablations": 3,
    "aead": 4,
    "ai": 2,
    "algorithm": 4,
    "algorithms": 4,
    "amm": 3,
    "api": 3,
    "area": 3,
    "autoregressive": 5,
    "bech32m": 4,
    "bf16": 4,
    "bpe": 3,
    "bundle": 2,
    "bundles": 2,
    "bundling": 2,
    "cache": 1,
    "cached": 1,
    "causal": 2,
    "clmm": 4,
    "clob": 1,
    "cpu": 3,
    "create": 2,
    "created": 3,
    "cryptographic": 4,
    "cryptography": 4,
    "curve": 1,
    "dao": 2,
    "data": 2,
    "deterministic": 5,
    "different": 3,
    "double": 2,
    "ecdsa": 5,
    "english": 2,
    "every": 2,
    "example": 3,
    "file": 1,
    "files": 1,
    "finality": 4,
    "fp32": 4,
    "fp8": 3,
    "gguf": 4,
    "gpu": 3,
    "gqa": 3,
    "guide": 1,
    "hash": 1,
    "hd": 2,
    "hmac": 2,
    "idea": 3,
    "int16": 3,
    "jinja": 2,
    "json": 2,
    "kv": 2,
    "llm": 3,
    "lora": 2,
    "lut": 1,
    "luts": 1,
    "lvr": 3,
    "merkle": 2,
    "mev": 3,
    "moe": 3,
    "multisig": 3,
    "mxfp4": 5,
    "mxfp8": 5,
    "nonce": 1,
    "onion": 2,
    "oracle": 3,
    "people": 2,
    "plain": 1,
    "pow": 3,
    "proof": 1,
    "quantization": 4,
    "qwork": 2,
    "queue": 1,
    "recipe": 3,
    "reorg": 2,
    "safe": 1,
    "safetensors": 3,
    "scale": 1,
    "scales": 1,
    "schnorr": 1,
    "sha": 3,
    "simple": 2,
    "single": 2,
    "specification": 5,
    "table": 2,
    "tables": 2,
    "taproot": 2,
    "tensor": 2,
    "tensors": 2,
    "tokenomics": 4,
    "twap": 1,
    "unquantized": 3,
    "utxo": 4,
    "value": 2,
    "values": 2,
    "verification": 5,
    "vllm": 4,
    "vrf": 3,
    "weight": 1,
    "weights": 1,
    "zkp": 3,
}


# Everyday non-jargon acronyms/short caps and common polysyllabic words ignored
# by the out-of-glossary jargon detector.
COMMON_SAFE_CAPS: frozenset[str] = frozenset(
    {
        "AI", "AM", "AN", "AND", "ANY", "ARE", "AS", "AT", "BUT", "BY", "CAN",
        "END", "EU", "FAIL", "FOR", "GB", "GET", "HAS", "HOW", "ID", "IF",
        "IN", "IS", "IT", "ITS", "KB", "LOW", "MAX", "MB", "MIN", "NEW", "NO",
        "NOT", "NOW", "OF", "OK", "ON", "ONE", "OR", "OUR", "OUT", "PASS",
        "PM", "RAW", "RO", "RUN", "SET", "TB", "THE", "TO", "TOP", "TWO",
        "UK", "US", "USE", "WAS", "WHO", "WHY", "YES", "YOU",
    }
)

COMMON_SAFE_WORDS: frozenset[str] = frozenset(
    {
        "acceptable", "accuracy", "activity", "actually", "addition",
        "agreement", "alternative", "application", "approximately",
        "automatically", "available", "capacity", "category", "collection",
        "commercial", "communication", "community", "comparison", "compliance",
        "connection", "consequently", "conversation", "delivery", "development",
        "different", "directly", "documentation", "education", "effectively",
        "environment", "especially", "evaluation", "everybody", "everyone",
        "everything", "experience", "explicitly", "following", "furthermore",
        "generally", "generation", "immediately", "important", "including",
        "independently", "individual", "industry", "information", "majority",
        "management", "material", "memory", "necessary", "nevertheless",
        "operations", "opportunity", "organization", "original", "originally",
        "particular", "performance", "personal", "physical", "possible",
        "powerful", "previous", "production", "properly", "protection",
        "quantity", "recently", "recovery", "regulatory", "relative",
        "reliable", "remember", "requirement", "responsibility", "security",
        "separate", "significantly", "simultaneously", "specifically",
        "standard", "statement", "strategy", "subsequently", "technology",
        "together", "traditionally", "transfer", "transparency", "understand",
        "unfortunately", "universe", "valuable", "whatever", "whenever",
        "wherever",
    }
)

TECHNICAL_SUFFIX_RE = re.compile(
    r"(?:ization|ology|ography|ometric|morphic|linear|scalar|crypto|cipher|"
    r"syntax|parser|kernel|daemon|socket|ledger|staking|mainnet|testnet|"
    r"sharding|pruning|bridging|halving|hashing|batching|caching|routing|"
    r"compiling|quantiz\w*|inference|embedding|hyperparameter|regularization|"
    r"backpropagation|parallelism|concurrency|determinism|asynchronous|"
    r"idempotent|homomorphic|postquantum|microscaling|unquantized|"
    r"autoregressive|interoperability|collateraliz\w*|decentraliz\w*|"
    r"deserializ\w*|canonicaliz\w*|immutability|permissionless|trustless|"
    r"composability|fungible|deflationary|inflationary)$",
    re.IGNORECASE,
)


def _build_master_glossary_matcher() -> tuple[
    re.Pattern[str],
    dict[str, GlossaryEntry],
    dict[str, GlossaryEntry],
]:
    """Compile a longest-first single-pass matcher for all glossary terms."""
    case_insensitive_map: dict[str, GlossaryEntry] = {}
    case_sensitive_map: dict[str, GlossaryEntry] = {}
    patterns: list[tuple[int, str]] = []

    for entry in GLOSSARY:
        ci_forms = (entry.term,) + entry.aliases
        for form in ci_forms:
            key = form.lower()
            if key not in case_insensitive_map:
                case_insensitive_map[key] = entry
                patterns.append((len(form), r"(?i:" + re.escape(form) + r")"))
        for form in entry.case_sensitive_aliases:
            if form not in case_sensitive_map:
                case_sensitive_map[form] = entry
                patterns.append((len(form), re.escape(form)))

    # Longest patterns first so multi-word phrases win over short aliases.
    patterns.sort(key=lambda item: (-item[0], item[1]))
    combined = r"(?<![A-Za-z0-9_])(?:" + "|".join(p for _, p in patterns) + r")(?![A-Za-z0-9_])"
    return re.compile(combined), case_insensitive_map, case_sensitive_map


_MASTER_GLOSSARY_RE, _CI_ENTRY_MAP, _CS_ENTRY_MAP = _build_master_glossary_matcher()

_SIMPLIFY_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    + "|".join(re.escape(src) for src, _ in sorted(PLAIN_WORD_SIMPLIFICATIONS, key=lambda x: -len(x[0])))
    + r")(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
_SIMPLIFY_MAP: dict[str, str] = {src.lower(): dst for src, dst in PLAIN_WORD_SIMPLIFICATIONS}

_FRONTMATTER_RE = re.compile(r"\A---\r?\n.*?\r?\n---\r?\n?", re.DOTALL)
_FENCED_CODE_RE = re.compile(r"```[^\n]*\n.*?\n```", re.DOTALL)
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
_RAW_URL_RE = re.compile(r"https?://\S+")
_HEX_HASH_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_CTRL_CALL_RE = re.compile(r"<ctrl\d+>\{[^}]*\}<ctrl\d+>")
_CTRL_TAG_CHAIN_RE = re.compile(r"(?:<ctrl\d+>(?:\s*(?:\.\.|/|,)\\?\s*)?)+")
_HTML_TAG_RE = re.compile(r"</?[A-Za-z][A-Za-z0-9_-]*[^>]*>")
_WORD_RE = re.compile(r"[A-Za-z0-9]+(?:[-'][A-Za-z0-9]+)*")
_TOKEN_SCAN_RE = re.compile(r"[A-Za-z0-9_]+(?:[.-][A-Za-z0-9_]+)*")


def get_glossary() -> tuple[GlossaryEntry, ...]:
    """Return the immutable curated technical glossary."""
    return GLOSSARY


def lookup_term(query: str) -> GlossaryEntry | None:
    """Look up a technical term or alias in the curated glossary."""
    cleaned = query.strip()
    if not cleaned:
        return None
    if cleaned in _CS_ENTRY_MAP:
        return _CS_ENTRY_MAP[cleaned]
    return _CI_ENTRY_MAP.get(cleaned.lower())


def sanitize_source_label(raw_label: str) -> str:
    """Sanitize any file path label so local drive/home paths never leak."""
    normalized = raw_label.strip().replace("\\", "/")
    if not normalized:
        return "document.md"
    if re.match(r"^[A-Za-z]:/", normalized) or normalized.startswith(("/Users/", "/home/", "/root/", "/tmp/")):
        return Path(normalized).name or "document.md"
    return normalized


def _count_part_syllables(part: str) -> int:
    """Count syllables in a single alphanumeric word fragment."""
    if not part:
        return 0
    lower = part.lower()
    if lower in SYLLABLE_OVERRIDES:
        return SYLLABLE_OVERRIDES[lower]

    letters_only = re.sub(r"[^a-zA-Z]", "", part)
    if not letters_only:
        return 1

    # Short consonant-only uppercase acronyms (e.g. "CLMM", "LVR", "BTC")
    if letters_only.isupper() and 2 <= len(letters_only) <= 6 and not re.search(r"[AEIOUY]", letters_only):
        return len(letters_only)

    word = letters_only.lower()
    if word in SYLLABLE_OVERRIDES:
        return SYLLABLE_OVERRIDES[word]
    if len(word) <= 3:
        return 1

    trimmed = word
    if trimmed.endswith("es") and not re.search(r"(?:ses|zes|ches|shes|xes|ges|ces)$", trimmed):
        trimmed = trimmed[:-2]
    elif trimmed.endswith("ed") and not re.search(r"(?:ted|ded)$", trimmed):
        trimmed = trimmed[:-2]
    elif trimmed.endswith("e") and not (len(trimmed) >= 3 and trimmed.endswith("le") and trimmed[-3] not in "aeiouy"):
        trimmed = trimmed[:-1]

    groups = re.findall(r"[aeiouy]+", trimmed)
    count = len(groups)

    for hiatus in ("ia", "io", "iu", "eo", "ua", "uo"):
        if hiatus in trimmed and not re.search(r"(?:tion|sion|cious|tious|gion)", trimmed):
            count += trimmed.count(hiatus)

    return max(1, count)


def count_syllables(word: str) -> int:
    """Return deterministic English syllable count for a word token."""
    cleaned = word.strip()
    if not cleaned:
        return 0
    lower = cleaned.lower()
    if lower in SYLLABLE_OVERRIDES:
        return SYLLABLE_OVERRIDES[lower]
    parts = [p for p in re.split(r"[-_/]+", cleaned) if p]
    if not parts:
        return 1
    return sum(_count_part_syllables(p) for p in parts)


def strip_markdown_to_prose(markdown: str) -> str:
    """Convert Markdown into clean, scorable prose without code/URL/hash noise."""
    text = _FRONTMATTER_RE.sub("", markdown)
    text = _FENCED_CODE_RE.sub("\n", text)
    text = _CTRL_CALL_RE.sub(" tool call ", text)
    text = _CTRL_TAG_CHAIN_RE.sub(" control tags ", text)
    text = _HTML_TAG_RE.sub(" ", text)

    lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            lines.append("")
            continue
        if re.match(r"^\|?[\s:-]+(?:\|[\s:-]+)+\|?$", line):
            continue

        heading_match = re.match(r"^#{1,6}\s+(.*)$", line)
        if heading_match:
            heading_text = heading_match.group(1).strip()
            if heading_text and heading_text[-1] not in ".!?":
                heading_text += "."
            lines.append(heading_text)
            continue

        if line.startswith("|") and line.endswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|") if c.strip()]
            if cells and all(len(c.split()) <= 2 for c in cells) and any(
                c.lower() in {"field", "value", "artifact", "variant", "precision", "role", "sha-256"}
                for c in cells
            ):
                continue
            if len(cells) >= 2:
                joined = f"{cells[0]}: {', '.join(cells[1:])}."
            elif cells:
                joined = cells[0] + ("." if cells[0][-1] not in ".!?" else "")
            else:
                continue
            lines.append(joined)
            continue

        bullet_match = re.match(r"^(?:[-*+]|\d+\.)\s+(.*)$", line)
        if bullet_match:
            item = bullet_match.group(1).strip()
            if item and item[-1] not in ".!?":
                item += "."
            lines.append(item)
            continue

        lines.append(line)

    prose = "\n".join(lines)
    prose = _MD_LINK_RE.sub(r"\1", prose)
    prose = _RAW_URL_RE.sub("", prose)
    prose = _HEX_HASH_RE.sub("hash-id", prose)
    prose = prose.replace("`", "")
    prose = re.sub(r"\*\*([^*]+)\*\*", r"\1", prose)
    prose = re.sub(r"__([^_]+)__", r"\1", prose)
    prose = re.sub(r"(?<!\w)\*([^*]+)\*(?!\w)", r"\1", prose)
    # Collapse repeated "control tags / control tags" chains.
    prose = re.sub(r"(?:\bcontrol tags\b(?:\s*[/.,]\s*|\s+))+", "control tags ", prose, flags=re.IGNORECASE)
    prose = re.sub(r"[ \t]+", " ", prose)
    prose = re.sub(r"\n{3,}", "\n\n", prose)
    return prose.strip()


def split_sentences(text: str) -> list[str]:
    """Deterministically split prose into non-empty sentences."""
    if not text.strip():
        return []
    protected = re.sub(r"(?<=\d)\.(?=\d)", "<DOT>", text)
    protected = re.sub(
        r"\b([A-Za-z0-9_-]+)\.(jinja|json|safetensors|gguf|bin|py|md|fyi|onion|com|org|io|v\d)\b",
        r"\1<DOT>\2",
        protected,
        flags=re.IGNORECASE,
    )
    protected = re.sub(
        r"\b(e\.g|i\.e|vs|Dr|Mr|Ms|Prof|Inc|Ltd|etc)\.",
        lambda m: m.group(1) + "<DOT>",
        protected,
    )

    raw_parts = re.split(r"(?:[.!?]+(?:\s+|$)|\n+)", protected)
    sentences: list[str] = []
    for part in raw_parts:
        restored = part.replace("<DOT>", ".").strip()
        if _WORD_RE.search(restored):
            sentences.append(restored)
    return sentences


def extract_words(text: str) -> list[str]:
    """Extract word tokens used for readability and jargon density scoring."""
    return _WORD_RE.findall(text)


def compute_readability(text: str) -> ReadabilityMetrics:
    """Compute exact Flesch-Kincaid Grade Level and Flesch Reading Ease."""
    prose = strip_markdown_to_prose(text)
    words = extract_words(prose)
    sentences = split_sentences(prose)

    word_count = len(words)
    sentence_count = len(sentences)
    if word_count == 0 or sentence_count == 0:
        return ReadabilityMetrics(
            word_count=0,
            sentence_count=0,
            syllable_count=0,
            avg_words_per_sentence=0.0,
            avg_syllables_per_word=0.0,
            flesch_kincaid_grade=0.0,
            flesch_reading_ease=100.0,
        )

    syllable_count = sum(count_syllables(w) for w in words)
    avg_wps = word_count / sentence_count
    avg_spw = syllable_count / word_count

    fk_grade = 0.39 * avg_wps + 11.8 * avg_spw - 15.59
    fre = 206.835 - 1.015 * avg_wps - 84.6 * avg_spw

    return ReadabilityMetrics(
        word_count=word_count,
        sentence_count=sentence_count,
        syllable_count=syllable_count,
        avg_words_per_sentence=round(avg_wps, 2),
        avg_syllables_per_word=round(avg_spw, 2),
        flesch_kincaid_grade=round(max(0.0, fk_grade), 2),
        flesch_reading_ease=round(max(0.0, min(100.0, fre)), 2),
    )


def _resolve_match_entry(matched_text: str) -> GlossaryEntry | None:
    if matched_text in _CS_ENTRY_MAP:
        return _CS_ENTRY_MAP[matched_text]
    return _CI_ENTRY_MAP.get(matched_text.lower())


def detect_glossary_matches(text: str) -> tuple[list[TermOccurrence], int, list[tuple[int, int]]]:
    """Find all non-overlapping glossary matches in prose text."""
    counts: dict[str, int] = {}
    entries: dict[str, GlossaryEntry] = {}
    forms: dict[str, set[str]] = {}
    spans: list[tuple[int, int]] = []
    matched_words = 0

    for match in _MASTER_GLOSSARY_RE.finditer(text):
        surface = match.group(0)
        entry = _resolve_match_entry(surface)
        if entry is None:
            continue
        spans.append(match.span())
        matched_words += max(1, len(extract_words(surface)))
        counts[entry.term] = counts.get(entry.term, 0) + 1
        entries[entry.term] = entry
        forms.setdefault(entry.term, set()).add(surface)

    occurrences = [
        TermOccurrence(
            term=term,
            category=entries[term].category,
            plain_english=entries[term].plain_english,
            count=count,
            matched_forms=tuple(sorted(forms[term])),
        )
        for term, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0].lower()))
    ]
    return occurrences, matched_words, spans


def _span_overlaps(start: int, end: int, covered: list[tuple[int, int]]) -> bool:
    for c_start, c_end in covered:
        if start < c_end and end > c_start:
            return True
    return False


def _classify_unmapped_token(token: str) -> str | None:
    """Classify whether an uncovered token is a technical jargon trigger."""
    if len(token) <= 1 or token.isdigit():
        return None
    lower = token.lower()
    if lower in COMMON_SAFE_WORDS or lower in {"hash-id"}:
        return None

    if "_" in token and re.search(r"[A-Za-z]", token):
        return "Code identifier"
    if "." in token and re.search(r"[A-Za-z]\.[A-Za-z]", token) and not re.match(r"^\d+\.\d+$", token):
        return "Technical filename or namespace"

    if re.search(r"[a-z][A-Z]", token):
        return "Technical identifier"

    if re.match(r"^[A-Z][A-Z0-9-]{1,10}$", token) and token not in COMMON_SAFE_CAPS:
        upper_count = sum(1 for ch in token if ch.isupper())
        digit_count = sum(1 for ch in token if ch.isdigit())
        if upper_count >= 2 or (upper_count >= 1 and digit_count >= 2):
            return "Technical acronym"

    if re.match(r"^[A-Za-z-]+$", token) and count_syllables(token) >= 4 and TECHNICAL_SUFFIX_RE.search(token):
        return "Dense technical term"

    return None


def detect_unmapped_jargon(
    prose: str,
    covered_spans: Sequence[tuple[int, int]] = (),
) -> tuple[list[JargonTrigger], int]:
    """Identify out-of-glossary technical jargon triggers in prose."""
    covered_list = list(covered_spans)
    counts: dict[str, int] = {}
    reasons: dict[str, str] = {}
    display_token: dict[str, str] = {}
    unmapped_words = 0

    for match in _TOKEN_SCAN_RE.finditer(prose):
        start, end = match.span()
        if _span_overlaps(start, end, covered_list):
            continue
        token = match.group(0)
        reason = _classify_unmapped_token(token)
        if reason is None:
            continue
        key = token.lower()
        counts[key] = counts.get(key, 0) + 1
        reasons[key] = reason
        display_token.setdefault(key, token)
        unmapped_words += max(1, len(extract_words(token)))

    triggers = [
        JargonTrigger(
            token=display_token[key],
            count=count,
            reason=reasons[key],
            in_glossary=False,
            plain_english=None,
        )
        for key, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    return triggers, unmapped_words


def score_jargon_density(
    text: str,
) -> tuple[float, list[TermOccurrence], list[JargonTrigger]]:
    """Compute jargon density % along with matched terms and unmapped triggers."""
    prose = strip_markdown_to_prose(text)
    total_words = len(extract_words(prose))
    if total_words == 0:
        return 0.0, [], []

    matched_terms, matched_words, spans = detect_glossary_matches(prose)
    unmapped_triggers, unmapped_words = detect_unmapped_jargon(prose, spans)

    jargon_words = min(total_words, matched_words + unmapped_words)
    density_pct = round((jargon_words / total_words) * 100.0, 2)
    return density_pct, matched_terms, unmapped_triggers


def _preserve_case(original: str, replacement: str) -> str:
    if original and original[0].isupper() and not original.isupper():
        return replacement[0].upper() + replacement[1:]
    return replacement


_PLURALIZABLE_SURFACES: frozenset[str] = frozenset(
    {
        "tensors",
        "sparse tensors",
        "predicate-step tensors",
        "shards",
        "luts",
        "lookup tables",
        "baked lookup tables",
        "ablations",
        "stage ablations",
        "consensus circuits",
        "golden vectors",
        "boundary vectors",
        "test vectors",
        "provenance receipts",
        "checksums",
        "schnorr signatures",
        "routed experts",
    }
)


def _maybe_pluralize(surface: str, replacement: str) -> str:
    """Match English plural form for known plural technical nouns."""
    if surface.lower() in _PLURALIZABLE_SURFACES and not replacement.endswith("s"):
        if replacement.endswith(("ch", "sh", "x", "z")):
            return replacement + "es"
        return replacement + "s"
    return replacement


def _simplify_long_sentence(sentence: str) -> list[str]:
    """Break overly long technical sentences into crisp plain-English sentences."""
    cleaned = re.sub(r"\s+", " ", sentence).strip()
    if not cleaned:
        return []

    # Protect decimals before splitting on periods.
    cleaned = re.sub(r"(?<=\d)\.(?=\d)", "<DEC>", cleaned)

    parts = re.split(r"\s+(?:—|--)\s+|;\s+", cleaned)
    refined: list[str] = []
    for part in parts:
        def _split_paren(match: re.Match[str]) -> str:
            inner = match.group(1).strip()
            if len(inner.split()) >= 5:
                return f". {inner}. "
            return f"({inner})"

        expanded = re.sub(r"\(([^()]{15,})\)", _split_paren, part)
        for sub in re.split(r"\.\s+", expanded):
            sub = sub.strip(" ,;:")
            if not sub:
                continue
            words = sub.split()
            if len(words) > 18:
                chunks = re.split(
                    r",\s+(?:and|plus|while|which|or|but)\s+|\s+plus\s+",
                    sub,
                    flags=re.IGNORECASE,
                )
                for chunk in chunks:
                    chunk = chunk.strip(" ,;:")
                    if chunk:
                        refined.append(chunk)
            else:
                refined.append(sub)

    result: list[str] = []
    for item in refined:
        item = item.replace("<DEC>", ".")
        item = re.sub(r"\s+", " ", item).strip()
        item = re.sub(r"^(?:and|plus)\s+", "", item, flags=re.IGNORECASE)
        if not item:
            continue
        item = item[0].upper() + item[1:] if item[0].islower() else item
        if item[-1] not in ".!?":
            item += "."
        result.append(item)
    return result


def translate_to_plain_english(text: str) -> str:
    """Translate technical Markdown or prose into crisp plain English."""
    prose = strip_markdown_to_prose(text)
    if not prose:
        return ""

    translated = prose

    # 1. Simplify technical filenames and wildcard tool patterns first.
    translated = re.sub(
        r"\b[A-Za-z0-9_.-]+\.safetensors\.index\.json\b",
        "weight index file",
        translated,
        flags=re.IGNORECASE,
    )
    translated = re.sub(
        r"\b[A-Za-z0-9_.-]+\.safetensors\b",
        "safe weight file",
        translated,
        flags=re.IGNORECASE,
    )
    translated = re.sub(
        r"\b[A-Za-z0-9_.-]+\.jinja\b",
        "chat format script",
        translated,
        flags=re.IGNORECASE,
    )
    translated = re.sub(
        r"\b[A-Za-z0-9_.-]+\.gguf\b",
        "local model file",
        translated,
        flags=re.IGNORECASE,
    )
    translated = re.sub(
        r"\b[A-Za-z0-9_.-]+\.bin\b",
        "work-proof data file",
        translated,
        flags=re.IGNORECASE,
    )
    translated = re.sub(
        r"\b[A-Za-z0-9_.-]+\.json\b",
        "settings file",
        translated,
        flags=re.IGNORECASE,
    )
    translated = re.sub(
        r"\b[A-Za-z0-9_.-]+\.py\b",
        "helper script",
        translated,
        flags=re.IGNORECASE,
    )
    translated = re.sub(
        r"\bLICENSE\.md\b",
        "license file",
        translated,
        flags=re.IGNORECASE,
    )
    translated = re.sub(
        r"\b[A-Za-z0-9_.-]+\.md\b",
        "guide file",
        translated,
        flags=re.IGNORECASE,
    )
    # Wildcard tool families like chain_*, wallet_*, aichat_{...}_write
    translated = re.sub(r"\b([A-Za-z0-9]+)_\*", r"\1 tools", translated)
    translated = re.sub(r"\b([A-Za-z0-9]+)_\{[^}]+\}_([A-Za-z0-9]+)\b", r"\1 \2 tools", translated)

    # 2. Replace glossary matches with concise low-syllable inline plain English.
    def _replace_glossary(match: re.Match[str]) -> str:
        surface = match.group(0)
        entry = _resolve_match_entry(surface)
        if entry is None:
            return surface
        repl = _maybe_pluralize(surface, entry.inline_plain)
        return _preserve_case(surface, repl)

    translated = _MASTER_GLOSSARY_RE.sub(_replace_glossary, translated)

    # 3. Clean up remaining code identifiers, dotted namespaces (not decimals!), and dtype codes.
    translated = re.sub(r"\b([A-Za-z0-9]+_[A-Za-z0-9_]+)\b", lambda m: m.group(1).replace("_", " "), translated)
    translated = re.sub(r"(?<![0-9])([A-Za-z][A-Za-z0-9_-]*)\.([A-Za-z][A-Za-z0-9_.*]*)", r"\1 \2", translated)
    translated = translated.replace("hash-id", "verified stamp")
    translated = re.sub(r"\bKeyError\b", "missing-key error", translated)
    translated = re.sub(r"\bNumPy\b", "math library", translated)
    translated = re.sub(r"\bUTF-8\b", "standard text", translated)
    translated = re.sub(r"\bJSON\b", "data", translated)
    translated = re.sub(r"\bMiB\b", "MB", translated)
    translated = re.sub(r"\bF32/I32/I16/U64/U8\b", "exact number", translated)
    translated = re.sub(r"\bU64/I32/U8\b", "exact number", translated)
    translated = re.sub(r"\bF32/I32\b", "exact number", translated)
    translated = re.sub(r"\bI32\b", "exact 32-bit", translated)
    translated = re.sub(r"\bU64\b", "exact 64-bit", translated)
    translated = re.sub(r"\bU8\b", "exact 8-bit", translated)

    # 4. Replace dense academic/technical Latinate words with plain everyday words.
    translated = _SIMPLIFY_RE.sub(
        lambda m: _preserve_case(m.group(0), _SIMPLIFY_MAP[m.group(0).lower()]),
        translated,
    )

    # 5. Clean up repeated adjacent words or phrases caused by layered substitutions.
    translated = re.sub(r"\b(fast helper model)\s+\1\b", r"\1", translated, flags=re.IGNORECASE)
    translated = re.sub(r"\b(chat format script)\s+\1\b", r"\1", translated, flags=re.IGNORECASE)
    translated = re.sub(r"\b(exact bit match)\s+\1\b", r"\1", translated, flags=re.IGNORECASE)
    translated = re.sub(r"\b([A-Za-z]+)\s+\1\b", r"\1", translated, flags=re.IGNORECASE)
    translated = re.sub(r"\bexact the same\b", "the exact same", translated, flags=re.IGNORECASE)
    translated = re.sub(r"[ \t]+", " ", translated)

    # 6. Split long sentences into crisp short plain-English sentences.
    output_sentences: list[str] = []
    for sentence in split_sentences(translated):
        output_sentences.extend(_simplify_long_sentence(sentence))

    final_text = " ".join(output_sentences)
    final_text = re.sub(r"\b([A-Za-z]+)\s+\1\b", r"\1", final_text, flags=re.IGNORECASE)
    return re.sub(r"[ \t]+", " ", final_text).strip()


def _split_markdown_sections(markdown: str) -> list[tuple[str, str]]:
    """Split a Markdown document into `(heading, body)` sections."""
    stripped = _FRONTMATTER_RE.sub("", markdown).strip()
    if not stripped:
        return []

    sections: list[tuple[str, list[str]]] = []
    current_heading = "Overview"
    current_lines: list[str] = []

    for line in stripped.splitlines():
        match = re.match(r"^(#{1,3})\s+(.*)$", line.strip())
        if match:
            if current_lines and any(l.strip() for l in current_lines):
                sections.append((current_heading, current_lines))
            current_heading = _MD_LINK_RE.sub(r"\1", match.group(2)).replace("`", "").replace("**", "").strip()
            current_lines = []
        else:
            current_lines.append(line)

    if current_lines and any(l.strip() for l in current_lines):
        sections.append((current_heading, current_lines))

    return [(heading, "\n".join(lines).strip()) for heading, lines in sections if "\n".join(lines).strip()]


def generate_executive_summary(
    source_label: str,
    matched_terms: Sequence[TermOccurrence],
    before: ReadabilityMetrics,
    after: ReadabilityMetrics,
    jargon_before: float,
    jargon_after: float,
    ceiling_pct: float = DEFAULT_JARGON_CEILING_PCT,
) -> str:
    """Create a crisp plain-English executive summary of the document analysis."""
    domains_present = sorted({CATEGORY_LABELS.get(m.category, m.category) for m in matched_terms})
    domain_phrase = ", ".join(domains_present) if domains_present else "general technical topics"
    top_names = [m.term for m in matched_terms[:5]]
    top_phrase = ", ".join(top_names) if top_names else "no specialized glossary terms"

    ceiling_before_word = "within" if jargon_before <= ceiling_pct else "above"
    ceiling_after_word = "meets" if jargon_after <= ceiling_pct else "still exceeds"

    lines = [
        f"This plain-English review translates **{source_label}** from dense specialist language into clear everyday terms.",
        f"The source text covers {domain_phrase}, with heavy use of {top_phrase}.",
        (
            f"Before translation, the document reads at **Grade {before.flesch_kincaid_grade:.2f}** "
            f"with **{jargon_before:.2f}%** jargon density ({ceiling_before_word} the {ceiling_pct:.1f}% ceiling)."
        ),
        (
            f"After plain-English translation, reading difficulty drops to **Grade {after.flesch_kincaid_grade:.2f}** "
            f"and jargon density falls to **{jargon_after:.2f}%**, which **{ceiling_after_word}** the {ceiling_pct:.1f}% plain-English ceiling."
        ),
    ]
    return " ".join(lines)


def analyze_document(
    markdown: str,
    source_label: str = "document.md",
    ceiling_pct: float = DEFAULT_JARGON_CEILING_PCT,
) -> DocumentReport:
    """Analyze a Markdown document and produce a complete translation report."""
    safe_label = sanitize_source_label(source_label)
    before_metrics = compute_readability(markdown)
    jargon_before, matched_terms, source_unmapped = score_jargon_density(markdown)

    plain_doc = translate_to_plain_english(markdown)
    after_metrics = compute_readability(plain_doc)
    jargon_after, _, remaining_unmapped = score_jargon_density(plain_doc)

    combined_source_triggers: list[JargonTrigger] = [
        JargonTrigger(
            token=m.term,
            count=m.count,
            reason=CATEGORY_LABELS.get(m.category, m.category),
            in_glossary=True,
            plain_english=m.plain_english,
        )
        for m in matched_terms
    ] + list(source_unmapped)
    combined_source_triggers.sort(key=lambda t: (-t.count, t.token.lower()))

    section_translations: list[SectionTranslation] = []
    for heading, body in _split_markdown_sections(markdown):
        orig_prose = strip_markdown_to_prose(body)
        if not orig_prose:
            continue
        plain_body = translate_to_plain_english(body)
        sec_before = compute_readability(orig_prose)
        sec_after = compute_readability(plain_body)
        sec_j_before, _, _ = score_jargon_density(orig_prose)
        sec_j_after, _, _ = score_jargon_density(plain_body)
        section_translations.append(
            SectionTranslation(
                heading=heading,
                original_text=orig_prose,
                plain_english_text=plain_body,
                grade_before=sec_before.flesch_kincaid_grade,
                grade_after=sec_after.flesch_kincaid_grade,
                jargon_pct_before=sec_j_before,
                jargon_pct_after=sec_j_after,
            )
        )

    exec_summary = generate_executive_summary(
        source_label=safe_label,
        matched_terms=matched_terms,
        before=before_metrics,
        after=after_metrics,
        jargon_before=jargon_before,
        jargon_after=jargon_after,
        ceiling_pct=ceiling_pct,
    )

    return DocumentReport(
        source_label=safe_label,
        ceiling_pct=ceiling_pct,
        before_metrics=before_metrics,
        after_metrics=after_metrics,
        jargon_density_before_pct=jargon_before,
        jargon_density_after_pct=jargon_after,
        passes_ceiling_before=jargon_before <= ceiling_pct,
        passes_ceiling_after=jargon_after <= ceiling_pct,
        grade_reduction=round(before_metrics.flesch_kincaid_grade - after_metrics.flesch_kincaid_grade, 2),
        jargon_reduction_pct=round(jargon_before - jargon_after, 2),
        matched_terms=tuple(matched_terms),
        top_source_triggers=tuple(combined_source_triggers[:15]),
        untranslated_triggers=tuple(remaining_unmapped[:15]),
        executive_summary=exec_summary,
        sections=tuple(section_translations),
        plain_english_document=plain_doc,
    )


def _md_cell(text: str, max_len: int = 260) -> str:
    cleaned = re.sub(r"\s+", " ", text).strip().replace("|", "\\|")
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def render_glossary_markdown() -> str:
    """Render the full curated glossary as a Markdown table."""
    lines = [
        f"# Technical-to-Plain-English Curated Glossary ({len(GLOSSARY)} Terms)",
        "",
        "| # | Technical Term | Domain | Plain-English Translation (5-12 Words) |",
        "|---:|---|---|---|",
    ]
    for idx, entry in enumerate(GLOSSARY, start=1):
        domain = CATEGORY_LABELS.get(entry.category, entry.category)
        lines.append(f"| {idx} | `{_md_cell(entry.term, 60)}` | {domain} | {_md_cell(entry.plain_english, 120)} |")
    return "\n".join(lines) + "\n"


def render_markdown_report(report: DocumentReport) -> str:
    """Render a full Markdown report with side-by-side translation tables."""
    status_before = (
        f"PASS (<= {report.ceiling_pct:.1f}%)"
        if report.passes_ceiling_before
        else f"EXCEEDS {report.ceiling_pct:.1f}% CEILING"
    )
    status_after = (
        f"PASS (<= {report.ceiling_pct:.1f}%)"
        if report.passes_ceiling_after
        else f"EXCEEDS {report.ceiling_pct:.1f}% CEILING"
    )

    lines: list[str] = [
        f"# Plain-English Translation Report: `{report.source_label}`",
        "",
        "## Plain-English Executive Summary",
        "",
        report.executive_summary,
        "",
        "## Readability & 10%-Ceiling Jargon Scorecard",
        "",
        "| Metric | Technical Original | Plain-English Translation | Change |",
        "|---|---:|---:|---:|",
        f"| Flesch-Kincaid Grade Level | {report.before_metrics.flesch_kincaid_grade:.2f} | {report.after_metrics.flesch_kincaid_grade:.2f} | -{report.grade_reduction:.2f} grades |",
        f"| Flesch Reading Ease | {report.before_metrics.flesch_reading_ease:.2f} | {report.after_metrics.flesch_reading_ease:.2f} | +{report.after_metrics.flesch_reading_ease - report.before_metrics.flesch_reading_ease:.2f} |",
        f"| Jargon Density (%) | {report.jargon_density_before_pct:.2f}% | {report.jargon_density_after_pct:.2f}% | -{report.jargon_reduction_pct:.2f} pp |",
        f"| {report.ceiling_pct:.1f}% Jargon Ceiling Status | {status_before} | {status_after} | {'Improved' if (not report.passes_ceiling_before and report.passes_ceiling_after) else 'Checked'} |",
        f"| Word Count | {report.before_metrics.word_count} | {report.after_metrics.word_count} | {report.after_metrics.word_count - report.before_metrics.word_count:+d} |",
        f"| Sentence Count | {report.before_metrics.sentence_count} | {report.after_metrics.sentence_count} | {report.after_metrics.sentence_count - report.before_metrics.sentence_count:+d} |",
        f"| Avg Words / Sentence | {report.before_metrics.avg_words_per_sentence:.2f} | {report.after_metrics.avg_words_per_sentence:.2f} | {report.after_metrics.avg_words_per_sentence - report.before_metrics.avg_words_per_sentence:+.2f} |",
        f"| Avg Syllables / Word | {report.before_metrics.avg_syllables_per_word:.2f} | {report.after_metrics.avg_syllables_per_word:.2f} | {report.after_metrics.avg_syllables_per_word - report.before_metrics.avg_syllables_per_word:+.2f} |",
        "",
        "## Technical ↔ Plain-English Translation Table (Matched Glossary Terms)",
        "",
    ]

    if report.matched_terms:
        lines.extend(
            [
                "| Technical Term | Domain | Hits | Plain-English Translation |",
                "|---|---|---:|---|",
            ]
        )
        for item in report.matched_terms:
            domain = CATEGORY_LABELS.get(item.category, item.category)
            lines.append(
                f"| `{_md_cell(item.term, 50)}` | {domain} | {item.count} | {_md_cell(item.plain_english, 120)} |"
            )
    else:
        lines.append("_No curated glossary terms detected in this document._")

    lines.extend(
        [
            "",
            "## Side-by-Side Section Translation (Technical ↔ Plain English)",
            "",
        ]
    )

    if report.sections:
        lines.extend(
            [
                "| Section | Technical Original (Excerpt) | Plain-English Translation (Excerpt) | FK Grade |",
                "|---|---|---|---|",
            ]
        )
        for sec in report.sections:
            lines.append(
                f"| {_md_cell(sec.heading, 48)} | {_md_cell(sec.original_text, 220)} | {_md_cell(sec.plain_english_text, 220)} | {sec.grade_before:.1f} -> {sec.grade_after:.1f} |"
            )
    else:
        lines.append("_No body sections found._")

    lines.extend(
        [
            "",
            "## Top Untranslated Jargon Triggers",
            "",
            "### Top Source Jargon Triggers (Pre-Translation)",
            "",
        ]
    )

    if report.top_source_triggers:
        lines.extend(
            [
                "| Trigger | Hits | Category / Reason | Glossary Status | Plain-English Meaning |",
                "|---|---:|---|---|---|",
            ]
        )
        for trig in report.top_source_triggers[:12]:
            g_status = "Curated" if trig.in_glossary else "Unmapped"
            meaning = trig.plain_english if trig.plain_english else "_Add plain-English definition_"
            lines.append(
                f"| `{_md_cell(trig.token, 50)}` | {trig.count} | {_md_cell(trig.reason, 40)} | {g_status} | {_md_cell(meaning, 120)} |"
            )
    else:
        lines.append("_No jargon triggers detected in the source document._")

    lines.extend(
        [
            "",
            "### Remaining Out-of-Glossary Triggers (Post-Translation)",
            "",
        ]
    )

    if report.untranslated_triggers:
        lines.extend(
            [
                "| Remaining Trigger | Hits | Detection Reason |",
                "|---|---:|---|",
            ]
        )
        for trig in report.untranslated_triggers[:12]:
            lines.append(f"| `{_md_cell(trig.token, 50)}` | {trig.count} | {_md_cell(trig.reason, 40)} |")
    else:
        lines.append("_Zero untranslated technical triggers remain after translation._")

    lines.extend(
        [
            "",
            "## Plain-English Rewrite (Full Text)",
            "",
        ]
    )
    if report.sections:
        for sec in report.sections:
            lines.append(f"### {sec.heading}")
            lines.append("")
            lines.append(sec.plain_english_text)
            lines.append("")
    else:
        lines.append(report.plain_english_document or "_Empty document._")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_json_report(report: DocumentReport) -> str:
    """Serialize a DocumentReport as deterministic formatted JSON."""
    return json.dumps(asdict(report), indent=2, ensure_ascii=False) + "\n"


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="plain_english_explainer",
        description="10%-Ceiling Plain-English Auto-Translator & Technical Jargon Scorer (pure stdlib).",
    )
    parser.add_argument(
        "input",
        nargs="?",
        help="Path to input Markdown/text file, or '-' to read from stdin.",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Write rendered report to this file path instead of stdout.",
    )
    parser.add_argument(
        "--source-label",
        help="Display label for the source document (avoids embedding local filesystem paths).",
    )
    parser.add_argument(
        "--ceiling",
        type=float,
        default=DEFAULT_JARGON_CEILING_PCT,
        help="Target jargon density ceiling percentage (default: 10.0).",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument(
        "--glossary",
        action="store_true",
        help="Print the full curated technical glossary and exit.",
    )
    parser.add_argument(
        "--lookup",
        help="Look up a single technical term or alias and print its plain-English translation.",
    )
    parser.add_argument(
        "--score-only",
        action="store_true",
        help="Print a concise readability and jargon score summary.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point."""
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.glossary:
        if args.format == "json":
            output = json.dumps([asdict(e) for e in GLOSSARY], indent=2, ensure_ascii=False) + "\n"
        else:
            output = render_glossary_markdown()
        if args.output:
            Path(args.output).write_text(output, encoding="utf-8")
        else:
            sys.stdout.write(output)
        return 0

    if args.lookup:
        entry = lookup_term(args.lookup)
        if entry is None:
            sys.stderr.write(f"Term not found in curated glossary: {args.lookup}\n")
            return 1
        if args.format == "json":
            sys.stdout.write(json.dumps(asdict(entry), indent=2, ensure_ascii=False) + "\n")
        else:
            domain = CATEGORY_LABELS.get(entry.category, entry.category)
            sys.stdout.write(f"{entry.term} [{domain}]: {entry.plain_english}\n")
        return 0

    if not args.input:
        parser.error("Provide an input file path (or '-'), --glossary, or --lookup.")

    if args.input == "-":
        raw_text = sys.stdin.read()
        label = args.source_label or "stdin.md"
    else:
        in_path = Path(args.input)
        if not in_path.is_file():
            sys.stderr.write(f"Input file not found: {sanitize_source_label(args.input)}\n")
            return 2
        raw_text = in_path.read_text(encoding="utf-8")
        label = args.source_label or sanitize_source_label(args.input)

    report = analyze_document(raw_text, source_label=label, ceiling_pct=args.ceiling)

    if args.score_only:
        summary_lines = [
            f"Source: {report.source_label}",
            f"FK Grade: {report.before_metrics.flesch_kincaid_grade:.2f} -> {report.after_metrics.flesch_kincaid_grade:.2f} (delta -{report.grade_reduction:.2f})",
            f"Jargon Density: {report.jargon_density_before_pct:.2f}% -> {report.jargon_density_after_pct:.2f}% (ceiling {report.ceiling_pct:.1f}%)",
            f"Matched Glossary Terms: {len(report.matched_terms)}",
            f"Ceiling Status After Translation: {'PASS' if report.passes_ceiling_after else 'EXCEEDS'}",
        ]
        output = "\n".join(summary_lines) + "\n"
    elif args.format == "json":
        output = render_json_report(report)
    else:
        output = render_markdown_report(report)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
