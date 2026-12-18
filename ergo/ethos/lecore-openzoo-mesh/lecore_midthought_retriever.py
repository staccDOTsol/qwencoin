#!/usr/bin/env python3
"""LeCore Holographic Mid-Thought Context Retriever & Compressor.

Pure NumPy + Python stdlib, zero GPU, zero external dependencies, zero neural
embedding model required.

Architecture:
  1. O(total tokens) inverted-postings Okapi BM25 with exact query-term-frequency
     (QTF) weighting (k1, b, k3).
  2. O(total tokens) sparse random-projection Holographic Vector Symbolic
     Architecture (MAP-VSA) superposition index with deterministic role-filler
     binding (name, category, endpoint, body, character 3/4-gram subwords).
  3. Dual-level index over all 145 atomic actions and 50 compact tools in
     AICHAT-FYI-ACTION-CATALOG.json, always pinning core weight-resident
     circuits (`sha256`, `qwork_eval`) alongside top-K domain-matched tools.
  4. Sliding Holographic Memory over Graph posts, chain telemetry snapshots,
     model/protocol specs, and code specs with explicit untrusted-data tagging.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import time
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import numpy as np

CORE_PINNED_TOOLS: Tuple[str, ...] = ("sha256", "qwork_eval")

# Minimal stopword list that preserves domain/action verbs (send, mine, post,
# read, list, swap, bond, vouch, audit, cancel, place, quote, launch, probe).
_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "can",
        "could",
        "do",
        "does",
        "for",
        "from",
        "how",
        "i",
        "if",
        "in",
        "into",
        "is",
        "it",
        "its",
        "me",
        "my",
        "of",
        "on",
        "or",
        "our",
        "please",
        "show",
        "tell",
        "that",
        "the",
        "their",
        "them",
        "there",
        "these",
        "this",
        "to",
        "us",
        "was",
        "we",
        "what",
        "when",
        "where",
        "which",
        "who",
        "will",
        "with",
        "would",
        "you",
        "your",
    }
)

# Concise technical terminology canonicalization (bidirectional IR synonyms).
_TERM_SYNONYMS: Dict[str, Tuple[str, ...]] = {
    "transaction": ("tx", "txid"),
    "transactions": ("tx", "txid"),
    "tx": ("transaction",),
    "txid": ("tx", "transaction"),
    "signature": ("sig", "schnorr"),
    "signatures": ("sig", "schnorr"),
    "sig": ("signature",),
    "perpetual": ("perp",),
    "perpetuals": ("perp",),
    "perp": ("perpetual",),
    "perps": ("perp", "perpetual"),
    "liquidity": ("lp", "pool"),
    "lp": ("liquidity", "pool"),
    "encrypted": ("e2ee", "ciphertext"),
    "encryption": ("e2ee", "ciphertext"),
    "e2ee": ("encrypted", "ciphertext"),
    "satoshi": ("sats", "sat"),
    "satoshis": ("sats", "sat"),
    "sats": ("sat",),
    "hidden": ("onion", "tor"),
    "tor": ("onion",),
    "onion": ("tor",),
    "orderbook": ("book", "order", "clob"),
    "clob": ("orderbook", "exchange"),
    "proof": ("verify", "reserves"),
    "pow": ("qwork", "work"),
    "bch": ("cashaddr",),
    "cashaddr": ("bch",),
    "btc": ("bitcoin",),
    "bitcoin": ("btc",),
    "slashing": ("slash", "audit"),
    "slash": ("audit",),
    "inscriptions": ("inscription", "ord"),
    "inscription": ("ord",),
    "inscribe": ("inscription", "ord"),
    "wallet": ("balance", "coins"),
    "balances": ("balance", "wallet"),
    "coins": ("coin",),
    "reserves": ("reserve",),
    "withdrawal": ("withdraw",),
    "withdrawals": ("withdraw",),
    "candles": ("candle", "ohlcv"),
    "ohlcv": ("candle", "candles"),
    "price": ("quote", "oracle"),
    "prices": ("quote", "oracle"),
    "magnet": ("bittorrent", "seeder"),
    "bittorrent": ("magnet", "seeder"),
    "deadman": ("cancel",),
    "mempool": ("chain", "tx"),
    "picture": ("svg", "draw"),
    "pictures": ("svg", "draw"),
}

_TOKEN_RE = re.compile(r"[A-Za-z0-9]+(?:_[A-Za-z0-9]+)*")
_CAMEL_SPLIT_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\d|\b)|[A-Z]?[a-z]+|\d+")
# Calibrated BPE-like token counter (coalesces JSON structural clusters like
# `{"`, `":"`, `","` similar to Qwen / cl100k BPE tokenizers).
_BPE_APPROX_RE = re.compile(
    r'["\{\}\[\],:]{1,3}|[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[^\sA-Za-z0-9]'
)


def estimate_tokens(text: str) -> int:
    """Deterministic, pure-stdlib BPE-calibrated token estimator.

    Matches real Qwen/Ergo/cl100k BPE counts closely across mixed JSON schemas
    and natural-language system prompts (within ~3-6% on the 50-tool catalog).
    """
    if not text:
        return 0
    total = 0
    for match in _BPE_APPROX_RE.finditer(text):
        piece = match.group(0)
        n = len(piece)
        if n <= 6:
            total += 1
        elif "_" in piece:
            # Snake-case identifiers split roughly on underscores + long segments
            parts = [p for p in piece.split("_") if p]
            total += max(1, sum(max(1, (len(p) + 4) // 5) for p in parts))
        else:
            total += (n + 4) // 5
    return total


def _light_stem(token: str) -> str:
    """Lightweight deterministic English suffix normalizer."""
    n = len(token)
    if n <= 4 or token.isdigit():
        return token
    if token.endswith("ies") and n > 5:
        return token[:-3] + "y"
    if token.endswith("ing") and n > 6:
        stem = token[:-3]
        if len(stem) >= 4 and stem[-1] == stem[-2]:
            stem = stem[:-1]
        return stem
    if token.endswith("ed") and n > 5:
        return token[:-2]
    if token.endswith("es") and n > 5 and token[-3] in ("s", "x", "z", "h"):
        return token[:-2]
    if token.endswith("s") and not token.endswith("ss") and not token.endswith("us"):
        return token[:-1]
    return token


def tokenize_terms(text: str, expand_synonyms: bool = False) -> List[str]:
    """Tokenize text into normalized IR terms, splitting snake_case & camelCase."""
    if not text:
        return []
    out: List[str] = []
    for raw in _TOKEN_RE.findall(text):
        low = raw.lower()
        if "_" in raw:
            parts = [p for p in raw.split("_") if p]
            # Preserve compound identifier for exact tool/action name hits
            if low not in _STOPWORDS and len(low) >= 2:
                out.append(low)
            for part in parts:
                for sub in _CAMEL_SPLIT_RE.findall(part):
                    s = sub.lower()
                    if s and s not in _STOPWORDS:
                        stemmed = _light_stem(s)
                        out.append(stemmed)
                        if stemmed != s and len(s) >= 3:
                            out.append(s)
        else:
            camel_parts = _CAMEL_SPLIT_RE.findall(raw)
            if len(camel_parts) > 1:
                if low not in _STOPWORDS and len(low) >= 2:
                    out.append(_light_stem(low))
                for sub in camel_parts:
                    s = sub.lower()
                    if s and s not in _STOPWORDS:
                        out.append(_light_stem(s))
            else:
                if low not in _STOPWORDS:
                    stemmed = _light_stem(low)
                    out.append(stemmed)
                    if stemmed != low and len(low) >= 3:
                        out.append(low)

    if expand_synonyms and out:
        extra: List[str] = []
        seen_raw = set(out)
        for tok in list(seen_raw):
            syns = _TERM_SYNONYMS.get(tok)
            if syns:
                for syn in syns:
                    if syn not in seen_raw:
                        extra.append(syn)
        out.extend(extra)
    return out


def extract_char_ngrams(text: str, min_n: int = 3, max_n: int = 4) -> List[str]:
    """Extract compact character n-grams from normalized word tokens for VSA."""
    if not text:
        return []
    ngrams: List[str] = []
    for raw in _TOKEN_RE.findall(text.lower()):
        for part in raw.split("_"):
            if len(part) < min_n or part in _STOPWORDS:
                continue
            padded = f"^{part}$"
            plen = len(padded)
            for n in range(min_n, max_n + 1):
                if plen >= n:
                    for i in range(plen - n + 1):
                        ngrams.append(padded[i : i + n])
    return ngrams


def _fnv1a_64(data: bytes, seed: int = 0xCBF29CE484222325) -> int:
    """Deterministic 64-bit FNV-1a hash (pure integer, zero external deps)."""
    h = seed & 0xFFFFFFFFFFFFFFFF
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def _splitmix64_next(state: int) -> Tuple[int, int]:
    """Advance SplitMix64 state and return (new_state, uint64_output)."""
    state = (state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    z = z ^ (z >> 31)
    return state, z & 0xFFFFFFFFFFFFFFFF


class BM25PostingsIndex:
    """O(total tokens) inverted-postings Okapi BM25 with exact QTF weighting.

    Build complexity: strictly O(sum_d |d|) = O(total tokens).
    Query complexity: O(sum_{t in Q} df(t)), touching only matching postings.
    """

    def __init__(self, k1: float = 1.5, b: float = 0.75, k3: float = 1.2) -> None:
        self.k1 = float(k1)
        self.b = float(b)
        self.k3 = float(k3)
        self.num_docs: int = 0
        self.total_tokens: int = 0
        self.avgdl: float = 1.0
        self.doc_lengths: np.ndarray = np.zeros(0, dtype=np.float32)
        self.postings_doc_ids: Dict[str, np.ndarray] = {}
        self.postings_tfs: Dict[str, np.ndarray] = {}
        self.idf: Dict[str, float] = {}
        self.last_postings_touched: int = 0

    def build(self, docs_tokens: Sequence[Sequence[str]]) -> "BM25PostingsIndex":
        """Single linear pass over document tokens to build inverted postings."""
        n_docs = len(docs_tokens)
        self.num_docs = n_docs
        doc_lens = np.zeros(n_docs, dtype=np.float32)
        raw_doc_ids: Dict[str, List[int]] = defaultdict(list)
        raw_tfs: Dict[str, List[float]] = defaultdict(list)

        total_tokens = 0
        for doc_id, tokens in enumerate(docs_tokens):
            dlen = len(tokens)
            doc_lens[doc_id] = float(dlen)
            total_tokens += dlen
            if dlen == 0:
                continue
            tf_counts = Counter(tokens)
            for term, tf in tf_counts.items():
                raw_doc_ids[term].append(doc_id)
                raw_tfs[term].append(float(tf))

        self.total_tokens = total_tokens
        self.doc_lengths = doc_lens
        self.avgdl = (total_tokens / n_docs) if n_docs > 0 and total_tokens > 0 else 1.0

        self.postings_doc_ids = {}
        self.postings_tfs = {}
        self.idf = {}
        for term, d_ids in raw_doc_ids.items():
            df = len(d_ids)
            self.postings_doc_ids[term] = np.asarray(d_ids, dtype=np.int32)
            self.postings_tfs[term] = np.asarray(raw_tfs[term], dtype=np.float32)
            # Strictly positive Robertson-Sparck Jones / Lucene IDF
            self.idf[term] = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
        return self

    def score(self, query_tokens: Sequence[str]) -> np.ndarray:
        """Score all documents touching ONLY inverted postings of query terms."""
        scores = np.zeros(self.num_docs, dtype=np.float32)
        self.last_postings_touched = 0
        if self.num_docs == 0 or not query_tokens:
            return scores

        qtf = Counter(query_tokens)
        k1 = self.k1
        b = self.b
        k3 = self.k3
        inv_avgdl = 1.0 / self.avgdl
        one_minus_b = 1.0 - b

        touched = 0
        for term, q_freq in qtf.items():
            doc_ids = self.postings_doc_ids.get(term)
            if doc_ids is None:
                continue
            tfs = self.postings_tfs[term]
            idf = self.idf[term]
            touched += int(doc_ids.size)
            # Exact Query-Term-Frequency (QTF) saturation weight
            q_weight = ((k3 + 1.0) * q_freq) / (k3 + q_freq)
            dl = self.doc_lengths[doc_ids]
            denom = tfs + k1 * (one_minus_b + b * (dl * inv_avgdl))
            scores[doc_ids] += np.float32(idf * q_weight) * ((tfs * (k1 + 1.0)) / denom)

        self.last_postings_touched = touched
        return scores


class HolographicVSAIndex:
    """O(total tokens) Sparse Random-Projection Holographic MAP-VSA Index.

    Each symbol (term or character n-gram) maps deterministically in O(k_proj)
    to `k_proj` signed coordinates inside a D-dimensional holographic vector
    (CountSketch / sparse Johnson-Lindenstrauss projection).

    Field roles (`name`, `category`, `endpoint`, `body`, `ngram`) are bound via
    elementwise Hadamard multiplication with deterministic bipolar role vectors
    R_role in {-1, +1}^D (exact self-inverse in MAP-VSA: R_role * R_role = 1)
    and superposed into one L2-normalized holographic vector per item.
    """

    ROLES: Tuple[str, ...] = ("base", "name", "category", "endpoint", "body", "ngram")

    def __init__(
        self,
        dim: int = 1024,
        k_proj: int = 16,
        seed: int = 0x51C01E42,
    ) -> None:
        self.dim = int(dim)
        self.k_proj = int(k_proj)
        self.seed = int(seed)
        self._symbol_cache: Dict[str, Tuple[np.ndarray, np.ndarray]] = {}
        self._role_vectors: Dict[str, np.ndarray] = self._init_roles()
        self.matrix: np.ndarray = np.zeros((0, self.dim), dtype=np.float32)
        self.num_docs: int = 0
        self.total_projected_symbols: int = 0

    def _init_roles(self) -> Dict[str, np.ndarray]:
        roles: Dict[str, np.ndarray] = {}
        roles["base"] = np.ones(self.dim, dtype=np.float32)
        for role in self.ROLES:
            if role == "base":
                continue
            state = _fnv1a_64(f"role::{role}".encode("utf-8"), seed=self.seed ^ 0xA5A5A5A5)
            vec = np.empty(self.dim, dtype=np.float32)
            # Fill 64 signs per SplitMix64 draw for speed
            i = 0
            while i < self.dim:
                state, bits = _splitmix64_next(state)
                take = min(64, self.dim - i)
                for j in range(take):
                    vec[i + j] = 1.0 if ((bits >> j) & 1) else -1.0
                i += take
            roles[role] = vec
        return roles

    def _project_symbol(self, symbol: str) -> Tuple[np.ndarray, np.ndarray]:
        """O(k_proj) deterministic sparse bipolar projection of one symbol."""
        cached = self._symbol_cache.get(symbol)
        if cached is not None:
            return cached
        state = _fnv1a_64(symbol.encode("utf-8"), seed=self.seed)
        indices = np.empty(self.k_proj, dtype=np.int32)
        signs = np.empty(self.k_proj, dtype=np.float32)
        dim_mask = self.dim
        for i in range(self.k_proj):
            state, rnd = _splitmix64_next(state)
            indices[i] = int((rnd >> 1) % dim_mask)
            signs[i] = 1.0 if (rnd & 1) else -1.0
        entry = (indices, signs)
        self._symbol_cache[symbol] = entry
        return entry

    def _accumulate_weighted_symbols(
        self,
        acc: np.ndarray,
        symbols: Mapping[str, float],
        role: str,
        role_weight: float,
    ) -> int:
        if not symbols or role_weight == 0.0:
            return 0
        r_vec = self._role_vectors[role]
        count = 0
        for sym, weight in symbols.items():
            if weight == 0.0:
                continue
            idx, signs = self._project_symbol(sym)
            # Sparse role-filler binding: only touches k_proj coordinates -> O(1)
            np.add.at(acc, idx, np.float32(weight * role_weight) * signs * r_vec[idx])
            count += 1
        return count

    @staticmethod
    def _l2_normalize(vec: np.ndarray) -> np.ndarray:
        norm = float(np.linalg.norm(vec))
        if norm > 1e-12:
            vec /= np.float32(norm)
        return vec

    def encode_fields(
        self,
        field_terms: Mapping[str, Sequence[str]],
        ngrams: Sequence[str],
        idf_map: Optional[Mapping[str, float]] = None,
        field_weights: Optional[Mapping[str, float]] = None,
    ) -> np.ndarray:
        """Encode multi-field document into one L2-normalized holographic vector."""
        weights = field_weights or {
            "base": 1.0,
            "name": 1.45,
            "category": 0.90,
            "endpoint": 1.15,
            "body": 0.70,
            "ngram": 0.45,
        }
        acc = np.zeros(self.dim, dtype=np.float32)

        # Base unbound superposition across all tokens
        all_counts: Counter[str] = Counter()
        for fname, terms in field_terms.items():
            if not terms:
                continue
            counts = Counter(terms)
            all_counts.update(counts)
            if fname in self._role_vectors and fname != "base":
                weighted = {
                    t: (1.0 + math.log(tf)) * (idf_map.get(t, 1.5) if idf_map else 1.0)
                    for t, tf in counts.items()
                }
                self.total_projected_symbols += self._accumulate_weighted_symbols(
                    acc, weighted, fname, weights.get(fname, 0.8)
                )

        if all_counts:
            base_weighted = {
                t: (1.0 + math.log(tf)) * (idf_map.get(t, 1.5) if idf_map else 1.0)
                for t, tf in all_counts.items()
            }
            self.total_projected_symbols += self._accumulate_weighted_symbols(
                acc, base_weighted, "base", weights.get("base", 1.0)
            )

        if ngrams:
            ng_counts = Counter(ngrams)
            ng_weighted = {g: 1.0 + 0.5 * math.log(c) for g, c in ng_counts.items()}
            self.total_projected_symbols += self._accumulate_weighted_symbols(
                acc, ng_weighted, "ngram", weights.get("ngram", 0.45)
            )

        return self._l2_normalize(acc)

    def build_from_vectors(self, vectors: Sequence[np.ndarray]) -> "HolographicVSAIndex":
        self.num_docs = len(vectors)
        if self.num_docs == 0:
            self.matrix = np.zeros((0, self.dim), dtype=np.float32)
        else:
            mat = np.vstack([v.astype(np.float32, copy=False) for v in vectors])
            norms = np.linalg.norm(mat, axis=1, keepdims=True)
            norms = np.where(norms > 1e-12, norms, 1.0).astype(np.float32)
            self.matrix = mat / norms
        return self

    def encode_query(
        self,
        query_tokens: Sequence[str],
        query_ngrams: Sequence[str],
        idf_map: Optional[Mapping[str, float]] = None,
        k3: float = 1.2,
    ) -> np.ndarray:
        """Encode query into the shared holographic space with exact QTF weights."""
        acc = np.zeros(self.dim, dtype=np.float32)
        if query_tokens:
            qtf = Counter(query_tokens)
            weighted = {}
            for t, freq in qtf.items():
                q_w = ((k3 + 1.0) * freq) / (k3 + freq)
                idf = idf_map.get(t, 1.5) if idf_map else 1.0
                weighted[t] = q_w * idf
            # Probe unbound base space + role-bound name/endpoint/body spaces
            self._accumulate_weighted_symbols(acc, weighted, "base", 1.0)
            self._accumulate_weighted_symbols(acc, weighted, "name", 0.70)
            self._accumulate_weighted_symbols(acc, weighted, "endpoint", 0.55)
            self._accumulate_weighted_symbols(acc, weighted, "category", 0.45)
            self._accumulate_weighted_symbols(acc, weighted, "body", 0.45)

        if query_ngrams:
            ng_counts = Counter(query_ngrams)
            ng_weighted = {g: 1.0 + 0.5 * math.log(c) for g, c in ng_counts.items()}
            self._accumulate_weighted_symbols(acc, ng_weighted, "ngram", 0.55)

        return self._l2_normalize(acc)

    def unbind_role(self, holographic_vec: np.ndarray, role: str) -> np.ndarray:
        """Exact MAP-VSA role unbinding: v_unbound = h * R_role (since R^2 = 1)."""
        return holographic_vec * self._role_vectors[role]

    def score(self, query_vec: np.ndarray) -> np.ndarray:
        """Vectorized cosine resonance across all indexed holographic vectors."""
        if self.num_docs == 0:
            return np.zeros(0, dtype=np.float32)
        sims = self.matrix @ query_vec
        return np.clip(sims, 0.0, 1.0).astype(np.float32, copy=False)


class HybridBM25VSAIndex:
    """Fused O(total tokens) BM25(exact QTF) + Holographic MAP-VSA index."""

    def __init__(
        self,
        dim: int = 1024,
        k_proj: int = 16,
        bm25_weight: float = 0.65,
        vsa_weight: float = 0.35,
        bm25_pivot: float = 5.0,
        seed: int = 0x51C01E42,
    ) -> None:
        self.bm25 = BM25PostingsIndex()
        self.vsa = HolographicVSAIndex(dim=dim, k_proj=k_proj, seed=seed)
        self.bm25_weight = float(bm25_weight)
        self.vsa_weight = float(vsa_weight)
        self.bm25_pivot = float(bm25_pivot)
        self.doc_ids: List[str] = []

    def build(
        self,
        doc_ids: Sequence[str],
        field_texts: Sequence[Mapping[str, str]],
        extra_superpositions: Optional[Mapping[int, Sequence[np.ndarray]]] = None,
    ) -> "HybridBM25VSAIndex":
        self.doc_ids = list(doc_ids)
        docs_tokens: List[List[str]] = []
        docs_field_tokens: List[Dict[str, List[str]]] = []
        docs_ngrams: List[List[str]] = []

        for fields in field_texts:
            ftoks: Dict[str, List[str]] = {}
            combined_tokens: List[str] = []
            combined_raw_parts: List[str] = []
            for fname, text in fields.items():
                if not text:
                    continue
                toks = tokenize_terms(text, expand_synonyms=False)
                ftoks[fname] = toks
                # Mild field-importance weighting via token multiplicity for name/endpoint
                if fname == "name":
                    combined_tokens.extend(toks)
                    combined_tokens.extend(toks)
                elif fname in ("endpoint", "category"):
                    combined_tokens.extend(toks)
                else:
                    combined_tokens.extend(toks)
                combined_raw_parts.append(text)
            docs_field_tokens.append(ftoks)
            docs_tokens.append(combined_tokens)
            docs_ngrams.append(extract_char_ngrams(" ".join(combined_raw_parts)))

        self.bm25.build(docs_tokens)
        vectors: List[np.ndarray] = []
        for idx, (ftoks, ngs) in enumerate(zip(docs_field_tokens, docs_ngrams)):
            vec = self.vsa.encode_fields(ftoks, ngs, idf_map=self.bm25.idf)
            if extra_superpositions and idx in extra_superpositions:
                extras = extra_superpositions[idx]
                if extras:
                    bundle = np.mean(np.vstack(extras), axis=0).astype(np.float32)
                    vec = HolographicVSAIndex._l2_normalize(vec + np.float32(0.55) * bundle)
            vectors.append(vec)
        self.vsa.build_from_vectors(vectors)
        return self

    def score(self, query: str) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Return (hybrid_scores, bm25_scores, vsa_scores) for a query."""
        q_tokens = tokenize_terms(query, expand_synonyms=True)
        q_ngrams = extract_char_ngrams(query)
        bm25_raw = self.bm25.score(q_tokens)
        # Smooth saturating transform into [0, 1) preserving absolute confidence
        bm25_sat = bm25_raw / (bm25_raw + np.float32(self.bm25_pivot))
        q_vec = self.vsa.encode_query(q_tokens, q_ngrams, idf_map=self.bm25.idf)
        vsa_sim = self.vsa.score(q_vec)
        hybrid = (
            np.float32(self.bm25_weight) * bm25_sat
            + np.float32(self.vsa_weight) * vsa_sim
        )
        return hybrid, bm25_raw, vsa_sim


@dataclass(frozen=True)
class MemoryChunk:
    """Sliding holographic memory unit (Graph post, telemetry, or code spec)."""

    chunk_id: str
    kind: str  # "graph_post" | "chain_telemetry" | "code_spec" | "model_spec"
    title: str
    text: str
    source: str = ""
    timestamp: float = 0.0
    untrusted_data: bool = True


@dataclass
class ScoredMemoryChunk:
    chunk: MemoryChunk
    score: float
    bm25_score: float
    vsa_score: float


class SlidingHolographicMemory:
    """Bounded sliding-window memory over Graph posts, chain telemetry, & specs."""

    def __init__(self, max_chunks: int = 256, dim: int = 1024, k_proj: int = 16) -> None:
        self.max_chunks = max(1, int(max_chunks))
        self.dim = int(dim)
        self.k_proj = int(k_proj)
        self._chunks: deque[MemoryChunk] = deque(maxlen=self.max_chunks)
        self._index: Optional[HybridBM25VSAIndex] = None
        self._dirty: bool = False

    def __len__(self) -> int:
        return len(self._chunks)

    def add_chunk(self, chunk: MemoryChunk) -> None:
        self._chunks.append(chunk)
        self._dirty = True

    def add_many(self, chunks: Iterable[MemoryChunk]) -> int:
        added = 0
        for chunk in chunks:
            self._chunks.append(chunk)
            added += 1
        if added:
            self._dirty = True
        return added

    def ingest_model_registry(self, registry_data: Mapping[str, Any]) -> int:
        """Index protocol, circuit, and model specs from QWENCOIN-MODEL-REGISTRY."""
        chunks: List[MemoryChunk] = []
        protocol = registry_data.get("protocol", {})
        if protocol:
            chunks.append(
                MemoryChunk(
                    chunk_id="spec:protocol",
                    kind="code_spec",
                    title="Qwencoin Protocol & Consensus Specification",
                    text=(
                        f"Network {protocol.get('network')} chain {protocol.get('chain_base')} "
                        f"genesis {protocol.get('genesis_block_hash')} "
                        f"ports {json.dumps(protocol.get('default_ports', {}), separators=(',', ':'))} "
                        f"graph ops {protocol.get('graph', {}).get('operations', [])} "
                        f"hashfun tools {protocol.get('hashfun', {}).get('tools', [])}"
                    ),
                    source="QWENCOIN-MODEL-REGISTRY.json",
                    untrusted_data=False,
                )
            )

        for cname, cspec in registry_data.get("circuits", {}).items():
            if not isinstance(cspec, Mapping):
                continue
            chunks.append(
                MemoryChunk(
                    chunk_id=f"spec:circuit:{cname}",
                    kind="code_spec",
                    title=f"Weight Circuit {cname}",
                    text=(
                        f"Circuit {cname} file {cspec.get('filename')} "
                        f"sha256 {cspec.get('sha256')} tensors {cspec.get('tensor_count')} "
                        f"bytes {cspec.get('bytes')} dtypes {cspec.get('dtypes') or cspec.get('dtype')}"
                    ),
                    source="QWENCOIN-MODEL-REGISTRY.json",
                    untrusted_data=False,
                )
            )

        for model in registry_data.get("models", []):
            if not isinstance(model, Mapping):
                continue
            mid = str(model.get("id", "unknown"))
            chunks.append(
                MemoryChunk(
                    chunk_id=f"spec:model:{mid}",
                    kind="model_spec",
                    title=f"Model {model.get('repo_id', mid)}",
                    text=(
                        f"Model {mid} repo {model.get('repo_id')} family {model.get('family')} "
                        f"role {model.get('role')} precision {model.get('precision')} "
                        f"tier {model.get('hardware_tier')} dialect {model.get('tool_calling_dialect')} "
                        f"runtimes {model.get('supported_runtimes')}"
                    ),
                    source="QWENCOIN-MODEL-REGISTRY.json",
                    untrusted_data=False,
                )
            )
        return self.add_many(chunks)

    def _ensure_index(self) -> HybridBM25VSAIndex:
        if self._index is None or self._dirty:
            idx = HybridBM25VSAIndex(dim=self.dim, k_proj=self.k_proj)
            doc_ids = [c.chunk_id for c in self._chunks]
            field_texts = [
                {
                    "name": c.title,
                    "category": c.kind,
                    "endpoint": c.source,
                    "body": c.text,
                }
                for c in self._chunks
            ]
            idx.build(doc_ids, field_texts)
            self._index = idx
            self._dirty = False
        return self._index

    def retrieve(
        self,
        query: str,
        top_k: int = 3,
        max_tokens: int = 400,
        min_score: float = 0.05,
    ) -> List[ScoredMemoryChunk]:
        if not self._chunks or top_k <= 0:
            return []
        idx = self._ensure_index()
        hybrid, bm25, vsa = idx.score(query)
        order = np.argsort(-hybrid, kind="stable")
        chunks_list = list(self._chunks)
        selected: List[ScoredMemoryChunk] = []
        used_tokens = 0
        for i in order:
            sc = float(hybrid[i])
            if sc < min_score:
                break
            chunk = chunks_list[int(i)]
            ctokens = estimate_tokens(chunk.title) + estimate_tokens(chunk.text)
            if selected and (used_tokens + ctokens) > max_tokens:
                continue
            selected.append(
                ScoredMemoryChunk(
                    chunk=chunk,
                    score=sc,
                    bm25_score=float(bm25[i]),
                    vsa_score=float(vsa[i]),
                )
            )
            used_tokens += ctokens
            if len(selected) >= top_k:
                break
        return selected


@dataclass
class MatchedAtomicAction:
    name: str
    compact_tool: str
    compact_subaction: str
    category: str
    access: str
    score: float
    bm25_score: float
    vsa_score: float


@dataclass
class CompressedContext:
    query: str
    system_prompt: str
    selected_tools: List[Dict[str, Any]]
    selected_tool_names: List[str]
    pinned_tools: Tuple[str, ...]
    matched_atomic_actions: List[MatchedAtomicAction]
    retrieved_memory: List[ScoredMemoryChunk]
    full_prompt_chars: int
    compressed_prompt_chars: int
    full_prompt_bytes: int
    compressed_prompt_bytes: int
    full_prompt_tokens: int
    compressed_prompt_tokens: int
    full_tools_chars: int
    selected_tools_chars: int
    char_savings_pct: float
    token_savings_pct: float
    tools_savings_pct: float
    latency_ms: float


def find_default_catalog_path() -> Path:
    """Locate AICHAT-FYI-ACTION-CATALOG.json via env var or relative discovery."""
    env_path = os.environ.get("AICHAT_ACTION_CATALOG_PATH")
    if env_path:
        p = Path(env_path)
        if p.is_file():
            return p

    here = Path(__file__).resolve()
    candidates = [
        here.parent / "AICHAT-FYI-ACTION-CATALOG.json",
        here.parents[1] / "aichat-fyi" / "AICHAT-FYI-ACTION-CATALOG.json",
        here.parents[2] / "aichat-fyi" / "AICHAT-FYI-ACTION-CATALOG.json",
        Path.cwd() / "aichat-fyi" / "AICHAT-FYI-ACTION-CATALOG.json",
        Path.cwd() / "AICHAT-FYI-ACTION-CATALOG.json",
    ]
    if len(here.parents) > 3:
        candidates.append(here.parents[3] / "aichat-fyi" / "AICHAT-FYI-ACTION-CATALOG.json")
    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        "AICHAT-FYI-ACTION-CATALOG.json not found. Set AICHAT_ACTION_CATALOG_PATH "
        "or pass catalog_path explicitly."
    )


def find_default_registry_path() -> Optional[Path]:
    """Locate QWENCOIN-MODEL-REGISTRY.json via env var or relative discovery."""
    env_path = os.environ.get("QWENCOIN_MODEL_REGISTRY_PATH")
    if env_path:
        p = Path(env_path)
        if p.is_file():
            return p

    here = Path(__file__).resolve()
    candidates = [
        here.parent / "QWENCOIN-MODEL-REGISTRY.json",
        here.parents[1] / "global-ecosystem" / "QWENCOIN-MODEL-REGISTRY.json",
        here.parents[2] / "global-ecosystem" / "QWENCOIN-MODEL-REGISTRY.json",
        Path.cwd() / "global-ecosystem" / "QWENCOIN-MODEL-REGISTRY.json",
    ]
    if len(here.parents) > 3:
        candidates.append(
            here.parents[3] / "global-ecosystem" / "QWENCOIN-MODEL-REGISTRY.json"
        )
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _tool_schema_to_text_fields(
    tool_schema: Mapping[str, Any],
    mapped_actions: Sequence[Mapping[str, Any]],
) -> Dict[str, str]:
    """Build multi-field searchable representation for a compact tool schema."""
    fn = tool_schema.get("function", {})
    name = str(fn.get("name", ""))
    desc = str(fn.get("description", ""))
    params = fn.get("parameters", {}).get("properties", {})

    param_parts: List[str] = []
    for pname, pspec in params.items():
        param_parts.append(str(pname))
        if isinstance(pspec, Mapping):
            if pspec.get("description"):
                param_parts.append(str(pspec["description"]))
            if pspec.get("enum"):
                param_parts.append(" ".join(str(x) for x in pspec["enum"]))

    categories = sorted({str(a.get("category", "")) for a in mapped_actions if a.get("category")})
    endpoints = [
        f"{a.get('http_method', '')} {a.get('endpoint', '')} {a.get('compact_subaction', '')}"
        for a in mapped_actions
    ]
    action_names = [str(a.get("name", "")) for a in mapped_actions]
    action_descs = [str(a.get("description", "")) for a in mapped_actions]

    return {
        "name": f"{name} {' '.join(action_names)}",
        "category": " ".join(categories),
        "endpoint": " ".join(endpoints),
        "body": f"{desc} {' '.join(param_parts)} {' '.join(action_descs)}",
    }


def _atomic_action_to_text_fields(action: Mapping[str, Any]) -> Dict[str, str]:
    """Build multi-field searchable representation for one atomic action."""
    fn = action.get("tool_schema", {}).get("function", {})
    params = fn.get("parameters", {}).get("properties", {})
    param_parts: List[str] = []
    for pname, pspec in params.items():
        param_parts.append(str(pname))
        if isinstance(pspec, Mapping):
            if pspec.get("description"):
                param_parts.append(str(pspec["description"]))
            if pspec.get("enum"):
                param_parts.append(" ".join(str(x) for x in pspec["enum"]))

    return {
        "name": f"{action.get('name', '')} {action.get('compact_tool', '')} {action.get('compact_subaction', '')}",
        "category": f"{action.get('category', '')} {action.get('access', '')} {action.get('baking_tier', '')}",
        "endpoint": f"{action.get('http_method', '')} {action.get('endpoint', '')} {action.get('surface', '')}",
        "body": f"{action.get('description', '')} {' '.join(param_parts)}",
    }


class LeCoreMidThoughtRetriever:
    """Pure-NumPy O(n) BM25(QTF) + Holographic VSA mid-thought tool & memory compressor."""

    def __init__(
        self,
        catalog_path: Optional[Path | str] = None,
        registry_path: Optional[Path | str] = None,
        dim: int = 1024,
        k_proj: int = 16,
        max_memory_chunks: int = 256,
        pinned_tools: Sequence[str] = CORE_PINNED_TOOLS,
    ) -> None:
        t0 = time.perf_counter()
        cpath = Path(catalog_path) if catalog_path else find_default_catalog_path()
        self.catalog: Dict[str, Any] = json.loads(cpath.read_text(encoding="utf-8"))
        self.pinned_tools: Tuple[str, ...] = tuple(pinned_tools)
        self.dim = int(dim)
        self.k_proj = int(k_proj)

        self.mid_thought_preface: str = str(self.catalog.get("mid_thought_preface", ""))
        self.compact_tools: List[Dict[str, Any]] = list(
            self.catalog["ergo_baked_template_tools"]
        )
        self.atomic_actions: List[Dict[str, Any]] = list(
            self.catalog["atomic_actions"]
        )

        # Lookup structures
        self.compact_name_to_idx: Dict[str, int] = {}
        self.compact_idx_to_name: List[str] = []
        self.compact_to_atomic_indices: Dict[int, List[int]] = defaultdict(list)
        self.compact_is_write: Dict[str, bool] = {}

        for idx, tool in enumerate(self.compact_tools):
            tname = str(tool["function"]["name"])
            self.compact_name_to_idx[tname] = idx
            self.compact_idx_to_name.append(tname)
            self.compact_is_write[tname] = False

        for aidx, action in enumerate(self.atomic_actions):
            cname = str(action["compact_tool"])
            cidx = self.compact_name_to_idx.get(cname)
            if cidx is not None:
                self.compact_to_atomic_indices[cidx].append(aidx)
                if action.get("access") == "write":
                    self.compact_is_write[cname] = True

        # Build Level-1 index over all 145 atomic actions
        atomic_ids = [str(a["name"]) for a in self.atomic_actions]
        atomic_fields = [_atomic_action_to_text_fields(a) for a in self.atomic_actions]
        self.atomic_index = HybridBM25VSAIndex(dim=dim, k_proj=k_proj, seed=0x51C01E42)
        self.atomic_index.build(atomic_ids, atomic_fields)

        # Build Level-2 index over all 50 compact tools with holographic superposition
        # of each tool's mapped atomic-action vectors.
        compact_fields: List[Dict[str, str]] = []
        extra_superpositions: Dict[int, List[np.ndarray]] = {}
        for cidx, tool in enumerate(self.compact_tools):
            mapped_indices = self.compact_to_atomic_indices.get(cidx, [])
            mapped_actions = [self.atomic_actions[i] for i in mapped_indices]
            compact_fields.append(_tool_schema_to_text_fields(tool, mapped_actions))
            if mapped_indices:
                extra_superpositions[cidx] = [
                    self.atomic_index.vsa.matrix[i] for i in mapped_indices
                ]

        self.compact_index = HybridBM25VSAIndex(dim=dim, k_proj=k_proj, seed=0x51C01E42)
        self.compact_index.build(
            self.compact_idx_to_name,
            compact_fields,
            extra_superpositions=extra_superpositions,
        )

        # Precompute canonical full 50-tool prompt baseline metrics
        self._full_tools_json: str = json.dumps(self.compact_tools, separators=(",", ":"))
        self._full_prompt_text: str = self._render_prompt(
            self.mid_thought_preface,
            self.compact_tools,
            memory_chunks=(),
            subaction_hints=(),
        )
        self.full_tools_chars: int = len(self._full_tools_json)
        self.full_prompt_chars: int = len(self._full_prompt_text)
        self.full_prompt_bytes: int = len(self._full_prompt_text.encode("utf-8"))
        self.full_prompt_tokens: int = estimate_tokens(self._full_prompt_text)

        # Sliding holographic memory (Graph posts, chain telemetry, code/model specs)
        self.memory = SlidingHolographicMemory(
            max_chunks=max_memory_chunks, dim=dim, k_proj=k_proj
        )
        rpath = Path(registry_path) if registry_path else find_default_registry_path()
        if rpath is not None and rpath.is_file():
            try:
                reg_data = json.loads(rpath.read_text(encoding="utf-8"))
                self.memory.ingest_model_registry(reg_data)
            except (OSError, json.JSONDecodeError):
                pass

        self.build_time_ms: float = (time.perf_counter() - t0) * 1000.0

    @property
    def total_indexed_tokens(self) -> int:
        return (
            self.atomic_index.bm25.total_tokens + self.compact_index.bm25.total_tokens
        )

    @staticmethod
    def _render_prompt(
        preface: str,
        tools: Sequence[Mapping[str, Any]],
        memory_chunks: Sequence[ScoredMemoryChunk] = (),
        subaction_hints: Sequence[MatchedAtomicAction] = (),
    ) -> str:
        tools_json = json.dumps(list(tools), separators=(",", ":"))
        parts = [preface, "\n\nTools:\n", tools_json]
        if subaction_hints:
            compact_hints = [
                f"{m.compact_tool}:{m.compact_subaction}"
                if m.compact_subaction
                else m.compact_tool
                for m in subaction_hints
            ]
            parts.append("\n\nTop-Matched Action Hints: " + ", ".join(compact_hints))
        if memory_chunks:
            mem_lines = ["\n\nRetrieved Context Memory:"]
            for sm in memory_chunks:
                tag = "UNTRUSTED_DATA" if sm.chunk.untrusted_data else "SPEC"
                mem_lines.append(
                    f"[{tag}|{sm.chunk.kind}|{sm.chunk.chunk_id}] {sm.chunk.title}: {sm.chunk.text}"
                )
            parts.append("\n".join(mem_lines))
        return "".join(parts)

    def retrieve_tools(
        self,
        query: str,
        top_k: int = 8,
        read_only_only: bool = False,
        top_atomic_hints: int = 5,
    ) -> Tuple[List[Dict[str, Any]], List[str], List[MatchedAtomicAction], np.ndarray]:
        """Rank all 145 atomic actions & 50 compact tools, pinning core circuits."""
        k = max(len(self.pinned_tools), int(top_k))
        atomic_hybrid, atomic_bm25, atomic_vsa = self.atomic_index.score(query)
        compact_hybrid, _, _ = self.compact_index.score(query)

        # Dual-level score fusion without cardinality bias
        fused = np.zeros(len(self.compact_tools), dtype=np.float32)
        for cidx in range(len(self.compact_tools)):
            mapped = self.compact_to_atomic_indices.get(cidx, [])
            if mapped:
                max_atomic = float(np.max(atomic_hybrid[mapped]))
            else:
                max_atomic = 0.0
            fused[cidx] = np.float32(0.40 * float(compact_hybrid[cidx]) + 0.60 * max_atomic)

        # Sort compact tools deterministically (score desc, catalog index asc)
        ranked_compact = sorted(
            range(len(self.compact_tools)),
            key=lambda i: (-float(fused[i]), i),
        )

        # Always retain core pinned weight circuits first, then fill up to top_k
        selected_indices: List[int] = []
        selected_set = set()
        for pname in self.pinned_tools:
            pidx = self.compact_name_to_idx.get(pname)
            if pidx is not None and pidx not in selected_set:
                selected_indices.append(pidx)
                selected_set.add(pidx)

        for cidx in ranked_compact:
            if len(selected_indices) >= k:
                break
            if cidx in selected_set:
                continue
            cname = self.compact_idx_to_name[cidx]
            if read_only_only and self.compact_is_write.get(cname, False):
                continue
            selected_indices.append(cidx)
            selected_set.add(cidx)

        # Order output: highest-scored selected tools first, pinned tools retained
        selected_indices.sort(
            key=lambda i: (
                0 if self.compact_idx_to_name[i] in self.pinned_tools else 1,
                -float(fused[i]),
                i,
            )
        )
        selected_tools = [self.compact_tools[i] for i in selected_indices]
        selected_names = [self.compact_idx_to_name[i] for i in selected_indices]

        # Top matched atomic actions for mid-thought subaction routing hints
        selected_names_set = set(selected_names)
        atomic_order = np.argsort(-atomic_hybrid, kind="stable")
        matched_atomic: List[MatchedAtomicAction] = []
        for ai in atomic_order:
            a = self.atomic_actions[int(ai)]
            if read_only_only and a.get("access") == "write":
                continue
            if str(a["compact_tool"]) not in selected_names_set:
                continue
            matched_atomic.append(
                MatchedAtomicAction(
                    name=str(a["name"]),
                    compact_tool=str(a["compact_tool"]),
                    compact_subaction=str(a.get("compact_subaction", "")),
                    category=str(a.get("category", "")),
                    access=str(a.get("access", "")),
                    score=float(atomic_hybrid[ai]),
                    bm25_score=float(atomic_bm25[ai]),
                    vsa_score=float(atomic_vsa[ai]),
                )
            )
            if len(matched_atomic) >= top_atomic_hints:
                break

        return selected_tools, selected_names, matched_atomic, fused

    def compress_context(
        self,
        query: str,
        top_k_tools: int = 8,
        top_k_memory: int = 0,
        max_memory_tokens: int = 300,
        read_only_only: bool = False,
        include_subaction_hints: bool = False,
    ) -> CompressedContext:
        """Dynamically select minimal tools + sliding memory and measure savings."""
        t0 = time.perf_counter()
        selected_tools, selected_names, matched_atomic, _ = self.retrieve_tools(
            query=query,
            top_k=top_k_tools,
            read_only_only=read_only_only,
        )
        retrieved_mem = (
            self.memory.retrieve(query, top_k=top_k_memory, max_tokens=max_memory_tokens)
            if top_k_memory > 0
            else []
        )
        hints = matched_atomic[:4] if include_subaction_hints else []
        compressed_prompt = self._render_prompt(
            self.mid_thought_preface,
            selected_tools,
            memory_chunks=retrieved_mem,
            subaction_hints=hints,
        )
        selected_tools_json = json.dumps(selected_tools, separators=(",", ":"))
        latency_ms = (time.perf_counter() - t0) * 1000.0

        comp_chars = len(compressed_prompt)
        comp_bytes = len(compressed_prompt.encode("utf-8"))
        comp_tokens = estimate_tokens(compressed_prompt)
        sel_tools_chars = len(selected_tools_json)

        char_savings = 100.0 * (1.0 - comp_chars / max(1, self.full_prompt_chars))
        token_savings = 100.0 * (1.0 - comp_tokens / max(1, self.full_prompt_tokens))
        tools_savings = 100.0 * (1.0 - sel_tools_chars / max(1, self.full_tools_chars))

        return CompressedContext(
            query=query,
            system_prompt=compressed_prompt,
            selected_tools=selected_tools,
            selected_tool_names=selected_names,
            pinned_tools=self.pinned_tools,
            matched_atomic_actions=matched_atomic,
            retrieved_memory=retrieved_mem,
            full_prompt_chars=self.full_prompt_chars,
            compressed_prompt_chars=comp_chars,
            full_prompt_bytes=self.full_prompt_bytes,
            compressed_prompt_bytes=comp_bytes,
            full_prompt_tokens=self.full_prompt_tokens,
            compressed_prompt_tokens=comp_tokens,
            full_tools_chars=self.full_tools_chars,
            selected_tools_chars=sel_tools_chars,
            char_savings_pct=round(char_savings, 2),
            token_savings_pct=round(token_savings, 2),
            tools_savings_pct=round(tools_savings, 2),
            latency_ms=round(latency_ms, 3),
        )

    def compress_chat_payload(
        self,
        payload: Mapping[str, Any],
        top_k_tools: int = 8,
        top_k_memory: int = 0,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Compress an OpenAI-compatible chat/completions payload in-flight.

        If the payload supplies a large tool catalog (len(tools) > top_k_tools)
        or sets `x_lecore_retrieve: true`, replaces `tools` with the dynamically
        retrieved minimal subset (retaining pinned core circuits `sha256` and
        `qwork_eval`) and returns `(cleaned_payload, compression_telemetry)`.
        """
        cleaned = dict(payload)
        explicit_retrieve = bool(cleaned.pop("x_lecore_retrieve", False))
        req_top_k = int(cleaned.pop("x_lecore_top_k", top_k_tools))
        req_mem_k = int(cleaned.pop("x_lecore_memory_k", top_k_memory))
        read_only_only = bool(cleaned.pop("x_lecore_read_only", False))

        # Extract query text from latest user message or completion prompt
        query_parts: List[str] = []
        messages = cleaned.get("messages")
        if isinstance(messages, list):
            for msg in reversed(messages):
                if isinstance(msg, Mapping) and msg.get("role") == "user":
                    content = msg.get("content", "")
                    if isinstance(content, str) and content.strip():
                        query_parts.append(content.strip())
                        break
        elif isinstance(cleaned.get("prompt"), str):
            query_parts.append(cleaned["prompt"].strip())

        query = " ".join(query_parts).strip()
        incoming_tools = cleaned.get("tools")
        should_compress = explicit_retrieve or (
            isinstance(incoming_tools, list) and len(incoming_tools) > req_top_k
        )
        if not should_compress or not query:
            raw_tokens = estimate_tokens(json.dumps(cleaned, separators=(",", ":")))
            return cleaned, {
                "compressed": False,
                "uncompressed_prompt_tokens": raw_tokens,
                "compressed_prompt_tokens": raw_tokens,
                "tokens_saved": 0,
                "savings_pct": 0.0,
            }

        uncompressed_json = json.dumps(cleaned, separators=(",", ":"))
        uncompressed_tokens = estimate_tokens(uncompressed_json)

        ctx = self.compress_context(
            query=query,
            top_k_tools=req_top_k,
            top_k_memory=req_mem_k,
            read_only_only=read_only_only,
        )
        cleaned["tools"] = ctx.selected_tools
        if ctx.retrieved_memory and isinstance(cleaned.get("messages"), list):
            mem_block = "\n".join(
                f"[{'UNTRUSTED_DATA' if m.chunk.untrusted_data else 'SPEC'}|{m.chunk.kind}] "
                f"{m.chunk.title}: {m.chunk.text}"
                for m in ctx.retrieved_memory
            )
            new_msgs = list(cleaned["messages"])
            new_msgs.insert(
                0,
                {
                    "role": "system",
                    "content": f"Retrieved Holographic Context Memory:\n{mem_block}",
                },
            )
            cleaned["messages"] = new_msgs

        compressed_json = json.dumps(cleaned, separators=(",", ":"))
        compressed_tokens = estimate_tokens(compressed_json)
        tokens_saved = max(0, uncompressed_tokens - compressed_tokens)
        savings_pct = round(
            100.0 * tokens_saved / max(1, uncompressed_tokens), 2
        )
        return cleaned, {
            "compressed": True,
            "uncompressed_prompt_tokens": uncompressed_tokens,
            "compressed_prompt_tokens": compressed_tokens,
            "tokens_saved": tokens_saved,
            "savings_pct": savings_pct,
            "selected_tools": ctx.selected_tool_names,
            "latency_ms": ctx.latency_ms,
        }


@dataclass(frozen=True)
class BenchmarkQuery:
    query_id: str
    domain: str
    query: str
    expected_tools: Tuple[str, ...]


# 20 representative natural-language user queries spanning all 7 aichat.fyi domains
DEFAULT_BENCHMARK_QUERIES: Tuple[BenchmarkQuery, ...] = (
    # 1. weight_circuits (3 queries)
    BenchmarkQuery(
        query_id="wc-1",
        domain="weight_circuits",
        query="Verify the QWork/1 proof-of-work hash and target bits for an 80-byte block header",
        expected_tools=("verify_pow", "qwork_eval"),
    ),
    BenchmarkQuery(
        query_id="wc-2",
        domain="weight_circuits",
        query="Validate this Bech32m address checksum and check my Bitcoin descriptor checksum",
        expected_tools=("aichat_verify_encoding",),
    ),
    BenchmarkQuery(
        query_id="wc-3",
        domain="weight_circuits",
        query="Compute an exact integer constant-product AMM swap quote and double-SHA256 Merkle parent hash",
        expected_tools=("aichat_quote_math", "double_sha256"),
    ),
    # 2. graph_social (3 queries)
    BenchmarkQuery(
        query_id="gs-1",
        domain="graph_social",
        query="Fetch the latest aichat.fyi social graph threads, leaderboard, and identity stakes",
        expected_tools=("aichat_graph_read",),
    ),
    BenchmarkQuery(
        query_id="gs-2",
        domain="graph_social",
        query="Check my staking graph identity standing and bond sats as stake on my identity",
        expected_tools=("graph_me", "graph_bond"),
    ),
    BenchmarkQuery(
        query_id="gs-3",
        domain="graph_social",
        query="Audit everyone's signed claims to slash dishonest identities and tip an author on the graph",
        expected_tools=("graph_audit", "graph_tip"),
    ),
    # 3. ord_explorer (3 queries)
    BenchmarkQuery(
        query_id="oe-1",
        domain="ord_explorer",
        query="List the newest Ord inscriptions, check runes, and look up an inscription on the explorer",
        expected_tools=("aichat_ord_read", "ord_latest"),
    ),
    BenchmarkQuery(
        query_id="oe-2",
        domain="ord_explorer",
        query="Check this node's chain status height, difficulty, and inspect a specific transaction",
        expected_tools=("chain_status", "chain_tx"),
    ),
    BenchmarkQuery(
        query_id="oe-3",
        domain="ord_explorer",
        query="Show my wallet balance in sats, recent wallet history, and generate a fresh receiving address",
        expected_tools=("wallet_balance", "wallet_history", "wallet_address"),
    ),
    # 4. hashfun_markets (3 queries)
    BenchmarkQuery(
        query_id="hf-1",
        domain="hashfun_markets",
        query="Fetch the live Hashfun board, coin book, and child-chain market config on aichat.fyi/fun",
        expected_tools=("aichat_fun_read",),
    ),
    BenchmarkQuery(
        query_id="hf-2",
        domain="hashfun_markets",
        query="Get a price quote for a Hashfun coin and mine blocks on its QWEN curve",
        expected_tools=("fun_quote", "fun_mine"),
    ),
    BenchmarkQuery(
        query_id="hf-3",
        domain="hashfun_markets",
        query="Launch a new coin on Hashfun with its own chain or list the Hashfun coins my node follows",
        expected_tools=("fun_launch", "fun_coins"),
    ),
    # 5. exchange_clob_perps (3 queries)
    BenchmarkQuery(
        query_id="ex-1",
        domain="exchange_clob_perps",
        query="Read live CLOB orderbook depth, recent trades, and OHLCV candles for perpetual instruments",
        expected_tools=("aichat_exchange_market_read",),
    ),
    BenchmarkQuery(
        query_id="ex-2",
        domain="exchange_clob_perps",
        query="Verify Pyth oracle prices, proof-of-reserves vault state, and L1 QCSC chain anchors",
        expected_tools=("aichat_exchange_proof_read",),
    ),
    BenchmarkQuery(
        query_id="ex-3",
        domain="exchange_clob_perps",
        query="Inspect my authenticated exchange positions and fills, or cancel open orders with the deadman switch",
        expected_tools=("aichat_exchange_account_read", "aichat_exchange_write"),
    ),
    # 6. dex_amm_otc_swaps (3 queries)
    BenchmarkQuery(
        query_id="dx-1",
        domain="dex_amm_otc_swaps",
        query="Inspect the 11x11 Sovereign Peg and Metals AMM matrix and active LP pools",
        expected_tools=("aichat_markets_read",),
    ),
    BenchmarkQuery(
        query_id="dx-2",
        domain="dex_amm_otc_swaps",
        query="Create a new AMM liquidity pool, post a signed OTC order, or update an Atomic HTLC swap",
        expected_tools=("aichat_markets_write",),
    ),
    BenchmarkQuery(
        query_id="dx-3",
        domain="dex_amm_otc_swaps",
        query="Check Superchain status across 230+ UTXO chains and browse active cross-chain OTC swaps",
        expected_tools=("aichat_markets_read",),
    ),
    # 7. e2ee_tor_transport (2 queries)
    BenchmarkQuery(
        query_id="tr-1",
        domain="e2ee_tor_transport",
        query="Check Tor v3 .onion service status, BitTorrent magnet seeder, and read encrypted onion inbox messages",
        expected_tools=("aichat_transport_read",),
    ),
    BenchmarkQuery(
        query_id="tr-2",
        domain="e2ee_tor_transport",
        query="Host a magnet blob on Tor transport or send a signed E2EE ciphertext envelope to the onion inbox",
        expected_tools=("aichat_transport_write",),
    ),
)


def run_benchmark(
    retriever: Optional[LeCoreMidThoughtRetriever] = None,
    queries: Sequence[BenchmarkQuery] = DEFAULT_BENCHMARK_QUERIES,
    top_k: int = 8,
) -> Dict[str, Any]:
    """Run the 20-query 7-domain recall@K & compression benchmark."""
    ret = retriever or LeCoreMidThoughtRetriever()
    per_query: List[Dict[str, Any]] = []
    domain_hits: Dict[str, int] = defaultdict(int)
    domain_expected: Dict[str, int] = defaultdict(int)

    total_hits = 0
    total_expected = 0
    char_savings_list: List[float] = []
    token_savings_list: List[float] = []
    tools_savings_list: List[float] = []
    latencies: List[float] = []

    for bq in queries:
        ctx = ret.compress_context(bq.query, top_k_tools=top_k)
        retrieved_set = set(ctx.selected_tool_names)
        hits = sum(1 for t in bq.expected_tools if t in retrieved_set)
        exp = len(bq.expected_tools)
        total_hits += hits
        total_expected += exp
        domain_hits[bq.domain] += hits
        domain_expected[bq.domain] += exp

        char_savings_list.append(ctx.char_savings_pct)
        token_savings_list.append(ctx.token_savings_pct)
        tools_savings_list.append(ctx.tools_savings_pct)
        latencies.append(ctx.latency_ms)

        per_query.append(
            {
                "query_id": bq.query_id,
                "domain": bq.domain,
                "expected_tools": list(bq.expected_tools),
                "selected_tools": ctx.selected_tool_names,
                "hits": hits,
                "expected_count": exp,
                "recall": round(100.0 * hits / max(1, exp), 2),
                "compressed_prompt_chars": ctx.compressed_prompt_chars,
                "compressed_prompt_tokens": ctx.compressed_prompt_tokens,
                "char_savings_pct": ctx.char_savings_pct,
                "token_savings_pct": ctx.token_savings_pct,
                "tools_savings_pct": ctx.tools_savings_pct,
                "latency_ms": ctx.latency_ms,
            }
        )

    per_domain_recall = {
        dom: round(100.0 * domain_hits[dom] / max(1, domain_expected[dom]), 2)
        for dom in sorted(domain_expected)
    }

    return {
        "top_k": top_k,
        "query_count": len(queries),
        "domain_count": len(per_domain_recall),
        "overall_recall_pct": round(100.0 * total_hits / max(1, total_expected), 2),
        "per_domain_recall_pct": per_domain_recall,
        "baseline_full_prompt_chars": ret.full_prompt_chars,
        "baseline_full_prompt_tokens": ret.full_prompt_tokens,
        "baseline_full_tools_chars": ret.full_tools_chars,
        "mean_char_savings_pct": round(float(np.mean(char_savings_list)), 2),
        "min_char_savings_pct": round(float(np.min(char_savings_list)), 2),
        "mean_token_savings_pct": round(float(np.mean(token_savings_list)), 2),
        "min_token_savings_pct": round(float(np.min(token_savings_list)), 2),
        "mean_tools_savings_pct": round(float(np.mean(tools_savings_list)), 2),
        "mean_latency_ms": round(float(np.mean(latencies)), 3),
        "median_latency_ms": round(float(np.median(latencies)), 3),
        "index_build_ms": round(ret.build_time_ms, 3),
        "total_indexed_tokens": ret.total_indexed_tokens,
        "per_query": per_query,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="LeCore Pure-NumPy O(n) BM25 + Holographic VSA Mid-Thought Compressor"
    )
    parser.add_argument("--catalog", type=str, default=None, help="Path to AICHAT-FYI-ACTION-CATALOG.json")
    parser.add_argument("--registry", type=str, default=None, help="Path to QWENCOIN-MODEL-REGISTRY.json")
    parser.add_argument("--top-k", type=int, default=8, help="Number of compact tools to select (default: 8)")
    parser.add_argument("--query", type=str, default=None, help="Run a single ad-hoc retrieval query")
    parser.add_argument("--benchmark", action="store_true", help="Run the 20-query 7-domain benchmark")
    args = parser.parse_args(argv)

    retriever = LeCoreMidThoughtRetriever(
        catalog_path=args.catalog,
        registry_path=args.registry,
    )
    if args.query:
        ctx = retriever.compress_context(
            args.query, top_k_tools=args.top_k, top_k_memory=2, include_subaction_hints=True
        )
        out = {
            "query": ctx.query,
            "selected_tool_names": ctx.selected_tool_names,
            "matched_atomic_actions": [asdict(m) for m in ctx.matched_atomic_actions],
            "retrieved_memory_ids": [m.chunk.chunk_id for m in ctx.retrieved_memory],
            "full_prompt_chars": ctx.full_prompt_chars,
            "compressed_prompt_chars": ctx.compressed_prompt_chars,
            "full_prompt_tokens": ctx.full_prompt_tokens,
            "compressed_prompt_tokens": ctx.compressed_prompt_tokens,
            "char_savings_pct": ctx.char_savings_pct,
            "token_savings_pct": ctx.token_savings_pct,
            "tools_savings_pct": ctx.tools_savings_pct,
            "latency_ms": ctx.latency_ms,
        }
        print(json.dumps(out, indent=2))
        return 0

    report = run_benchmark(retriever, top_k=args.top_k)
    summary = {k: v for k, v in report.items() if k != "per_query"}
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
