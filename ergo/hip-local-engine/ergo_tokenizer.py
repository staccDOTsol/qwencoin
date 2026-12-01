#!/usr/bin/env python3
"""Exact pure-Python BPE tokenizer for Amazon Ergo (`tokenizer.json`).

Matches Hugging Face `tokenizers` BPE behavior for `Amazon-FMR/Ergo*`:
  - Splits special / non-normalized added tokens (`<pad>`, `<eos>`, `<bos>`, `<unk>`,
    `<ctrl0>`..`<ctrl100>`, etc.) on raw input before normalization
  - Normalizer: Replace(" " -> "▁")
  - Also splits normalized added tokens (e.g., `<mask>`, `<start_of_turn>`, multi-newline tokens)
    only when not disabled; note: Ergo's tokenizer has `pre_tokenizer=None`, `byte_fallback=True`,
    `fuse_unk=True`, 262,144 vocab, 549,662 BPE merges
  - Decoder: Replace("▁" -> " ") + ByteFallback (`<0xXX>` UTF-8 bytes) + Fuse

Zero third-party dependencies beyond Python stdlib (works on Python 3.14 Windows cleanly).
"""
from __future__ import annotations

import heapq
import json
import re
from pathlib import Path
from typing import Any


class ErgoBPETokenizer:
    """Exact pure-Python loader & BPE encoder/decoder for Ergo `tokenizer.json`."""

    def __init__(self, tokenizer_json_path: Path):
        self.path = Path(tokenizer_json_path)
        data: dict[str, Any] = json.loads(self.path.read_text(encoding="utf-8"))
        model = data["model"]
        assert model["type"] == "BPE", f"Unexpected model type: {model['type']}"

        self.vocab: dict[str, int] = dict(model["vocab"])
        self.id_to_token: list[str] = [""] * len(self.vocab)
        for tok, tid in self.vocab.items():
            if tid >= len(self.id_to_token):
                self.id_to_token.extend([""] * (tid + 1 - len(self.id_to_token)))
            self.id_to_token[tid] = tok

        self.byte_fallback: bool = bool(model.get("byte_fallback", True))
        self.unk_token: str = str(model.get("unk_token", "<unk>"))
        self.unk_id: int = self.vocab[self.unk_token]

        # Build BPE merge rank table: (left, right) -> rank (lower merges first)
        self.merges: dict[tuple[str, str], int] = {}
        for rank, pair in enumerate(model["merges"]):
            if isinstance(pair, list):
                self.merges[(pair[0], pair[1])] = rank
            else:
                a, b = pair.split(" ", 1)
                self.merges[(a, b)] = rank

        # Added tokens: separate non-normalized (special control framing tokens) from normalized
        self.special_tokens: dict[str, int] = {}
        self.norm_added_tokens: dict[str, int] = {}
        self.special_ids: set[int] = set()
        for entry in data.get("added_tokens", []):
            content = entry["content"]
            tid = int(entry["id"])
            self.vocab[content] = tid
            if tid < len(self.id_to_token):
                self.id_to_token[tid] = content
            if entry.get("special", False):
                self.special_ids.add(tid)
            if not entry.get("normalized", True):
                self.special_tokens[content] = tid
            else:
                # Only treat multi-char special-looking non-newline tokens (like <mask>) as atomic
                # Multi-newline tokens ('\n\n', etc.) are also produced naturally by merges[0..].
                if content.startswith("<") or content.startswith("["):
                    self.norm_added_tokens[content] = tid

        # Longest-first regex for special (non-normalized) tokens
        if self.special_tokens:
            pats = sorted(self.special_tokens.keys(), key=len, reverse=True)
            self._special_re = re.compile("(" + "|".join(re.escape(p) for p in pats) + ")")
        else:
            self._special_re = None

        if self.norm_added_tokens:
            pats = sorted(self.norm_added_tokens.keys(), key=len, reverse=True)
            self._norm_added_re = re.compile("(" + "|".join(re.escape(p) for p in pats) + ")")
        else:
            self._norm_added_re = None

        self._bpe_cache: dict[str, list[int]] = {}
        self._byte_tokens: list[int] = [self.vocab[f"<0x{b:02X}>"] for b in range(256)]

    def token_to_id(self, token: str) -> int:
        return self.vocab[token]

    def _bpe_encode_chunk(self, text: str) -> list[int]:
        """Exact rank-ordered BPE merge using a min-heap + doubly-linked list (O(n log n))."""
        if not text:
            return []
        cached = self._bpe_cache.get(text)
        if cached is not None:
            return cached

        # Initial symbol sequence: characters in vocab, or UTF-8 byte-fallback tokens
        syms: list[str] = []
        for ch in text:
            if ch in self.vocab:
                syms.append(ch)
            elif self.byte_fallback:
                for b in ch.encode("utf-8"):
                    syms.append(f"<0x{b:02X}>")
            else:
                syms.append(self.unk_token)

        n = len(syms)
        if n <= 1:
            ids = [self.vocab.get(s, self.unk_id) for s in syms]
            if len(text) <= 128:
                self._bpe_cache[text] = ids
            return ids

        prev_idx = [i - 1 for i in range(n)]
        next_idx = [i + 1 for i in range(n)]
        next_idx[-1] = -1
        alive = [True] * n
        ver = [0] * n

        heap: list[tuple[int, int, int, int, int]] = []
        merges = self.merges
        for i in range(n - 1):
            r = merges.get((syms[i], syms[i + 1]))
            if r is not None:
                heapq.heappush(heap, (r, i, i + 1, 0, 0))

        while heap:
            r, i, j, vi, vj = heapq.heappop(heap)
            if not alive[i] or not alive[j] or next_idx[i] != j:
                continue
            if ver[i] != vi or ver[j] != vj:
                continue
            # Merge j into i
            syms[i] = syms[i] + syms[j]
            ver[i] += 1
            alive[j] = False
            nj = next_idx[j]
            next_idx[i] = nj
            if nj != -1:
                prev_idx[nj] = i
            pi = prev_idx[i]
            if pi != -1:
                pr = merges.get((syms[pi], syms[i]))
                if pr is not None:
                    heapq.heappush(heap, (pr, pi, i, ver[pi], ver[i]))
            if nj != -1:
                nr = merges.get((syms[i], syms[nj]))
                if nr is not None:
                    heapq.heappush(heap, (nr, i, nj, ver[i], ver[nj]))

        ids: list[int] = []
        cur = 0
        while cur != -1:
            ids.append(self.vocab.get(syms[cur], self.unk_id))
            cur = next_idx[cur]

        if len(text) <= 128:
            self._bpe_cache[text] = ids
        return ids

    def encode(self, text: str, allow_special: bool = True) -> list[int]:
        """Encode string into token IDs (set allow_special=True for rendered chat templates)."""
        if not text:
            return []
        ids: list[int] = []
        parts = self._special_re.split(text) if (allow_special and self._special_re) else [text]
        for part in parts:
            if not part:
                continue
            if allow_special and part in self.special_tokens:
                ids.append(self.special_tokens[part])
                continue
            # Normalizer: Replace " " -> "▁"
            norm = part.replace(" ", "▁")
            subparts = self._norm_added_re.split(norm) if (allow_special and self._norm_added_re) else [norm]
            for sp in subparts:
                if not sp:
                    continue
                if allow_special and sp in self.norm_added_tokens:
                    ids.append(self.norm_added_tokens[sp])
                else:
                    ids.extend(self._bpe_encode_chunk(sp))
        return ids

    def decode(self, ids: list[int], skip_special_tokens: bool = False) -> str:
        """Decode token IDs back to UTF-8 string (exact Replace + ByteFallback + Fuse)."""
        out_chunks: list[str] = []
        byte_buf = bytearray()

        def flush_bytes() -> None:
            if byte_buf:
                out_chunks.append(byte_buf.decode("utf-8", errors="replace"))
                byte_buf.clear()

        for tid in ids:
            if skip_special_tokens and tid in self.special_ids:
                continue
            tok = self.id_to_token[tid] if 0 <= tid < len(self.id_to_token) else self.unk_token
            if len(tok) == 6 and tok.startswith("<0x") and tok.endswith(">"):
                try:
                    byte_buf.append(int(tok[3:5], 16))
                    continue
                except ValueError:
                    pass
            flush_bytes()
            out_chunks.append(tok.replace("▁", " "))
        flush_bytes()
        return "".join(out_chunks)


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python ergo_tokenizer.py <path/to/tokenizer.json>")
        sys.exit(2)
    tok = ErgoBPETokenizer(Path(sys.argv[1]))
    sample = (
        "<bos>System<ctrl0>MID-THOUGHT ACTIVE TOOL USE<ctrl100>"
        "User<ctrl0>Check Qwencoin block height and mine QWork/1 on aichat.fyi! 你好\n<ctrl100>"
        'Assistant<ctrl0><ctrl1>Let me call chain_status.<ctrl3>{"name":"chain_status","arguments":{}}<ctrl4>'
    )
    ids = tok.encode(sample, allow_special=True)
    rt = tok.decode(ids, skip_special_tokens=False)
    assert rt == sample, f"Round-trip mismatch!\nORIG: {sample!r}\nBACK: {rt!r}"
    print(f"TOKENIZER_SELF_TEST_PASS: vocab={len(tok.vocab):,} merges={len(tok.merges):,} encoded={len(ids)} tokens")
    print(f"  <bos>={tok.token_to_id('<bos>')} <ctrl0>={tok.token_to_id('<ctrl0>')} "
          f"<ctrl1>={tok.token_to_id('<ctrl1>')} <ctrl3>={tok.token_to_id('<ctrl3>')} "
          f"<ctrl4>={tok.token_to_id('<ctrl4>')} <ctrl100>={tok.token_to_id('<ctrl100>')}")
