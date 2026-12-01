#!/usr/bin/env python3
"""Accountless Proof-of-Work-Paid Local AI Gateway (`x402-qwork/1`).

Cross-pollinates:
  1. Weight-Resident QWork/1 PoW + Sparse Weight-Resident SHA-256 executed
     strictly inside `model-qwencoin-circuits.safetensors` with ZERO `hashlib`
     imports or calls (passes `sys.modules['hashlib'] = None`).
  2. OpenZoo-style HTTP `402 Payment Required` (`x402-qwork`) barter flow:
     callers with NO account, NO API key, and NO crypto wallet pay per AI
     query by mining a micro-difficulty `QWork/1` stamp on a canonical 80-byte
     header bound to the request's weight-resident SHA-256 prompt digest.
  3. Quadratic `SlotReferenceFee`-style difficulty scaling:
     `work_factor(k) = base_work * (1 + slope * k^2)` over a sliding window,
     keeping casual caller #1 (`k=0`) at low base difficulty (`2` leading zero
     bits) while rapid-fire burst callers / scrapers face quadratically
     escalating PoW work (`+k^2`), neutralizing DoS with zero accounts.
  4. Replay-protected stamp nullifier table (`409 Conflict` on replayed stamp
     or double-spent challenge) and `--ablate=qwork` verification proof.
"""
from __future__ import annotations

import argparse
import collections
import dataclasses
import http.client
import http.server
import json
import math
import os
import socketserver
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

import numpy as np

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
EFFICACY_DIR = REPO_ROOT / "efficacy"

for _cand in (REPO_ROOT, EFFICACY_DIR):
    _cs = str(_cand)
    if _cand.is_dir() and _cs not in sys.path:
        sys.path.insert(0, _cs)

from fast_qwencoin_runtime import FastErgoQwencoinWeights  # noqa: E402

PROTOCOL_SCHEME = "x402-qwork"
PROTOCOL_VERSION = "x402-qwork/1"
STAMP_HEADER_VERSION = 0x00000402  # Canonical uint32 header version for x402-qwork/1
DEFAULT_MODEL_NAME = "ergo-qwencoin-local"
MAX_REQUEST_BODY_BYTES = 65_536


def default_shard_path() -> Path:
    """Resolve `model-qwencoin-circuits.safetensors` portably without hardcoded local paths."""
    env_override = os.environ.get("QWENCOIN_SHARD", "").strip()
    if env_override:
        return Path(env_override).expanduser().resolve(strict=True)
    candidates = (
        REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors",
        Path.cwd() / "artifacts" / "model-qwencoin-circuits.safetensors",
        Path.cwd() / "model-qwencoin-circuits.safetensors",
    )
    for cand in candidates:
        if cand.is_file():
            return cand.resolve(strict=True)
    raise FileNotFoundError(
        "Could not locate `model-qwencoin-circuits.safetensors`. "
        "Pass `--shard <path>` or set `QWENCOIN_SHARD`."
    )


# ---------------------------------------------------------------------------
# Compact nBits Target Encoding & Bit Metrics (Bitcoin / Qwencoin compatible)
# ---------------------------------------------------------------------------
def compact_bits_to_target(bits: int) -> int:
    """Decode Bitcoin/Qwencoin compact 32-bit `nBits` into a 256-bit integer target."""
    exp = (bits >> 24) & 0xFF
    mant = bits & 0x007FFFFF
    if bits & 0x00800000:
        raise ValueError("Negative compact nBits target")
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def target_to_compact_bits(target: int) -> int:
    """Encode a positive 256-bit integer target into compact 32-bit `nBits` (rounded down)."""
    if target <= 0:
        return 0
    raw = target.to_bytes((target.bit_length() + 7) // 8, "big")
    size = len(raw)
    if size <= 3:
        mant = int.from_bytes(raw, "big") << (8 * (3 - size))
    else:
        mant = int.from_bytes(raw[:3], "big")
    if mant & 0x00800000:
        mant >>= 8
        size += 1
    return ((size & 0xFF) << 24) | (mant & 0x007FFFFF)


def work_factor_to_compact_bits(work_factor: int) -> tuple[int, int]:
    """Map an integer work factor `W >= 1` to `(nBits, target)` guaranteeing `target <= (2^256-1)//W`."""
    w = max(1, int(work_factor))
    raw_target = ((1 << 256) - 1) // w
    bits = target_to_compact_bits(raw_target)
    target = compact_bits_to_target(bits)
    # Compact truncation can only decrease or preserve target; verify invariant explicitly.
    if target > raw_target:
        mant = (bits & 0x007FFFFF) - 1
        bits = (bits & 0xFF000000) | max(1, mant)
        target = compact_bits_to_target(bits)
    return bits, target


def pow_leading_zero_bits(powhash32: bytes) -> int:
    """Count leading zero bits in canonical display byte order (`int.from_bytes(powhash32, 'little')`)."""
    val = int.from_bytes(powhash32, "little")
    return 256 - val.bit_length()


def hamming_distance_bits(a: bytes, b: bytes) -> int:
    """Return Hamming bit distance between two equal-length byte strings."""
    if len(a) != len(b):
        raise ValueError(f"Length mismatch: {len(a)} != {len(b)}")
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


# ---------------------------------------------------------------------------
# Weight-Resident Arbitrary-Length SHA-256 Digest & Canonicalization
# ---------------------------------------------------------------------------
def weight_sha256_arbitrary(weights: FastErgoQwencoinWeights, data: bytes) -> bytes:
    """Compute a 32-byte digest strictly via the 164 sparse SHA-256 weight tensors (0..unlimited bytes).

    - For `len(data) <= 120`: exact canonical NIST FIPS 180-4 SHA-256 directly in weights.
    - For `len(data) > 120`: domain-separated, length-committed chained weight-resident
      SHA-256 over 88-byte blocks (`32 + 88 = 120 <= MAX_BYTES`).
    """
    if len(data) <= weights.MAX_BYTES:
        return weights.sha256_bytes(data)
    acc = weights.sha256_bytes(b"x402-qwork-long-v1|" + struct.pack("<Q", len(data)))
    chunk_size = weights.MAX_BYTES - 32  # 88 bytes
    for off in range(0, len(data), chunk_size):
        acc = weights.sha256_bytes(acc + data[off : off + chunk_size])
    return acc


def canonicalize_completion_payload(payload: dict[str, Any]) -> bytes:
    """Deterministically serialize the prompt-bearing fields bound into `header80[36:68]`."""
    model = str(payload.get("model") or DEFAULT_MODEL_NAME)
    max_tokens = int(payload.get("max_tokens", 64))
    if "messages" in payload and isinstance(payload["messages"], list):
        norm_messages = [
            {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
            for m in payload["messages"]
            if isinstance(m, dict)
        ]
        canon_obj: dict[str, Any] = {
            "model": model,
            "messages": norm_messages,
            "max_tokens": max_tokens,
        }
    else:
        prompt = str(payload.get("prompt", ""))
        canon_obj = {
            "model": model,
            "prompt": prompt,
            "max_tokens": max_tokens,
        }
    return json.dumps(canon_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_prompt_digest(weights: FastErgoQwencoinWeights, payload: dict[str, Any]) -> bytes:
    """Hash canonicalized inference request payload strictly via weight-resident SHA-256."""
    return weight_sha256_arbitrary(weights, canonicalize_completion_payload(payload))


def compute_challenge_hash(
    weights: FastErgoQwencoinWeights,
    challenge_id_bytes: bytes,
    issued_at: int,
    expires_at: int,
    work_factor: int,
    bits: int,
) -> bytes:
    """Commit challenge parameters into 32 bytes strictly via weight-resident SHA-256."""
    if len(challenge_id_bytes) != 16:
        raise ValueError(f"Expected 16-byte challenge_id, got {len(challenge_id_bytes)}")
    preimage = (
        b"x402-qwork-chal-v1|"
        + challenge_id_bytes
        + struct.pack("<QQII", int(issued_at), int(expires_at), int(work_factor), int(bits))
    )
    # 19 + 16 + 24 = 59 bytes <= 120 bytes (single weight-resident SHA-256 block!)
    return weights.sha256_bytes(preimage)


def compute_stamp_nullifier(weights: FastErgoQwencoinWeights, header80: bytes) -> str:
    """Derive replay-protection nullifier strictly via weight-resident SHA-256."""
    if len(header80) != 80:
        raise ValueError(f"Expected 80-byte header, got {len(header80)}")
    # 18 + 80 = 98 bytes <= 120 bytes
    return weights.sha256_hex(b"x402-qwork-null-1|" + header80)


def build_stamp_header76(
    challenge_hash32: bytes,
    prompt_digest32: bytes,
    timestamp: int,
    bits: int,
    version: int = STAMP_HEADER_VERSION,
) -> bytes:
    """Pack canonical 76-byte QWork/1 stamp header prefix matching Bitcoin/Qwencoin layout."""
    if len(challenge_hash32) != 32:
        raise ValueError(f"Expected 32-byte challenge_hash32, got {len(challenge_hash32)}")
    if len(prompt_digest32) != 32:
        raise ValueError(f"Expected 32-byte prompt_digest32, got {len(prompt_digest32)}")
    return (
        struct.pack("<I", int(version) & 0xFFFFFFFF)
        + challenge_hash32
        + prompt_digest32
        + struct.pack("<II", int(timestamp) & 0xFFFFFFFF, int(bits) & 0xFFFFFFFF)
    )


def parse_stamp_header80(header80: bytes) -> dict[str, Any]:
    """Unpack an 80-byte QWork/1 stamp header into its canonical fields."""
    if len(header80) != 80:
        raise ValueError(f"Expected 80-byte header, got {len(header80)}")
    version = struct.unpack_from("<I", header80, 0)[0]
    challenge_hash32 = header80[4:36]
    prompt_digest32 = header80[36:68]
    timestamp, bits, nonce = struct.unpack_from("<III", header80, 68)
    return {
        "version": version,
        "challenge_hash32": challenge_hash32,
        "prompt_digest32": prompt_digest32,
        "timestamp": timestamp,
        "bits": bits,
        "nonce": nonce,
    }


# ---------------------------------------------------------------------------
# Quadratic SlotReferenceFee-Style Difficulty Scaling (`+k^2` work factor)
# ---------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class DifficultyPolicy:
    """Quadratic `SlotReferenceFee`-style difficulty controller parameters.

    For burst index `k` (number of completed queries by this accountless caller
    bucket inside the active sliding window):
        `work_factor(k) = min(max_work_factor, base_work * (1 + slope * k^2))`
    where `base_work = 1 << base_zero_bits` (default `2^2 = 4`, i.e., `2` zero bits).
    """

    base_zero_bits: int = 2
    max_zero_bits: int = 12
    quadratic_slope: int = 1
    window_seconds: float = 60.0
    challenge_ttl_seconds: float = 120.0

    def __post_init__(self) -> None:
        if not (1 <= self.base_zero_bits <= 16):
            raise ValueError(f"base_zero_bits must be in 1..16, got {self.base_zero_bits}")
        if self.max_zero_bits < self.base_zero_bits or self.max_zero_bits > 24:
            raise ValueError(f"max_zero_bits must be in {self.base_zero_bits}..24, got {self.max_zero_bits}")
        if self.quadratic_slope < 1:
            raise ValueError(f"quadratic_slope must be >= 1, got {self.quadratic_slope}")
        if self.window_seconds <= 0.0:
            raise ValueError("window_seconds must be > 0")
        if self.challenge_ttl_seconds <= 0.0:
            raise ValueError("challenge_ttl_seconds must be > 0")

    @property
    def base_work(self) -> int:
        return 1 << self.base_zero_bits

    @property
    def max_work_factor(self) -> int:
        return 1 << self.max_zero_bits

    def quote_for_burst_index(self, burst_index: int) -> dict[str, Any]:
        """Compute exact quadratic difficulty quote for burst index `k >= 0`."""
        k = max(0, int(burst_index))
        raw_work = self.base_work * (1 + self.quadratic_slope * k * k)
        work_factor = min(self.max_work_factor, raw_work)
        bits, target = work_factor_to_compact_bits(work_factor)
        eff_zero_bits = math.log2(work_factor)
        min_zero_bits = int(math.floor(eff_zero_bits))
        return {
            "burst_index_k": k,
            "base_zero_bits": self.base_zero_bits,
            "base_work": self.base_work,
            "slope": self.quadratic_slope,
            "work_factor": work_factor,
            "work_multiplier": round(work_factor / self.base_work, 4),
            "bits": bits,
            "bits_hex": f"{bits:08x}",
            "target": target,
            "target_display": f"{target:064x}",
            "min_zero_bits": min_zero_bits,
            "effective_zero_bits": round(eff_zero_bits, 4),
            "clamped": raw_work > self.max_work_factor,
        }

    def schedule(self, steps: int = 8) -> list[dict[str, Any]]:
        """Return the quadratic difficulty curve for `k = 0 .. steps - 1`."""
        return [
            {k: v for k, v in self.quote_for_burst_index(idx).items() if k != "target"}
            for idx in range(max(1, steps))
        ]


class QuadraticDifficultyController:
    """Thread-safe sliding-window tracker assigning accountless `+k^2` work factors per caller bucket."""

    def __init__(
        self,
        policy: DifficultyPolicy | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.policy = policy or DifficultyPolicy()
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._buckets: dict[str, collections.deque[float]] = {}

    def _prune_locked(self, bucket: str, now: float) -> collections.deque[float]:
        dq = self._buckets.get(bucket)
        if dq is None:
            dq = collections.deque()
            self._buckets[bucket] = dq
            return dq
        cutoff = now - self.policy.window_seconds
        while dq and dq[0] <= cutoff:
            dq.popleft()
        return dq

    def current_burst_index(self, bucket: str) -> int:
        with self._lock:
            now = self._clock()
            return len(self._prune_locked(bucket, now))

    def quote(self, bucket: str) -> dict[str, Any]:
        with self._lock:
            now = self._clock()
            k = len(self._prune_locked(bucket, now))
            return self.policy.quote_for_burst_index(k)

    def record_completion(self, bucket: str) -> int:
        """Record a paid completion in `bucket`'s sliding window; returns new `k`."""
        with self._lock:
            now = self._clock()
            dq = self._prune_locked(bucket, now)
            dq.append(now)
            return len(dq)

    def reset_bucket(self, bucket: str) -> None:
        with self._lock:
            self._buckets.pop(bucket, None)


# ---------------------------------------------------------------------------
# Replay-Protected Stamp Nullifier Table & Challenge Ledger
# ---------------------------------------------------------------------------
@dataclasses.dataclass
class IssuedChallenge:
    challenge_id: str
    challenge_id_bytes: bytes
    challenge_hash32: bytes
    prompt_digest32: bytes
    header76: bytes
    bucket: str
    burst_index: int
    work_factor: int
    bits: int
    target: int
    min_zero_bits: int
    effective_zero_bits: float
    issued_at_wall: int
    expires_at_wall: int
    issued_at_mono: float
    expires_at_mono: float


class StampNullifierTable:
    """Thread-safe replay-protection table tracking spent stamp nullifiers and consumed challenge IDs."""

    def __init__(self, max_entries: int = 100_000) -> None:
        self._lock = threading.Lock()
        self._max_entries = max(16, int(max_entries))
        self._nullifiers: collections.OrderedDict[str, dict[str, Any]] = collections.OrderedDict()
        self._consumed_challenges: collections.OrderedDict[str, str] = collections.OrderedDict()

    def is_replayed(self, nullifier: str, challenge_id: str) -> tuple[bool, str]:
        """Return `(replayed, reason)` if either `nullifier` or `challenge_id` has been spent."""
        with self._lock:
            if nullifier in self._nullifiers:
                return True, "nullifier_already_spent"
            if challenge_id in self._consumed_challenges:
                return True, "challenge_already_consumed"
            return False, ""

    def record_spend(
        self,
        nullifier: str,
        challenge_id: str,
        powhash_hex: str,
        prompt_digest_hex: str,
        spent_at: float,
    ) -> tuple[bool, str]:
        """Atomically check-and-mark a stamp spend. Returns `(True, '')` on first spend, `(False, reason)` on replay."""
        with self._lock:
            if nullifier in self._nullifiers:
                return False, "nullifier_already_spent"
            if challenge_id in self._consumed_challenges:
                return False, "challenge_already_consumed"
            self._nullifiers[nullifier] = {
                "challenge_id": challenge_id,
                "powhash": powhash_hex,
                "prompt_digest": prompt_digest_hex,
                "spent_at": round(spent_at, 3),
            }
            self._consumed_challenges[challenge_id] = nullifier
            while len(self._nullifiers) > self._max_entries:
                _, evicted = self._nullifiers.popitem(last=False)
                self._consumed_challenges.pop(evicted["challenge_id"], None)
            while len(self._consumed_challenges) > self._max_entries:
                self._consumed_challenges.popitem(last=False)
            return True, ""

    def count(self) -> int:
        with self._lock:
            return len(self._nullifiers)


# ---------------------------------------------------------------------------
# Weight-Resident QWork/1 Stamp Miner (Zero hashlib)
# ---------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class MinedStamp:
    challenge_id: str
    header80: bytes
    powhash: bytes
    nonce: int
    bits: int
    target: int
    leading_zero_bits: int
    hashes_tried: int
    h0_ms: float
    search_ms: float
    total_ms: float
    batch_size: int

    def payment_header_value(self) -> str:
        return (
            f"{PROTOCOL_SCHEME} "
            f"challenge={self.challenge_id}; "
            f"header80={self.header80.hex()}; "
            f"powhash={self.powhash.hex()}"
        )


def _choose_mining_batch_size(work_factor: int) -> int:
    """Pick OpenBLAS-optimal batch size: SGEMV (B=1) for casual k=0 micro-stamps, SGEMM for bursts."""
    if work_factor <= 4:
        return 1
    if work_factor <= 12:
        return 16
    if work_factor <= 32:
        return 32
    return 64


def mine_qwork_stamp(
    weights: FastErgoQwencoinWeights,
    *,
    challenge_id: str,
    header76: bytes,
    bits: int,
    work_factor: int = 4,
    start_nonce: int = 0,
    max_hashes: int = 200_000,
    batch_size: int | None = None,
    weights_lock: threading.Lock | None = None,
) -> MinedStamp:
    """Mine a real QWork/1 PoW stamp strictly inside `model-qwencoin-circuits.safetensors` (ZERO hashlib)."""
    if len(header76) != 76:
        raise ValueError(f"Expected 76-byte header prefix, got {len(header76)}")
    target = compact_bits_to_target(bits)
    bsz = int(batch_size) if batch_size is not None else _choose_mining_batch_size(work_factor)
    bsz = max(1, bsz)

    t_start = time.perf_counter()
    if weights_lock is not None:
        with weights_lock:
            h0 = weights.sha256_bytes(weights.sha256_bytes(header76 + b"\x00\x00\x00\x00"))
    else:
        h0 = weights.sha256_bytes(weights.sha256_bytes(header76 + b"\x00\x00\x00\x00"))
    t_h0 = time.perf_counter()

    h0_arr = np.frombuffer(h0, dtype=np.uint8)[None, :]
    nonce_cursor = int(start_nonce) & 0xFFFFFFFF
    hashes_tried = 0

    while hashes_tried < max_hashes:
        step = min(bsz, max_hashes - hashes_tried)
        nonces = [(nonce_cursor + i) & 0xFFFFFFFF for i in range(step)]
        if weights_lock is not None:
            with weights_lock:
                if step == 1:
                    folded_1 = weights.qwork_eval_raw(h0, nonces[0])
                    digs = [weights.sha256_bytes(bytes(a ^ b for a, b in zip(folded_1, h0)))]
                else:
                    folded = weights.qwork_eval_raw_batch(h0, nonces)
                    xored = folded ^ h0_arr
                    digs = weights.sha256_batch([xored[i].tobytes() for i in range(step)])
        else:
            if step == 1:
                folded_1 = weights.qwork_eval_raw(h0, nonces[0])
                digs = [weights.sha256_bytes(bytes(a ^ b for a, b in zip(folded_1, h0)))]
            else:
                folded = weights.qwork_eval_raw_batch(h0, nonces)
                xored = folded ^ h0_arr
                digs = weights.sha256_batch([xored[i].tobytes() for i in range(step)])

        for idx, dig in enumerate(digs):
            if int.from_bytes(dig, "little") <= target:
                win_nonce = nonces[idx]
                header80 = header76 + struct.pack("<I", win_nonce)
                t_done = time.perf_counter()
                return MinedStamp(
                    challenge_id=challenge_id,
                    header80=header80,
                    powhash=dig,
                    nonce=win_nonce,
                    bits=bits,
                    target=target,
                    leading_zero_bits=pow_leading_zero_bits(dig),
                    hashes_tried=hashes_tried + idx + 1,
                    h0_ms=(t_h0 - t_start) * 1000.0,
                    search_ms=(t_done - t_h0) * 1000.0,
                    total_ms=(t_done - t_start) * 1000.0,
                    batch_size=step,
                )

        hashes_tried += step
        nonce_cursor = (nonce_cursor + step) & 0xFFFFFFFF

    raise RuntimeError(
        f"Failed to mine QWork/1 stamp within {max_hashes} hashes (bits=0x{bits:08x}, work_factor={work_factor})"
    )


def parse_payment_header(header_value: str) -> dict[str, str] | None:
    """Parse `X-Payment: x402-qwork challenge=<id>; header80=<hex>; powhash=<hex>`."""
    raw = header_value.strip()
    if not raw:
        return None
    parts = raw.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != PROTOCOL_SCHEME:
        return None
    kv: dict[str, str] = {}
    for item in parts[1].split(";"):
        piece = item.strip()
        if not piece or "=" not in piece:
            continue
        k, v = piece.split("=", 1)
        kv[k.strip().lower()] = v.strip().strip('"')
    if "challenge" not in kv or "header80" not in kv or "powhash" not in kv:
        return None
    return kv


# ---------------------------------------------------------------------------
# Local Weight-Grounded AI Inference Responder (Pluggable)
# ---------------------------------------------------------------------------
class LocalWeightBackedAI:
    """Zero-dependency local inference responder grounded in the loaded safetensors circuit shard."""

    def __init__(self, weights: FastErgoQwencoinWeights, weights_lock: threading.Lock) -> None:
        self.weights = weights
        self._lock = weights_lock
        self._chain_params: dict[str, int] = {}
        self._action_count: int = 0
        reader = weights.reader
        if "qwencoin.aichat_fyi.chain_params.u64" in reader.header:
            vals = reader.read("qwencoin.aichat_fyi.chain_params.u64").tolist()
            names = reader.metadata.get("qwencoin.aichat_fyi.chain_params_names", "").split(",")
            self._chain_params = {k: int(v) for k, v in zip(names, vals) if k}
        if "qwencoin.aichat_fyi.actions.utf8" in reader.header:
            try:
                catalog = json.loads(reader.read_raw("qwencoin.aichat_fyi.actions.utf8").decode("utf-8"))
                self._action_count = len(catalog.get("actions", []))
            except Exception:
                self._action_count = 0

    def generate(self, payload: dict[str, Any], prompt_digest_hex: str) -> dict[str, Any]:
        model = str(payload.get("model") or DEFAULT_MODEL_NAME)
        max_tokens = max(1, min(4096, int(payload.get("max_tokens", 64))))
        if "messages" in payload and isinstance(payload["messages"], list) and payload["messages"]:
            user_text = str(payload["messages"][-1].get("content", ""))
        else:
            user_text = str(payload.get("prompt", ""))

        # Execute inline Ergo `<ctrl3>{...}<ctrl4>` tool calls if present in prompt.
        tool_results: list[dict[str, Any]] = []
        if "<ctrl3>" in user_text and "<ctrl4>" in user_text:
            with self._lock:
                tool_results = self.weights.handle_ergo_tool_calls(user_text)

        preview = " ".join(user_text.strip().split())[:120]
        if tool_results:
            completion_text = (
                f"[x402-qwork/1 weight-resident execution] "
                f"Executed {len(tool_results)} Ergo tool call(s) in safetensors weights: "
                f"{json.dumps(tool_results, separators=(',', ':'))}"
            )
        else:
            layers = self.weights.qwork_layers_count
            completion_text = (
                f"[x402-qwork/1 accountless local AI] Settled via {layers}-layer weight-resident QWork/1 PoW "
                f"(prompt_sha256={prompt_digest_hex[:16]}..., baked_actions={self._action_count}). "
                f"Response for prompt: {preview!r}"
            )

        words = completion_text.split()
        if len(words) > max_tokens:
            completion_text = " ".join(words[:max_tokens])

        prompt_tokens = max(1, len(user_text.split()))
        completion_tokens = max(1, len(completion_text.split()))
        return {
            "id": f"x402cmpl-{prompt_digest_hex[:16]}",
            "object": "text_completion",
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "text": completion_text,
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens,
            },
            "tool_results": tool_results,
            "chain_params_loaded": bool(self._chain_params),
        }


# ---------------------------------------------------------------------------
# Core Accountless HTTP 402 Barter Gateway Engine
# ---------------------------------------------------------------------------
class QWorkX402Gateway:
    """Stateful HTTP 402 (`x402-qwork/1`) gateway engine backed strictly by safetensors weights."""

    def __init__(
        self,
        weights: FastErgoQwencoinWeights,
        *,
        policy: DifficultyPolicy | None = None,
        clock: Callable[[], float] | None = None,
        allow_slot_header: bool = False,
        inference_fn: Callable[[dict[str, Any], str], dict[str, Any]] | None = None,
        weights_lock: threading.Lock | None = None,
    ) -> None:
        self.weights = weights
        self.weights_lock = weights_lock or threading.Lock()
        self.policy = policy or DifficultyPolicy()
        self._clock = clock or time.monotonic
        self.allow_slot_header = allow_slot_header
        self.difficulty = QuadraticDifficultyController(self.policy, clock=self._clock)
        self.nullifiers = StampNullifierTable()
        self._challenges_lock = threading.Lock()
        self._challenges: dict[str, IssuedChallenge] = {}
        self._local_ai = LocalWeightBackedAI(weights, self.weights_lock)
        self._inference_fn = inference_fn or self._local_ai.generate
        self.shard_basename = weights.shard_path.name

    def _bucket_for_request(self, client_ip: str, headers: dict[str, str]) -> str:
        """Derive an accountless rate-limit bucket (peer IP, or optional test slot header)."""
        slot = ""
        if self.allow_slot_header:
            slot = headers.get("x-caller-slot", "").strip()
        raw_id = f"slot:{slot}" if slot else f"peer:{client_ip}"
        with self.weights_lock:
            return weight_sha256_arbitrary(self.weights, raw_id.encode("utf-8")).hex()[:24]

    def _purge_expired_challenges_locked(self, now_mono: float) -> None:
        expired = [cid for cid, ch in self._challenges.items() if ch.expires_at_mono <= now_mono]
        for cid in expired:
            self._challenges.pop(cid, None)

    def issue_challenge(self, bucket: str, prompt_digest32: bytes) -> IssuedChallenge:
        """Mint a fresh quadratic-scaled `x402-qwork/1` challenge bound to `prompt_digest32`."""
        quote = self.difficulty.quote(bucket)
        challenge_id_bytes = os.urandom(16)
        challenge_id = challenge_id_bytes.hex()
        now_wall = int(time.time())
        expires_wall = now_wall + int(math.ceil(self.policy.challenge_ttl_seconds))
        now_mono = self._clock()
        expires_mono = now_mono + self.policy.challenge_ttl_seconds

        with self.weights_lock:
            challenge_hash32 = compute_challenge_hash(
                self.weights,
                challenge_id_bytes,
                now_wall,
                expires_wall,
                quote["work_factor"],
                quote["bits"],
            )

        header76 = build_stamp_header76(
            challenge_hash32=challenge_hash32,
            prompt_digest32=prompt_digest32,
            timestamp=now_wall,
            bits=quote["bits"],
        )
        ch = IssuedChallenge(
            challenge_id=challenge_id,
            challenge_id_bytes=challenge_id_bytes,
            challenge_hash32=challenge_hash32,
            prompt_digest32=prompt_digest32,
            header76=header76,
            bucket=bucket,
            burst_index=quote["burst_index_k"],
            work_factor=quote["work_factor"],
            bits=quote["bits"],
            target=quote["target"],
            min_zero_bits=quote["min_zero_bits"],
            effective_zero_bits=quote["effective_zero_bits"],
            issued_at_wall=now_wall,
            expires_at_wall=expires_wall,
            issued_at_mono=now_mono,
            expires_at_mono=expires_mono,
        )
        with self._challenges_lock:
            self._purge_expired_challenges_locked(now_mono)
            self._challenges[challenge_id] = ch
        return ch

    def _build_402_response(
        self,
        challenge: IssuedChallenge,
        *,
        reason: str = "payment_required",
        details: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        bits_hex = f"{challenge.bits:08x}"
        headers = {
            "WWW-Authenticate": (
                f'{PROTOCOL_SCHEME} realm="ergo-qwencoin", version="1", '
                f'challenge="{challenge.challenge_id}", bits="{bits_hex}", '
                f'zero_bits="{challenge.min_zero_bits}", work_factor="{challenge.work_factor}"'
            ),
            "X-Payment-Required": PROTOCOL_VERSION,
            "X-QWork-Challenge-Id": challenge.challenge_id,
            "X-QWork-Bits": bits_hex,
            "X-QWork-Work-Factor": str(challenge.work_factor),
            "X-QWork-Prompt-Digest": challenge.prompt_digest32.hex(),
            "Cache-Control": "no-store",
        }
        body: dict[str, Any] = {
            "error": reason,
            "scheme": PROTOCOL_SCHEME,
            "protocol": PROTOCOL_VERSION,
            "accountless": True,
            "challenge": {
                "challenge_id": challenge.challenge_id,
                "challenge_hash": challenge.challenge_hash32.hex(),
                "prompt_digest": challenge.prompt_digest32.hex(),
                "header76_hex": challenge.header76.hex(),
                "version": STAMP_HEADER_VERSION,
                "timestamp": challenge.issued_at_wall,
                "bits_hex": bits_hex,
                "target_display": f"{challenge.target:064x}",
                "min_zero_bits": challenge.min_zero_bits,
                "effective_zero_bits": challenge.effective_zero_bits,
                "work_factor": challenge.work_factor,
                "burst_index_k": challenge.burst_index,
                "window_seconds": self.policy.window_seconds,
                "issued_at": challenge.issued_at_wall,
                "expires_at": challenge.expires_at_wall,
                "verification_circuit": self.shard_basename,
            },
            "pricing": {
                "model": "quadratic_slot_reference_fee",
                "formula": "work_factor = base_work * (1 + slope * k^2)",
                "base_zero_bits": self.policy.base_zero_bits,
                "base_work": self.policy.base_work,
                "slope": self.policy.quadratic_slope,
                "burst_index_k": challenge.burst_index,
                "work_factor": challenge.work_factor,
            },
        }
        if details:
            body["details"] = details
        return 402, headers, body

    def handle_health(self) -> tuple[int, dict[str, str], dict[str, Any]]:
        with self._challenges_lock:
            active_challenges = len(self._challenges)
        return (
            200,
            {"Cache-Control": "no-store"},
            {
                "status": "ok",
                "protocol": PROTOCOL_VERSION,
                "scheme": PROTOCOL_SCHEME,
                "accountless": True,
                "circuit_shard": self.shard_basename,
                "qwork_mode": self.weights.qwork_mode,
                "ablate": self.weights.ablate,
                "hashlib_disabled": sys.modules.get("hashlib") is None,
                "active_challenges": active_challenges,
                "spent_nullifiers": self.nullifiers.count(),
                "policy": {
                    "base_zero_bits": self.policy.base_zero_bits,
                    "max_zero_bits": self.policy.max_zero_bits,
                    "quadratic_slope": self.policy.quadratic_slope,
                    "window_seconds": self.policy.window_seconds,
                    "challenge_ttl_seconds": self.policy.challenge_ttl_seconds,
                },
            },
        )

    def handle_pricing(self, client_ip: str, headers: dict[str, str]) -> tuple[int, dict[str, str], dict[str, Any]]:
        bucket = self._bucket_for_request(client_ip, headers)
        current = self.difficulty.quote(bucket)
        current_public = {k: v for k, v in current.items() if k != "target"}
        return (
            200,
            {"Cache-Control": "no-store"},
            {
                "protocol": PROTOCOL_VERSION,
                "model": "quadratic_slot_reference_fee",
                "formula": "work_factor = base_work * (1 + slope * k^2)",
                "current_caller_quote": current_public,
                "schedule": self.policy.schedule(steps=8),
            },
        )

    def handle_completion(
        self,
        payload: dict[str, Any],
        client_ip: str,
        headers: dict[str, str],
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        """Process a `POST /v1/completions` request through the HTTP 402 QWork/1 barter state machine."""
        bucket = self._bucket_for_request(client_ip, headers)
        with self.weights_lock:
            prompt_digest32 = compute_prompt_digest(self.weights, payload)

        payment_raw = headers.get("x-payment") or headers.get("x-qwork-stamp") or ""
        if not payment_raw:
            ch = self.issue_challenge(bucket, prompt_digest32)
            return self._build_402_response(ch, reason="payment_required")

        parsed_payment = parse_payment_header(payment_raw)
        if parsed_payment is None:
            ch = self.issue_challenge(bucket, prompt_digest32)
            return self._build_402_response(ch, reason="malformed_stamp")

        challenge_id = parsed_payment["challenge"].lower()
        header80_hex = parsed_payment["header80"].lower()
        claimed_powhash_hex = parsed_payment["powhash"].lower()

        if len(header80_hex) != 160 or len(claimed_powhash_hex) != 64:
            ch = self.issue_challenge(bucket, prompt_digest32)
            return self._build_402_response(ch, reason="invalid_stamp_encoding")

        try:
            header80 = bytes.fromhex(header80_hex)
            claimed_powhash = bytes.fromhex(claimed_powhash_hex)
        except ValueError:
            ch = self.issue_challenge(bucket, prompt_digest32)
            return self._build_402_response(ch, reason="invalid_stamp_hex")

        # 1. Replay check FIRST (so replaying a spent stamp or consumed challenge yields 409 Conflict).
        with self.weights_lock:
            nullifier = compute_stamp_nullifier(self.weights, header80)
        replayed, replay_reason = self.nullifiers.is_replayed(nullifier, challenge_id)
        if replayed:
            return (
                409,
                {"Cache-Control": "no-store", "X-QWork-Nullifier": nullifier},
                {
                    "error": "stamp_replay",
                    "reason": replay_reason,
                    "challenge_id": challenge_id,
                    "nullifier": nullifier,
                    "protocol": PROTOCOL_VERSION,
                },
            )

        # 2. Look up live unspent challenge.
        now_mono = self._clock()
        with self._challenges_lock:
            self._purge_expired_challenges_locked(now_mono)
            issued = self._challenges.get(challenge_id)

        if issued is None:
            ch = self.issue_challenge(bucket, prompt_digest32)
            return self._build_402_response(
                ch,
                reason="unknown_or_expired_challenge",
                details={"submitted_challenge_id": challenge_id},
            )

        # 3. Verify header80 structural & cryptographic bindings BEFORE PoW evaluation.
        fields = parse_stamp_header80(header80)
        if fields["version"] != STAMP_HEADER_VERSION:
            ch = self.issue_challenge(bucket, prompt_digest32)
            return self._build_402_response(
                ch,
                reason="tampered_stamp",
                details={"check": "header_version_mismatch"},
            )
        if fields["challenge_hash32"] != issued.challenge_hash32:
            ch = self.issue_challenge(bucket, prompt_digest32)
            return self._build_402_response(
                ch,
                reason="tampered_stamp",
                details={"check": "challenge_hash_mismatch"},
            )
        if fields["prompt_digest32"] != prompt_digest32 or issued.prompt_digest32 != prompt_digest32:
            ch = self.issue_challenge(bucket, prompt_digest32)
            return self._build_402_response(
                ch,
                reason="tampered_stamp",
                details={
                    "check": "prompt_digest_mismatch",
                    "expected_prompt_digest": prompt_digest32.hex(),
                    "header_prompt_digest": fields["prompt_digest32"].hex(),
                },
            )
        if fields["timestamp"] != issued.issued_at_wall or fields["bits"] != issued.bits:
            ch = self.issue_challenge(bucket, prompt_digest32)
            return self._build_402_response(
                ch,
                reason="tampered_stamp",
                details={
                    "check": "timestamp_or_nbits_mismatch",
                    "expected_bits_hex": f"{issued.bits:08x}",
                    "header_bits_hex": f"{fields['bits']:08x}",
                },
            )
        if header80[:76] != issued.header76:
            ch = self.issue_challenge(bucket, prompt_digest32)
            return self._build_402_response(
                ch,
                reason="tampered_stamp",
                details={"check": "header76_mismatch"},
            )

        # 4. Evaluate canonical QWork/1 PoW strictly inside `model-qwencoin-circuits.safetensors`.
        t_v0 = time.perf_counter()
        with self.weights_lock:
            verified_powhash = self.weights.qwork_eval_header80(header80)
        verify_ms = (time.perf_counter() - t_v0) * 1000.0

        if verified_powhash != claimed_powhash:
            ch = self.issue_challenge(bucket, prompt_digest32)
            return self._build_402_response(
                ch,
                reason="powhash_verification_failed",
                details={
                    "check": "powhash_mismatch",
                    "ablate": self.weights.ablate,
                    "claimed_powhash": claimed_powhash.hex(),
                    "verified_powhash": verified_powhash.hex(),
                    "hamming_distance_bits": hamming_distance_bits(claimed_powhash, verified_powhash),
                    "in_weights": True,
                },
            )

        pow_int = int.from_bytes(verified_powhash, "little")
        leading_zeros = pow_leading_zero_bits(verified_powhash)
        if pow_int > issued.target:
            ch = self.issue_challenge(bucket, prompt_digest32)
            return self._build_402_response(
                ch,
                reason="insufficient_pow",
                details={
                    "check": "target_not_met",
                    "leading_zero_bits": leading_zeros,
                    "min_zero_bits": issued.min_zero_bits,
                    "powhash_display": verified_powhash[::-1].hex(),
                    "target_display": f"{issued.target:064x}",
                },
            )

        # 5. Atomically record nullifier spend + consume challenge (prevents concurrent race replay).
        spent_ok, spend_err = self.nullifiers.record_spend(
            nullifier=nullifier,
            challenge_id=challenge_id,
            powhash_hex=verified_powhash.hex(),
            prompt_digest_hex=prompt_digest32.hex(),
            spent_at=time.time(),
        )
        if not spent_ok:
            return (
                409,
                {"Cache-Control": "no-store", "X-QWork-Nullifier": nullifier},
                {
                    "error": "stamp_replay",
                    "reason": spend_err,
                    "challenge_id": challenge_id,
                    "nullifier": nullifier,
                    "protocol": PROTOCOL_VERSION,
                },
            )

        with self._challenges_lock:
            self._challenges.pop(challenge_id, None)

        # 6. Escalate caller bucket's quadratic sliding window for subsequent burst calls.
        new_burst_count = self.difficulty.record_completion(bucket)

        # 7. Produce completion + cryptographic x402 receipt.
        completion = self._inference_fn(payload, prompt_digest32.hex())
        completion["x402_receipt"] = {
            "scheme": PROTOCOL_SCHEME,
            "protocol": PROTOCOL_VERSION,
            "accountless": True,
            "challenge_id": challenge_id,
            "nullifier": nullifier,
            "prompt_digest": prompt_digest32.hex(),
            "header80_hex": header80.hex(),
            "nonce": fields["nonce"],
            "bits_hex": f"{issued.bits:08x}",
            "powhash": verified_powhash.hex(),
            "powhash_display": verified_powhash[::-1].hex(),
            "target_display": f"{issued.target:064x}",
            "leading_zero_bits": leading_zeros,
            "min_zero_bits": issued.min_zero_bits,
            "work_factor": issued.work_factor,
            "burst_index_k": issued.burst_index,
            "next_burst_index_k": new_burst_count,
            "verify_ms": round(verify_ms, 2),
            "in_weights": True,
            "ablate": self.weights.ablate,
            "circuit_shard": self.shard_basename,
            "hashlib_disabled": sys.modules.get("hashlib") is None,
        }
        return (
            200,
            {
                "Cache-Control": "no-store",
                "X-Payment-Settled": PROTOCOL_VERSION,
                "X-QWork-Nullifier": nullifier,
                "X-QWork-Verify-Ms": f"{verify_ms:.2f}",
            },
            completion,
        )


# ---------------------------------------------------------------------------
# Stdlib Loopback HTTP/1.1 Server (Zero hashlib)
# ---------------------------------------------------------------------------
class QWorkX402HTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], gateway: QWorkX402Gateway, quiet: bool = True) -> None:
        self.gateway = gateway
        self.quiet = quiet
        super().__init__(server_address, _QWorkX402RequestHandler)


class _QWorkX402RequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: QWorkX402HTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if not self.server.quiet:
            super().log_message(format, *args)

    def _send_json(self, status: int, extra_headers: dict[str, str], payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        for k, v in extra_headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _normalized_headers(self) -> dict[str, str]:
        return {k.lower(): v for k, v in self.headers.items()}

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/health":
            status, hdrs, body = self.server.gateway.handle_health()
            self._send_json(status, hdrs, body)
        elif path == "/v1/pricing":
            status, hdrs, body = self.server.gateway.handle_pricing(
                self.client_address[0], self._normalized_headers()
            )
            self._send_json(status, hdrs, body)
        else:
            self._send_json(404, {}, {"error": "not_found", "path": path})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path not in ("/v1/completions", "/v1/chat/completions"):
            self._send_json(404, {}, {"error": "not_found", "path": path})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {}, {"error": "invalid_content_length"})
            return
        if length < 0 or length > MAX_REQUEST_BODY_BYTES:
            self._send_json(413, {}, {"error": "payload_too_large", "max_bytes": MAX_REQUEST_BODY_BYTES})
            return

        raw_body = self.rfile.read(length) if length > 0 else b"{}"
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception:
            self._send_json(400, {}, {"error": "invalid_json"})
            return
        if not isinstance(payload, dict):
            self._send_json(400, {}, {"error": "json_object_required"})
            return

        status, hdrs, body = self.server.gateway.handle_completion(
            payload=payload,
            client_ip=self.client_address[0],
            headers=self._normalized_headers(),
        )
        self._send_json(status, hdrs, body)


class RunningGatewayServer:
    """Context manager running `QWorkX402HTTPServer` on an ephemeral or chosen loopback port."""

    def __init__(
        self,
        gateway: QWorkX402Gateway,
        host: str = "127.0.0.1",
        port: int = 0,
        quiet: bool = True,
    ) -> None:
        self.gateway = gateway
        self.host = host
        self.port = port
        self.quiet = quiet
        self.httpd: QWorkX402HTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def bound_port(self) -> int:
        if self.httpd is None:
            raise RuntimeError("Server is not running")
        return int(self.httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.bound_port}"

    def start(self) -> RunningGatewayServer:
        self.httpd = QWorkX402HTTPServer((self.host, self.port), self.gateway, quiet=self.quiet)
        self._thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> RunningGatewayServer:
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# Stdlib Loopback HTTP 402 Client (Zero urllib, Zero hashlib)
# ---------------------------------------------------------------------------
class QWorkX402Client:
    """Accountless HTTP 402 (`x402-qwork/1`) client using `http.client` + weight-resident QWork/1 mining."""

    def __init__(
        self,
        host: str,
        port: int,
        weights: FastErgoQwencoinWeights,
        *,
        timeout: float = 30.0,
        weights_lock: threading.Lock | None = None,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.weights = weights
        self.timeout = float(timeout)
        self.weights_lock = weights_lock

    def request_raw(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        """Issue a raw HTTP/1.1 request over loopback and return `(status, lower_headers, json_body)`."""
        req_headers = {"Accept": "application/json", "Connection": "close"}
        if headers:
            req_headers.update(headers)
        encoded = b""
        if body is not None:
            encoded = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            req_headers["Content-Type"] = "application/json; charset=utf-8"
            req_headers["Content-Length"] = str(len(encoded))

        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            conn.request(method, path, body=encoded if body is not None else None, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
            return resp.status, resp_headers, parsed
        finally:
            conn.close()

    def health(self) -> dict[str, Any]:
        status, _, body = self.request_raw("GET", "/health")
        if status != 200:
            raise RuntimeError(f"Health check failed with HTTP {status}: {body}")
        return body

    def pricing(self, *, slot: str | None = None) -> dict[str, Any]:
        hdrs = {"X-Caller-Slot": slot} if slot else None
        status, _, body = self.request_raw("GET", "/v1/pricing", headers=hdrs)
        if status != 200:
            raise RuntimeError(f"Pricing query failed with HTTP {status}: {body}")
        return body

    def mine_for_challenge(
        self,
        payload: dict[str, Any],
        challenge_obj: dict[str, Any],
        *,
        max_work_factor: int = 2048,
        batch_size: int | None = None,
    ) -> MinedStamp:
        """Verify prompt binding locally in weights, then mine a valid QWork/1 stamp for `challenge_obj`."""
        work_factor = int(challenge_obj["work_factor"])
        if work_factor > max_work_factor:
            raise RuntimeError(
                f"Server demanded work_factor={work_factor} exceeding client budget max_work_factor={max_work_factor}"
            )
        if self.weights_lock is not None:
            with self.weights_lock:
                local_prompt_digest = compute_prompt_digest(self.weights, payload)
        else:
            local_prompt_digest = compute_prompt_digest(self.weights, payload)

        server_prompt_digest = bytes.fromhex(str(challenge_obj["prompt_digest"]))
        if local_prompt_digest != server_prompt_digest:
            raise ValueError(
                "Server 402 prompt_digest mismatch: refusing to mine stamp for unbound prompt"
            )

        header76 = bytes.fromhex(str(challenge_obj["header76_hex"]))
        if header76[36:68] != local_prompt_digest:
            raise ValueError("Server 402 header76 does not embed verified prompt_digest")

        bits = int(str(challenge_obj["bits_hex"]), 16)
        return mine_qwork_stamp(
            self.weights,
            challenge_id=str(challenge_obj["challenge_id"]),
            header76=header76,
            bits=bits,
            work_factor=work_factor,
            batch_size=batch_size,
            weights_lock=self.weights_lock,
        )

    def complete(
        self,
        prompt: str,
        *,
        model: str = DEFAULT_MODEL_NAME,
        max_tokens: int = 64,
        max_work_factor: int = 2048,
        slot: str | None = None,
        batch_size: int | None = None,
    ) -> dict[str, Any]:
        """Execute full accountless HTTP 402 -> weight-resident QWork/1 mine -> HTTP 200 completion."""
        t0 = time.perf_counter()
        payload = {"model": model, "prompt": prompt, "max_tokens": max_tokens}
        base_headers = {"X-Caller-Slot": slot} if slot else {}

        # Step 1: Unauthenticated request -> expect 402 Payment Required challenge.
        st1, hdrs1, body1 = self.request_raw("POST", "/v1/completions", body=payload, headers=base_headers)
        if st1 != 402:
            raise RuntimeError(f"Expected HTTP 402 challenge, got HTTP {st1}: {body1}")

        challenge = body1["challenge"]

        # Step 2: Mine real QWork/1 stamp strictly inside safetensors weights.
        stamp = self.mine_for_challenge(
            payload,
            challenge,
            max_work_factor=max_work_factor,
            batch_size=batch_size,
        )

        # Step 3: Retry original request with X-Payment stamp -> expect 200 OK.
        paid_headers = dict(base_headers)
        paid_headers["X-Payment"] = stamp.payment_header_value()
        st2, hdrs2, body2 = self.request_raw("POST", "/v1/completions", body=payload, headers=paid_headers)
        total_e2e_ms = (time.perf_counter() - t0) * 1000.0
        if st2 != 200:
            raise RuntimeError(f"Paid completion failed with HTTP {st2}: {body2}")

        return {
            "challenge_status": st1,
            "challenge_www_authenticate": hdrs1.get("www-authenticate", ""),
            "completion_status": st2,
            "challenge": challenge,
            "stamp": {
                "challenge_id": stamp.challenge_id,
                "header80_hex": stamp.header80.hex(),
                "powhash": stamp.powhash.hex(),
                "nonce": stamp.nonce,
                "leading_zero_bits": stamp.leading_zero_bits,
                "hashes_tried": stamp.hashes_tried,
                "h0_ms": round(stamp.h0_ms, 2),
                "search_ms": round(stamp.search_ms, 2),
                "mine_ms": round(stamp.total_ms, 2),
                "batch_size": stamp.batch_size,
                "payment_header": stamp.payment_header_value(),
            },
            "response_headers": hdrs2,
            "response": body2,
            "e2e_ms": round(total_e2e_ms, 2),
        }


# ---------------------------------------------------------------------------
# CLI Entrypoints
# ---------------------------------------------------------------------------
def _parse_url(url: str) -> tuple[str, int]:
    cleaned = url.strip()
    if cleaned.startswith("http://"):
        cleaned = cleaned[len("http://") :]
    elif cleaned.startswith("https://"):
        raise ValueError("Only loopback HTTP (http://) is supported without ssl/hashlib")
    host_port = cleaned.split("/", 1)[0]
    if ":" in host_port:
        h, p = host_port.rsplit(":", 1)
        return h, int(p)
    return host_port, 8402


def cmd_schedule(args: argparse.Namespace) -> int:
    policy = DifficultyPolicy(
        base_zero_bits=args.base_zero_bits,
        max_zero_bits=args.max_zero_bits,
        quadratic_slope=args.slope,
        window_seconds=args.window_seconds,
    )
    rows = policy.schedule(steps=args.steps)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    print(f"Quadratic SlotReferenceFee Difficulty Schedule (base={policy.base_zero_bits}b, slope={policy.quadratic_slope}):")
    print(f"{'k':>3}  {'work_factor':>11}  {'mult':>7}  {'min_0b':>6}  {'eff_0b':>6}  {'bits_hex':>8}")
    for r in rows:
        print(
            f"{r['burst_index_k']:3d}  {r['work_factor']:11d}  {r['work_multiplier']:6.1f}x  "
            f"{r['min_zero_bits']:6d}  {r['effective_zero_bits']:6.2f}  {r['bits_hex']:>8}"
        )
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    shard = Path(args.shard).resolve(strict=True) if args.shard else default_shard_path()
    policy = DifficultyPolicy(
        base_zero_bits=args.base_zero_bits,
        max_zero_bits=args.max_zero_bits,
        quadratic_slope=args.slope,
        window_seconds=args.window_seconds,
        challenge_ttl_seconds=args.challenge_ttl,
    )
    with FastErgoQwencoinWeights(shard, ablate=args.ablate, qwork_mode=args.qwork_mode) as weights:
        gateway = QWorkX402Gateway(
            weights,
            policy=policy,
            allow_slot_header=args.allow_slot_header,
        )
        httpd = QWorkX402HTTPServer((args.host, args.port), gateway, quiet=args.quiet)
        bound_port = httpd.server_address[1]
        print(
            json.dumps(
                {
                    "event": "listening",
                    "url": f"http://{args.host}:{bound_port}",
                    "protocol": PROTOCOL_VERSION,
                    "qwork_mode": args.qwork_mode,
                    "ablate": args.ablate,
                    "base_zero_bits": policy.base_zero_bits,
                    "hashlib_disabled": sys.modules.get("hashlib") is None,
                }
            ),
            flush=True,
        )
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
    return 0


def cmd_query(args: argparse.Namespace) -> int:
    host, port = _parse_url(args.url)
    shard = Path(args.shard).resolve(strict=True) if args.shard else default_shard_path()
    with FastErgoQwencoinWeights(shard, ablate=args.ablate, qwork_mode=args.qwork_mode) as weights:
        client = QWorkX402Client(host, port, weights)
        result = client.complete(
            args.prompt,
            model=args.model,
            max_tokens=args.max_tokens,
            max_work_factor=args.max_work_factor,
            slot=args.slot or None,
        )
    print(json.dumps(result, indent=2))
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    shard = Path(args.shard).resolve(strict=True) if args.shard else default_shard_path()
    policy = DifficultyPolicy(
        base_zero_bits=args.base_zero_bits,
        max_zero_bits=args.max_zero_bits,
        quadratic_slope=args.slope,
        window_seconds=args.window_seconds,
    )
    shared_lock = threading.Lock()
    with FastErgoQwencoinWeights(shard, qwork_mode=args.qwork_mode) as weights:
        # Warm cache if fp32_cached
        _ = weights.qwork_eval_header80(b"\x00" * 80)
        gateway = QWorkX402Gateway(
            weights,
            policy=policy,
            allow_slot_header=True,
            weights_lock=shared_lock,
        )
        burst_results: list[dict[str, Any]] = []
        with RunningGatewayServer(gateway, host="127.0.0.1", port=0, quiet=True) as srv:
            client = QWorkX402Client("127.0.0.1", srv.bound_port, weights, weights_lock=shared_lock)
            for idx in range(args.burst):
                res = client.complete(f"Accountless QWork barter query #{idx + 1}", slot="demo-burst")
                burst_results.append(
                    {
                        "query": idx + 1,
                        "burst_index_k": res["challenge"]["burst_index_k"],
                        "work_factor": res["challenge"]["work_factor"],
                        "min_zero_bits": res["challenge"]["min_zero_bits"],
                        "achieved_zero_bits": res["stamp"]["leading_zero_bits"],
                        "hashes_tried": res["stamp"]["hashes_tried"],
                        "mine_ms": res["stamp"]["mine_ms"],
                        "verify_ms": res["response"]["x402_receipt"]["verify_ms"],
                        "e2e_ms": res["e2e_ms"],
                        "status": res["completion_status"],
                    }
                )

            # Demonstrate replay rejection (409) using the first stamp
            first = client.complete("Replay probe prompt", slot="demo-replay")
            replay_status, _, replay_body = client.request_raw(
                "POST",
                "/v1/completions",
                body={"model": DEFAULT_MODEL_NAME, "prompt": "Replay probe prompt", "max_tokens": 64},
                headers={
                    "X-Caller-Slot": "demo-replay",
                    "X-Payment": first["stamp"]["payment_header"],
                },
            )

        ablate_proof: dict[str, Any] | None = None
        if args.ablate_proof or args.ablate == "qwork":
            with FastErgoQwencoinWeights(shard, ablate="qwork", qwork_mode="fp32_stream") as ablated_w:
                ab_gw = QWorkX402Gateway(ablated_w, policy=policy, allow_slot_header=True)
                with RunningGatewayServer(ab_gw, host="127.0.0.1", port=0, quiet=True) as ab_srv:
                    # Client mines with INTACT weights; server verifies with ABLATED QWork weights -> 402!
                    ab_client = QWorkX402Client("127.0.0.1", ab_srv.bound_port, weights, weights_lock=shared_lock)
                    payload = {"model": DEFAULT_MODEL_NAME, "prompt": "Ablation control query", "max_tokens": 64}
                    st_c, _, body_c = ab_client.request_raw("POST", "/v1/completions", body=payload)
                    stamp = ab_client.mine_for_challenge(payload, body_c["challenge"])
                    st_ab, _, body_ab = ab_client.request_raw(
                        "POST",
                        "/v1/completions",
                        body=payload,
                        headers={"X-Payment": stamp.payment_header_value()},
                    )
                    ablate_proof = {
                        "challenge_status": st_c,
                        "ablated_server_status": st_ab,
                        "error": body_ab.get("error"),
                        "details": body_ab.get("details"),
                    }

    summary = {
        "protocol": PROTOCOL_VERSION,
        "qwork_mode": args.qwork_mode,
        "hashlib_disabled": sys.modules.get("hashlib") is None,
        "burst_ladder": burst_results,
        "replay_check": {"status": replay_status, "error": replay_body.get("error")},
        "ablate_qwork_proof": ablate_proof,
    }
    print(json.dumps(summary, indent=2))
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="qwork_x402_barter.py",
        description="Accountless HTTP 402 AI Gateway paid via weight-resident QWork/1 PoW stamps (ZERO hashlib).",
    )
    sub = p.add_subparsers(dest="command", required=True)

    p_sched = sub.add_parser("schedule", help="Display quadratic SlotReferenceFee difficulty schedule.")
    p_sched.add_argument("--base-zero-bits", type=int, default=2)
    p_sched.add_argument("--max-zero-bits", type=int, default=12)
    p_sched.add_argument("--slope", type=int, default=1)
    p_sched.add_argument("--window-seconds", type=float, default=60.0)
    p_sched.add_argument("--steps", type=int, default=8)
    p_sched.add_argument("--json", action="store_true")
    p_sched.set_defaults(func=cmd_schedule)

    p_srv = sub.add_parser("serve", help="Run loopback HTTP 402 AI inference gateway.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8402)
    p_srv.add_argument("--shard", default="")
    p_srv.add_argument("--qwork-mode", default="fp32_cached", choices=FastErgoQwencoinWeights.VALID_MODES)
    p_srv.add_argument("--ablate", default="", choices=("", "all", "pad", "schedule", "round", "feed", "qwork"))
    p_srv.add_argument("--base-zero-bits", type=int, default=2)
    p_srv.add_argument("--max-zero-bits", type=int, default=12)
    p_srv.add_argument("--slope", type=int, default=1)
    p_srv.add_argument("--window-seconds", type=float, default=60.0)
    p_srv.add_argument("--challenge-ttl", type=float, default=120.0)
    p_srv.add_argument("--allow-slot-header", action="store_true")
    p_srv.add_argument("--quiet", action="store_true")
    p_srv.set_defaults(func=cmd_serve)

    p_q = sub.add_parser("query", help="Send an accountless HTTP 402 query and auto-mine a QWork/1 stamp.")
    p_q.add_argument("--url", default="http://127.0.0.1:8402")
    p_q.add_argument("--prompt", required=True)
    p_q.add_argument("--model", default=DEFAULT_MODEL_NAME)
    p_q.add_argument("--max-tokens", type=int, default=64)
    p_q.add_argument("--max-work-factor", type=int, default=2048)
    p_q.add_argument("--slot", default="")
    p_q.add_argument("--shard", default="")
    p_q.add_argument("--qwork-mode", default="fp32_cached", choices=FastErgoQwencoinWeights.VALID_MODES)
    p_q.add_argument("--ablate", default="", choices=("", "qwork"))
    p_q.set_defaults(func=cmd_query)

    p_demo = sub.add_parser("demo", help="Run a self-contained loopback HTTP 402 + quadratic burst + ablation demo.")
    p_demo.add_argument("--shard", default="")
    p_demo.add_argument("--qwork-mode", default="fp32_cached", choices=FastErgoQwencoinWeights.VALID_MODES)
    p_demo.add_argument("--base-zero-bits", type=int, default=2)
    p_demo.add_argument("--max-zero-bits", type=int, default=12)
    p_demo.add_argument("--slope", type=int, default=1)
    p_demo.add_argument("--window-seconds", type=float, default=60.0)
    p_demo.add_argument("--burst", type=int, default=4)
    p_demo.add_argument("--ablate", default="", choices=("", "qwork"))
    p_demo.add_argument("--ablate-proof", action="store_true")
    p_demo.set_defaults(func=cmd_demo)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
