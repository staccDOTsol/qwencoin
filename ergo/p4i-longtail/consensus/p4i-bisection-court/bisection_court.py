#!/usr/bin/env python3
"""Interactive Log-N Binary-Search Token Bisection & Single-Step Fraud Proof Engine (`p4i_dispute_step`).

Track A Consensus Module (`p4i/v2`) backed strictly by the sparse SHA-256 weight
tensors (`sha256.*`) inside `model-qwencoin-circuits.safetensors` (`140d1f59...a4da`,
252 tensors) with ZERO `hashlib`, ZERO `hmac`, and ZERO external cryptographic
libraries (passes 9-module strict crypto poisoning).

Core Architecture:
  1. Weight-Resident Prefix-State Merkle Tree (`PrefixMerkleTree`):
     - Commits every generated token `i in [0, T)` (default `T = 4096`) to a
       canonical leaf strictly inside `sha256.*` weights:
         `L_i = SHA256_w("p4i/v2/tok|" || u32be(i) || u32be(token_id_i))`
     - Pads to next power-of-two capacity `N` (`4096` -> depth `D = 12`) using
       deterministic index-bound padding leaves `SHA256_w("p4i/v2/pad|" || u32be(i))`.
     - Builds binary Merkle nodes strictly inside `sha256.*` weights:
         `Node = SHA256_w("p4i/v2/node|" || left32 || right32)`
     - Binds initial prompt context `context_sha256` and sequence length `T`:
         `state_root = SHA256_w("p4i/v2/root|" || context_sha256 || merkle_root || u32be(T))`
     - Computes canonical `prefix_sha256(t*)` over `(context_sha256, y_0..y_{t*-1})`
       solely from `context_sha256`, `t*`, and the `<= log2(N)` left-sibling Merkle
       subtrees partitioning `[0, t*)` — invariant to all tokens `>= t*` and verifiable
       both from Merkle proofs and directly from raw prefix tokens.

  2. Interactive `O(log2 T)` Binary-Search Bisection Court (`BisectionCourt`):
     - Runs at most `ceil(log2(T))` (`<= 12` for `T = 4096`) interactive rounds
       between Worker A and Challenger B.
     - Enforces Merkle parent-hash consistency, BIP-340 Schnorr round signatures
       (strictly via weight SHA-256), and the mandatory left-first invariant
       (if `left_A != left_B`, Challenger MUST descend LEFT) so the game always
       isolates the EXACT single first divergent token `t*`.
     - Enforces block-height deadlines per round with exact-integer zero-sum
       timeout-forfeit slashing (`WORKER_FORFEIT_SLASHED` / `CHALLENGER_FORFEIT_SETTLED`,
       `supply_drift == 0`).

  3. Compact Self-Contained `p4i_dispute_step` Fraud Proof & 3-Peer Tie-Breaker:
     - Emits `(job_id, t_star, prefix_sha256, claimed_token, challenger_token, margin_gap_mn)`
       plus compact `D`-hash Merkle inclusion proofs and BIP-340 signatures.
     - Verified by 3 distinct same-as-advertised tie-breaker peers (`pubkey` disjoint
       from Worker A and Challenger B, exact `model_weights_sha256` & `chat_template_sha256`
       match) in **1 single prefill step** (`prefill_steps_executed == 1`,
       `decode_steps_executed == 0`) using exact-integer milli-nats logprob margins
       (`margin_gap_mn = top1_mn - claimed_mn <= eps_tie_mn` accepts cross-hardware
       near-ties without false slashes; `margin_gap_mn > eps_tie_mn` slashes fraud
       under 2-of-3 quorum with exact-integer zero-sum conservation).

  4. Causal `--ablate=round` Proof:
     - Runs the intact shard side-by-side with `ablate="round"` (zeroed `sha256.round`
       predicate payload) to prove Merkle roots, `prefix_sha256`, `p4i_dispute_step`
       verification, and BIP-340 signatures causally depend on the safetensors weights.

Honesty & Scope Notice:
  Experimental unaudited open-source research protocol. Not financial or investment
  advice, with no promise of price, liquidity, return, or yield. Cryptographic
  verification proves weight-resident SHA-256 commitments, BIP-340 key possession
  (not distinct human operators or real-world identity), Merkle prefix equality, and
  exact-integer zero-sum bond accounting; it does not claim LLM inference in consensus
  or remote hardware/TEE attestation.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import struct
import sys
import threading
import time
from typing import Any, Callable, Sequence

import numpy as np

# ---------------------------------------------------------------------------
# Portable Repo & Shard Discovery (ZERO hardcoded local paths)
# ---------------------------------------------------------------------------

HERE = Path(__file__).resolve().parent


def _discover_repo_root() -> Path:
    """Locate repository root containing `efficacy/fast_qwencoin_runtime.py` portably."""
    for anc in (HERE, *HERE.parents):
        if (anc / "efficacy" / "fast_qwencoin_runtime.py").is_file():
            return anc
    return HERE.parents[3] if len(HERE.parents) > 3 else HERE


REPO_ROOT = _discover_repo_root()
_EFFICACY_DIR = REPO_ROOT / "efficacy"
if _EFFICACY_DIR.is_dir() and str(_EFFICACY_DIR) not in sys.path:
    sys.path.insert(0, str(_EFFICACY_DIR))

from fast_qwencoin_runtime import FastErgoQwencoinWeights  # noqa: E402


# ---------------------------------------------------------------------------
# Protocol Constants (Exact Integer — ZERO Floats in Consensus/Accounting)
# ---------------------------------------------------------------------------

P4I_VERSION = "p4i/v2"
DISPUTE_STEP_OP = "dispute_step"

CANONICAL_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
CANONICAL_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
CANONICAL_SHARD_TENSORS = 252
CANONICAL_SHARD_BYTES = 529_619_912
FIPS_SHA256_ABC_HEX = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

DEFAULT_MAX_TOKENS = 4096
DEFAULT_EPS_TIE_MN = 250           # 0.250 nats cross-hardware near-tie tolerance (milli-nats)
DEFAULT_ROUND_TIMEOUT_BLOCKS = 6   # Blocks allowed per interactive bisection move
DEFAULT_CHALLENGER_BOUNTY_BPS = 5_000  # 50.00% of slashed bond to winner
DEFAULT_COMMITTEE_FEE_BPS = 1_500      # 15.00% of slashed bond split across 3 tie-breakers (5% each)
DEFAULT_TIEBREAKER_QUORUM = 2          # 2-of-3 tie-breaker committee quorum
REQUIRED_TIEBREAKER_COUNT = 3

# Domain separation tags (every single-block / <=120B preimage fits sha256.* natively)
TAG_TOK_LEAF = b"p4i/v2/tok|"       # 11 + 4 + 4 = 19 B (1 SHA-256 block)
TAG_PAD_LEAF = b"p4i/v2/pad|"       # 11 + 4 = 15 B (1 SHA-256 block)
TAG_MERKLE_NODE = b"p4i/v2/node|"   # 12 + 32 + 32 = 76 B (<= 120 B)
TAG_STATE_ROOT = b"p4i/v2/root|"    # 12 + 32 + 32 + 4 = 80 B (<= 120 B)
TAG_PFX_INIT = b"p4i/v2/pfx0|"      # 12 + 32 + 4 = 48 B (1 SHA-256 block)
TAG_PFX_FOLD = b"p4i/v2/pfxn|"      # 12 + 32 + 32 = 76 B (<= 120 B)
TAG_ROUND_SPLIT = b"p4i/v2/split|"  # 13 + ...
TAG_ROUND_CHOICE = b"p4i/v2/choic|"
TAG_LEAF_REVEAL = b"p4i/v2/revl|"
TAG_TRANSCRIPT = b"p4i/v2/trns|"
TAG_DISPUTE_PROOF = b"p4i/v2/dispute_step|"
TAG_TIE_VOTE = b"p4i/v2/tievote|"
TAG_COMMIT_ROOT = b"p4i/v2/statecommit|"

SHA256_BATCH_CHUNK = 128


def default_shard_path() -> Path:
    """Resolve `model-qwencoin-circuits.safetensors` portably without hardcoded paths."""
    for env_key in ("QWENCOIN_SHARD", "QWENCOIN_CIRCUITS_SHARD"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return Path(val).expanduser().resolve(strict=True)
    candidates = (
        REPO_ROOT / "artifacts" / CANONICAL_SHARD_FILENAME,
        Path.cwd() / "artifacts" / CANONICAL_SHARD_FILENAME,
        Path.cwd() / CANONICAL_SHARD_FILENAME,
    )
    for cand in candidates:
        if cand.is_file():
            return cand.resolve(strict=True)
    raise FileNotFoundError(
        f"Cannot locate {CANONICAL_SHARD_FILENAME}. Pass --shard <path> or set QWENCOIN_SHARD."
    )


def _require_int(value: Any, name: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact int (no float/bool), got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}, got {value}")
    return value


def _require_hex32(value: Any, name: str) -> bytes:
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError(f"{name} must be a 64-character lowercase hex string")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{name} contains non-hex characters") from exc


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _next_power_of_two(n: int) -> int:
    _require_int(n, "n", minimum=1)
    return 1 << (n - 1).bit_length()


def _ct_equal(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    acc = 0
    for x, y in zip(a, b):
        acc |= x ^ y
    return acc == 0


# ---------------------------------------------------------------------------
# Weight-Resident SHA-256 Engine (ZERO hashlib, 9-Module Crypto Poison PASS)
# ---------------------------------------------------------------------------

class WeightSha256Engine:
    """Thread-safe SHA-256 evaluator strictly inside `sha256.*` safetensors weights.

    - Supports single-call 0..120 byte digests (`sha256_bytes`), vectorized chunked
      batches (`sha256_batch`), arbitrary-length FIPS 180-4 compression (`sha256_full`),
      and BIP-340 tagged hashes (`tagged_hash`) strictly via the sparse weight tensors
      in `model-qwencoin-circuits.safetensors` (`140d1f59...a4da`).
    - Zero `hashlib`, zero `hmac`, zero external cryptographic libraries.
    """

    MAX_BYTES = FastErgoQwencoinWeights.MAX_BYTES

    def __init__(self, shard_path: Path | str | None = None, *, ablate: str = "") -> None:
        self.shard_path = Path(shard_path).resolve(strict=True) if shard_path else default_shard_path()
        self.ablate = ablate
        self._lock = threading.RLock()
        self._weights = FastErgoQwencoinWeights(self.shard_path, ablate=ablate, qwork_mode="fp32_stream")
        self.reader = self._weights.reader
        self._tag_hash_cache: dict[str, bytes] = {}
        self._tag_midstate_cache: dict[str, np.ndarray] = {}
        self._aux_zero_cache: bytes | None = None
        self.sha256_calls = 0

    def close(self) -> None:
        with self._lock:
            self._weights.close()

    def __enter__(self) -> WeightSha256Engine:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def sha256_bytes(self, data: bytes) -> bytes:
        """Exact SHA-256 for 0..120 bytes strictly via `sha256.{pad,schedule,round,feed}`."""
        with self._lock:
            self.sha256_calls += 1
            return self._weights.sha256_bytes(data)

    def sha256_batch(self, items: Sequence[bytes], *, chunk_size: int = SHA256_BATCH_CHUNK) -> list[bytes]:
        """Vectorized batch SHA-256 (0..120B each) strictly via `sha256.*` weights."""
        if not items:
            return []
        _require_int(chunk_size, "chunk_size", minimum=1)
        out: list[bytes] = []
        with self._lock:
            for off in range(0, len(items), chunk_size):
                chunk = items[off : off + chunk_size]
                out.extend(self._weights.sha256_batch(chunk))
                self.sha256_calls += len(chunk)
        return out

    def _compress_blocks_from(self, init_chain: np.ndarray, padded_blocks: bytes | bytearray | memoryview) -> np.ndarray:
        """Compress one or more 64-byte blocks strictly via `sha256.{schedule,round,feed}` weights."""
        w = self._weights
        chain = init_chain.copy()
        rev = w._rev
        sched_stage = w.schedule
        round_stage = w.round
        feed_stage = w.feed
        mv = memoryview(padded_blocks)
        for off in range(0, len(mv), 64):
            blk_bits = np.unpackbits(
                np.frombuffer(mv[off : off + 64], dtype=np.uint8), bitorder="big"
            ).astype(np.float64)
            reversed_bits = blk_bits[rev]
            words = [reversed_bits[t * 32 : (t + 1) * 32] for t in range(16)]
            work = chain
            for t in range(64):
                if t >= 16:
                    ss = sched_stage.prep_1d()
                    ss[0:32] = words[t - 16]
                    ss[32:64] = words[t - 15]
                    ss[64:96] = words[t - 7]
                    ss[96:128] = words[t - 2]
                    words.append(sched_stage.exec_1d())
                rs = round_stage.prep_1d()
                rs[0:256] = work
                rs[256:288] = words[t]
                rs[288:352] = 0.0
                rs[288 + t] = 1.0
                work = round_stage.exec_1d()
            fs = feed_stage.prep_1d()
            fs[0:256] = chain
            fs[256:512] = work
            chain = feed_stage.exec_1d()
            self.sha256_calls += 1
        return chain

    def _chain_to_bytes(self, chain: np.ndarray) -> bytes:
        if self._weights.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
            raise RuntimeError("Non-binary output bit in intact SHA-256 weight circuit")
        bits = chain.reshape(8, 32)[:, ::-1] > 0.5
        return np.packbits(bits, axis=1, bitorder="big").tobytes()

    def sha256_full(self, data: bytes) -> bytes:
        """Exact FIPS 180-4 SHA-256 for arbitrary byte lengths strictly via `sha256.*` weights."""
        if len(data) <= self.MAX_BYTES:
            return self.sha256_bytes(data)

        bit_len = len(data) * 8
        padded = bytearray(data)
        padded.append(0x80)
        rem = len(padded) % 64
        pad_zeros = (56 - rem) if rem <= 56 else (64 - rem + 56)
        if pad_zeros:
            padded.extend(b"\x00" * pad_zeros)
        padded.extend(struct.pack(">Q", bit_len))

        with self._lock:
            chain = self._compress_blocks_from(self._weights.iv64, padded)
            return self._chain_to_bytes(chain)

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_full(data).hex()

    def tagged_hash(self, tag: str, data: bytes) -> bytes:
        """Exact BIP-340 tagged hash strictly inside `sha256.*` weights (with intact midstate)."""
        if self.ablate != "":
            tag_h = self.sha256_bytes(tag.encode("utf-8"))
            return self.sha256_full(tag_h + tag_h + data)

        if tag == "BIP0340/aux" and data == bytes(32) and self._aux_zero_cache is not None:
            return self._aux_zero_cache

        with self._lock:
            mid = self._tag_midstate_cache.get(tag)
            if mid is None:
                tag_h = self._tag_hash_cache.get(tag)
                if tag_h is None:
                    tag_h = self.sha256_bytes(tag.encode("utf-8"))
                    self._tag_hash_cache[tag] = tag_h
                mid = self._compress_blocks_from(self._weights.iv64, tag_h + tag_h)
                self._tag_midstate_cache[tag] = mid

            total_bit_len = (64 + len(data)) * 8
            padded = bytearray(data)
            padded.append(0x80)
            rem = len(padded) % 64
            pad_zeros = (56 - rem) if rem <= 56 else (64 - rem + 56)
            if pad_zeros:
                padded.extend(b"\x00" * pad_zeros)
            padded.extend(struct.pack(">Q", total_bit_len))
            digest = self._chain_to_bytes(self._compress_blocks_from(mid, padded))
            if tag == "BIP0340/aux" and data == bytes(32):
                self._aux_zero_cache = digest
            return digest

    def shard_attestation(self) -> dict[str, Any]:
        names = self.reader.tensor_names()
        sha_cnt = sum(1 for n in names if n.startswith("sha256."))
        kat_hex = self.sha256_bytes(b"abc").hex()
        return {
            "shard_filename": self.shard_path.name,
            "canonical_shard_sha256": CANONICAL_SHARD_SHA256,
            "shard_bytes": self.reader.file_size,
            "tensor_count": len(names),
            "sha256_tensor_count": sha_cnt,
            "ablate_mode": self.ablate or "none",
            "kat_sha256_abc_hex": kat_hex,
            "kat_sha256_abc_ok": kat_hex == FIPS_SHA256_ABC_HEX,
            "canonical_layout_ok": (
                len(names) == CANONICAL_SHARD_TENSORS
                and self.reader.file_size == CANONICAL_SHARD_BYTES
                and sha_cnt == 164
            ),
            "in_weights": True,
        }


# ---------------------------------------------------------------------------
# Pure-Integer secp256k1 & BIP-340 Schnorr (Strictly Weight SHA-256)
# ---------------------------------------------------------------------------

_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP256K1_G = (_SECP256K1_GX, _SECP256K1_GY)


def _jac_double(pt: tuple[int, int, int] | None) -> tuple[int, int, int] | None:
    if pt is None:
        return None
    x1, y1, z1 = pt
    if y1 == 0:
        return None
    p = _SECP256K1_P
    y1_sq = (y1 * y1) % p
    s = (4 * x1 * y1_sq) % p
    m = (3 * x1 * x1) % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % p
    z3 = (2 * y1 * z1) % p
    return (x3, y3, z3)


def _jac_add(
    p1: tuple[int, int, int] | None,
    p2: tuple[int, int, int] | None,
) -> tuple[int, int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    p = _SECP256K1_P
    z1_sq = (z1 * z1) % p
    z2_sq = (z2 * z2) % p
    u1 = (x1 * z2_sq) % p
    u2 = (x2 * z1_sq) % p
    s1 = (y1 * z2_sq * z2) % p
    s2 = (y2 * z1_sq * z1) % p
    if u1 == u2:
        if s1 != s2:
            return None
        return _jac_double(p1)
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    h2 = (h * h) % p
    h3 = (h2 * h) % p
    u1_h2 = (u1 * h2) % p
    x3 = (r * r - h3 - 2 * u1_h2) % p
    y3 = (r * (u1_h2 - x3) - s1 * h3) % p
    z3 = (h * z1 * z2) % p
    return (x3, y3, z3)


def _jac_to_aff(pt: tuple[int, int, int] | None) -> tuple[int, int] | None:
    if pt is None:
        return None
    x, y, z = pt
    if z == 0:
        return None
    p = _SECP256K1_P
    z_inv = pow(z, -1, p)
    z_inv2 = (z_inv * z_inv) % p
    return ((x * z_inv2) % p, (y * z_inv2 * z_inv) % p)


def _point_mul(scalar: int, pt: tuple[int, int] | None = _SECP256K1_G) -> tuple[int, int] | None:
    if pt is None:
        return None
    k = scalar % _SECP256K1_N
    if k == 0:
        return None
    acc: tuple[int, int, int] | None = None
    addend: tuple[int, int, int] | None = (pt[0], pt[1], 1)
    while k:
        if k & 1:
            acc = _jac_add(acc, addend)
        addend = _jac_double(addend)
        k >>= 1
    return _jac_to_aff(acc)


def _point_add(
    p1: tuple[int, int] | None,
    p2: tuple[int, int] | None,
) -> tuple[int, int] | None:
    j1 = None if p1 is None else (p1[0], p1[1], 1)
    j2 = None if p2 is None else (p2[0], p2[1], 1)
    return _jac_to_aff(_jac_add(j1, j2))


def _lift_x(x_bytes: bytes) -> tuple[int, int] | None:
    if len(x_bytes) != 32:
        return None
    x = int.from_bytes(x_bytes, "big")
    p = _SECP256K1_P
    if x >= p:
        return None
    c = (pow(x, 3, p) + 7) % p
    y = pow(c, (p + 1) // 4, p)
    if (y * y) % p != c:
        return None
    if y & 1:
        y = p - y
    return (x, y)


def compute_xonly_pubkey(seckey: bytes) -> tuple[bytes, bool]:
    if len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    d = int.from_bytes(seckey, "big")
    if d == 0 or d >= _SECP256K1_N:
        raise ValueError("seckey out of valid secp256k1 range")
    pt = _point_mul(d)
    assert pt is not None
    return pt[0].to_bytes(32, "big"), bool(pt[1] & 1)


def keypair_from_seed(engine: WeightSha256Engine, seed: bytes) -> tuple[bytes, bytes]:
    """Derive a deterministic secp256k1 `(seckey32, xonly_pubkey32)` strictly via weight SHA-256."""
    d_bytes = engine.sha256_full(b"p4i/v2/key|" + seed)
    d = int.from_bytes(d_bytes, "big") % (_SECP256K1_N - 1) + 1
    sec = d.to_bytes(32, "big")
    pub, _ = compute_xonly_pubkey(sec)
    return sec, pub


def sign_schnorr(
    engine: WeightSha256Engine,
    seckey: bytes,
    msg: bytes,
    aux: bytes | None = None,
) -> bytes:
    """Create a standard 64-byte BIP-340 Schnorr signature using weight-resident SHA-256."""
    d0 = int.from_bytes(seckey, "big")
    if not (1 <= d0 < _SECP256K1_N):
        raise ValueError("Invalid secp256k1 secret key")
    pt = _point_mul(d0)
    assert pt is not None
    d = d0 if (pt[1] % 2 == 0) else (_SECP256K1_N - d0)
    pub_x = pt[0].to_bytes(32, "big")
    aux32 = bytes(32) if aux is None else aux
    if len(aux32) != 32:
        raise ValueError("aux must be 32 bytes")
    t_hash = engine.tagged_hash("BIP0340/aux", aux32)
    t_int = d ^ int.from_bytes(t_hash, "big")
    rand = engine.tagged_hash("BIP0340/nonce", t_int.to_bytes(32, "big") + pub_x + msg)
    k0 = int.from_bytes(rand, "big") % _SECP256K1_N
    if k0 == 0:
        raise RuntimeError("BIP-340 nonce reduced to zero")
    r_pt = _point_mul(k0)
    assert r_pt is not None
    k = k0 if (r_pt[1] % 2 == 0) else (_SECP256K1_N - k0)
    r_bytes = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(engine.tagged_hash("BIP0340/challenge", r_bytes + pub_x + msg), "big") % _SECP256K1_N
    s = (k + e * d) % _SECP256K1_N
    return r_bytes + s.to_bytes(32, "big")


def verify_schnorr(
    engine: WeightSha256Engine,
    pubkey_x: bytes,
    sig: bytes,
    msg: bytes,
) -> bool:
    """Verify a 64-byte BIP-340 Schnorr signature strictly using weight-resident SHA-256."""
    if len(pubkey_x) != 32 or len(sig) != 64:
        return False
    pt = _lift_x(pubkey_x)
    if pt is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= _SECP256K1_P or s >= _SECP256K1_N:
        return False
    e = int.from_bytes(engine.tagged_hash("BIP0340/challenge", sig[:32] + pubkey_x + msg), "big") % _SECP256K1_N
    s_g = _point_mul(s)
    neg_e_p = _point_mul((_SECP256K1_N - e) % _SECP256K1_N, pt)
    r_pt = _point_add(s_g, neg_e_p)
    if r_pt is None or (r_pt[1] & 1) != 0 or r_pt[0] != r:
        return False
    return True


def sign_payload_digest(engine: WeightSha256Engine, seckey: bytes, payload: bytes) -> bytes:
    """Hash arbitrary payload to 32-byte digest in `sha256.*` weights, then sign with BIP-340."""
    return sign_schnorr(engine, seckey, engine.sha256_full(payload))


def verify_payload_digest(engine: WeightSha256Engine, pubkey_x: bytes, sig: bytes, payload: bytes) -> bool:
    """Hash arbitrary payload to 32-byte digest in `sha256.*` weights, then verify BIP-340."""
    return verify_schnorr(engine, pubkey_x, sig, engine.sha256_full(payload))


# ---------------------------------------------------------------------------
# Weight-Resident Prefix-State Merkle Tree Over T Tokens (Default T = 4096)
# ---------------------------------------------------------------------------

def token_leaf_preimage(index: int, token_id: int) -> bytes:
    """Canonical 19-byte leaf preimage (1 SHA-256 block) for token `(index, token_id)`."""
    _require_int(index, "index", minimum=0, maximum=0xFFFFFFFF)
    _require_int(token_id, "token_id", minimum=0, maximum=0xFFFFFFFF)
    return TAG_TOK_LEAF + struct.pack(">II", index, token_id)


def pad_leaf_preimage(index: int) -> bytes:
    """Canonical 15-byte padding leaf preimage for unused power-of-two slots."""
    _require_int(index, "index", minimum=0, maximum=0xFFFFFFFF)
    return TAG_PAD_LEAF + struct.pack(">I", index)


def merkle_node_preimage(left32: bytes, right32: bytes) -> bytes:
    """Canonical 76-byte internal Merkle node preimage (`<= 120B` circuit limit)."""
    if len(left32) != 32 or len(right32) != 32:
        raise ValueError("Merkle node inputs must be two 32-byte digests")
    return TAG_MERKLE_NODE + left32 + right32


def hash_token_leaf(engine: WeightSha256Engine, index: int, token_id: int) -> bytes:
    return engine.sha256_bytes(token_leaf_preimage(index, token_id))


def hash_merkle_node(engine: WeightSha256Engine, left32: bytes, right32: bytes) -> bytes:
    return engine.sha256_bytes(merkle_node_preimage(left32, right32))


def compute_state_root(
    engine: WeightSha256Engine,
    context_sha256: bytes,
    merkle_root: bytes,
    total_tokens: int,
) -> bytes:
    """Bind `context_sha256`, `merkle_root`, and exact token count `T` strictly in `sha256.*` weights."""
    if len(context_sha256) != 32 or len(merkle_root) != 32:
        raise ValueError("context_sha256 and merkle_root must be 32 bytes")
    _require_int(total_tokens, "total_tokens", minimum=1, maximum=0xFFFFFFFF)
    return engine.sha256_bytes(TAG_STATE_ROOT + context_sha256 + merkle_root + struct.pack(">I", total_tokens))


def compute_prefix_sha256_from_left_subtrees(
    engine: WeightSha256Engine,
    context_sha256: bytes,
    t_star: int,
    agreed_left_subtrees: Sequence[bytes],
) -> bytes:
    """Compute canonical `prefix_sha256(t*)` strictly in `sha256.*` weights.

    `agreed_left_subtrees` MUST be the exact ordered MSB-to-LSB list of left-sibling
    Merkle subtree roots covering `[0, t*)` (count equals `t_star.bit_count()`).
    """
    if len(context_sha256) != 32:
        raise ValueError("context_sha256 must be 32 bytes")
    _require_int(t_star, "t_star", minimum=0, maximum=0xFFFFFFFF)
    expected_count = t_star.bit_count()
    if len(agreed_left_subtrees) != expected_count:
        raise ValueError(
            f"Expected {expected_count} left-subtree roots for t_star={t_star}, got {len(agreed_left_subtrees)}"
        )
    acc = engine.sha256_bytes(TAG_PFX_INIT + context_sha256 + struct.pack(">I", t_star))
    for sub in agreed_left_subtrees:
        if len(sub) != 32:
            raise ValueError("Every left-subtree root must be 32 bytes")
        acc = engine.sha256_bytes(TAG_PFX_FOLD + acc + sub)
    return acc


def compute_prefix_sha256_from_tokens(
    engine: WeightSha256Engine,
    context_sha256: bytes,
    prefix_tokens: Sequence[int],
) -> bytes:
    """Compute canonical `prefix_sha256` directly from raw prefix tokens `[y_0..y_{t*-1}]`.

    Decomposes `[0, t*)` into its unique dyadic power-of-two Merkle subtrees (MSB-to-LSB),
    hashes leaves and internal nodes strictly inside `sha256.*` weights, and folds them
    identically to `compute_prefix_sha256_from_left_subtrees`.
    """
    t_star = len(prefix_tokens)
    if t_star == 0:
        return compute_prefix_sha256_from_left_subtrees(engine, context_sha256, 0, ())

    leaf_preimages = [token_leaf_preimage(i, _require_int(tok, f"prefix_tokens[{i}]", minimum=0)) for i, tok in enumerate(prefix_tokens)]
    leaves = engine.sha256_batch(leaf_preimages)

    left_subtrees: list[bytes] = []
    pos = 0
    for bit in range(t_star.bit_length() - 1, -1, -1):
        if (t_star >> bit) & 1:
            span = 1 << bit
            lvl = leaves[pos : pos + span]
            while len(lvl) > 1:
                pairs = [merkle_node_preimage(lvl[j], lvl[j + 1]) for j in range(0, len(lvl), 2)]
                lvl = engine.sha256_batch(pairs)
            left_subtrees.append(lvl[0])
            pos += span
    assert pos == t_star
    return compute_prefix_sha256_from_left_subtrees(engine, context_sha256, t_star, left_subtrees)


def verify_merkle_inclusion(
    engine: WeightSha256Engine,
    leaf_hash: bytes,
    index: int,
    siblings_bottom_up: Sequence[bytes],
    expected_root: bytes,
) -> bool:
    """Verify a bottom-up Merkle inclusion proof strictly in `sha256.*` weights."""
    if len(leaf_hash) != 32 or len(expected_root) != 32:
        return False
    depth = len(siblings_bottom_up)
    if index < 0 or index >= (1 << depth):
        return False
    cur = leaf_hash
    idx = index
    for sib in siblings_bottom_up:
        if len(sib) != 32:
            return False
        if (idx & 1) == 0:
            cur = hash_merkle_node(engine, cur, sib)
        else:
            cur = hash_merkle_node(engine, sib, cur)
        idx >>= 1
    return _ct_equal(cur, expected_root)


def extract_left_subtrees_from_proof(index: int, siblings_bottom_up: Sequence[bytes]) -> list[bytes]:
    """Extract ordered MSB-to-LSB left-sibling hashes covering `[0, index)` from a bottom-up proof."""
    depth = len(siblings_bottom_up)
    left_subtrees: list[bytes] = []
    for bit in range(depth - 1, -1, -1):
        if (index >> bit) & 1:
            left_subtrees.append(siblings_bottom_up[bit])
    return left_subtrees


class PrefixMerkleTree:
    """Binary prefix-state Merkle commitment tree over `T` tokens strictly in `sha256.*` weights.

    `levels[0]` holds the `N = next_power_of_two(T)` leaf hashes; `levels[depth]` holds
    `[merkle_root]` where `depth = log2(N)` (`12` for `T = 4096`).
    """

    def __init__(
        self,
        *,
        context_sha256: bytes,
        tokens: list[int],
        capacity: int,
        depth: int,
        levels: list[list[bytes]],
        state_root: bytes,
        logprobs_mn: list[int] | None = None,
    ) -> None:
        self.context_sha256 = context_sha256
        self.tokens = list(tokens)
        self.total_tokens = len(tokens)
        self.capacity = capacity
        self.depth = depth
        self.levels = levels
        self.merkle_root = levels[depth][0]
        self.state_root = state_root
        self.logprobs_mn = list(logprobs_mn) if logprobs_mn is not None else [0] * len(tokens)

    @classmethod
    def build(
        cls,
        engine: WeightSha256Engine,
        context_sha256: bytes,
        tokens: Sequence[int],
        *,
        logprobs_mn: Sequence[int] | None = None,
    ) -> PrefixMerkleTree:
        """Build full prefix-state Merkle tree from scratch strictly inside `sha256.*` weights."""
        if len(context_sha256) != 32:
            raise ValueError("context_sha256 must be 32 bytes")
        if not tokens:
            raise ValueError("tokens must be non-empty")
        norm_tokens = [_require_int(t, f"tokens[{i}]", minimum=0, maximum=0xFFFFFFFF) for i, t in enumerate(tokens)]
        if logprobs_mn is not None:
            if len(logprobs_mn) != len(norm_tokens):
                raise ValueError("logprobs_mn length must match tokens length")
            norm_lps = [_require_int(lp, f"logprobs_mn[{i}]", maximum=0) for i, lp in enumerate(logprobs_mn)]
        else:
            norm_lps = [0] * len(norm_tokens)

        total = len(norm_tokens)
        capacity = _next_power_of_two(total)
        depth = capacity.bit_length() - 1

        leaf_preimages: list[bytes] = [token_leaf_preimage(i, tok) for i, tok in enumerate(norm_tokens)]
        for i in range(total, capacity):
            leaf_preimages.append(pad_leaf_preimage(i))

        levels: list[list[bytes]] = [engine.sha256_batch(leaf_preimages)]
        cur = levels[0]
        while len(cur) > 1:
            pairs = [merkle_node_preimage(cur[j], cur[j + 1]) for j in range(0, len(cur), 2)]
            cur = engine.sha256_batch(pairs)
            levels.append(cur)

        merkle_root = levels[depth][0]
        state_root = compute_state_root(engine, context_sha256, merkle_root, total)
        return cls(
            context_sha256=context_sha256,
            tokens=norm_tokens,
            capacity=capacity,
            depth=depth,
            levels=levels,
            state_root=state_root,
            logprobs_mn=norm_lps,
        )

    def with_updates(
        self,
        engine: WeightSha256Engine,
        updates: dict[int, int],
        *,
        logprob_updates_mn: dict[int, int] | None = None,
    ) -> PrefixMerkleTree:
        """Create an updated `PrefixMerkleTree` by recomputing modified leaves & ancestors in `sha256.*` weights.

        Mathematically bit-identical to `PrefixMerkleTree.build(...)` on the full updated
        token sequence, recomputing only affected leaf-to-root paths in `O(k log N)` hashes.
        """
        new_tokens = list(self.tokens)
        new_lps = list(self.logprobs_mn)
        new_levels = [list(lvl) for lvl in self.levels]

        dirty_indices: set[int] = set()
        leaf_items: list[tuple[int, bytes]] = []
        for idx, tok in sorted(updates.items()):
            _require_int(idx, "update_index", minimum=0, maximum=self.total_tokens - 1)
            _require_int(tok, "update_token", minimum=0, maximum=0xFFFFFFFF)
            new_tokens[idx] = tok
            dirty_indices.add(idx)
            leaf_items.append((idx, token_leaf_preimage(idx, tok)))
        if logprob_updates_mn:
            for idx, lp in logprob_updates_mn.items():
                _require_int(idx, "lp_index", minimum=0, maximum=self.total_tokens - 1)
                new_lps[idx] = _require_int(lp, "lp_value", maximum=0)

        if leaf_items:
            hashed = engine.sha256_batch([pre for _, pre in leaf_items])
            for (idx, _), digest in zip(leaf_items, hashed):
                new_levels[0][idx] = digest

            cur_dirty = sorted({i >> 1 for i in dirty_indices})
            for lvl_idx in range(1, self.depth + 1):
                prev = new_levels[lvl_idx - 1]
                preimages = [merkle_node_preimage(prev[2 * p], prev[2 * p + 1]) for p in cur_dirty]
                hashed_lvl = engine.sha256_batch(preimages)
                for p, digest in zip(cur_dirty, hashed_lvl):
                    new_levels[lvl_idx][p] = digest
                cur_dirty = sorted({p >> 1 for p in cur_dirty})

        merkle_root = new_levels[self.depth][0]
        state_root = compute_state_root(engine, self.context_sha256, merkle_root, self.total_tokens)
        return PrefixMerkleTree(
            context_sha256=self.context_sha256,
            tokens=new_tokens,
            capacity=self.capacity,
            depth=self.depth,
            levels=new_levels,
            state_root=state_root,
            logprobs_mn=new_lps,
        )

    def node_for_interval(self, lo: int, hi: int) -> bytes:
        """Return the exact Merkle node covering aligned power-of-two interval `[lo, hi)`."""
        span = hi - lo
        if span <= 0 or (span & (span - 1)) != 0 or (lo % span) != 0 or hi > self.capacity:
            raise ValueError(f"Interval [{lo}, {hi}) is not an aligned dyadic subtree of capacity {self.capacity}")
        level = span.bit_length() - 1
        idx = lo // span
        return self.levels[level][idx]

    def split_interval(self, lo: int, hi: int) -> tuple[bytes, bytes]:
        """Return `(left_hash, right_hash)` children of aligned interval `[lo, hi)`."""
        span = hi - lo
        if span < 2 or (span & (span - 1)) != 0:
            raise ValueError(f"Cannot bisect interval [{lo}, {hi})")
        mid = (lo + hi) // 2
        return self.node_for_interval(lo, mid), self.node_for_interval(mid, hi)

    def inclusion_proof(self, index: int) -> list[bytes]:
        """Return bottom-up sibling hashes `[sib_0, ..., sib_{depth-1}]` for `index`."""
        _require_int(index, "index", minimum=0, maximum=self.capacity - 1)
        siblings: list[bytes] = []
        idx = index
        for lvl in range(self.depth):
            siblings.append(self.levels[lvl][idx ^ 1])
            idx >>= 1
        return siblings

    def prefix_sha256(self, engine: WeightSha256Engine, t_star: int) -> bytes:
        """Compute canonical `prefix_sha256(t*)` from left-sibling subtrees in `O(log T)` hashes."""
        _require_int(t_star, "t_star", minimum=0, maximum=self.total_tokens)
        if t_star == 0:
            return compute_prefix_sha256_from_left_subtrees(engine, self.context_sha256, 0, ())
        if t_star == self.capacity:
            return compute_prefix_sha256_from_left_subtrees(engine, self.context_sha256, t_star, (self.merkle_root,))
        proof = self.inclusion_proof(t_star)
        left_subs = extract_left_subtrees_from_proof(t_star, proof)
        return compute_prefix_sha256_from_left_subtrees(engine, self.context_sha256, t_star, left_subs)


# ---------------------------------------------------------------------------
# Protocol Data Structures (`p4i/v2` Bisection Messages & `p4i_dispute_step`)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SignedRootCommitment:
    job_id: str
    role: str  # "worker" | "challenger"
    pubkey_hex: str
    context_sha256: str
    model_weights_sha256: str
    chat_template_sha256: str
    merkle_root: str
    state_root: str
    total_tokens: int
    sig_bip340: str

    def signing_payload(self) -> bytes:
        body = {
            "v": P4I_VERSION,
            "job_id": self.job_id,
            "role": self.role,
            "pubkey": self.pubkey_hex,
            "context_sha256": self.context_sha256,
            "model_weights_sha256": self.model_weights_sha256,
            "chat_template_sha256": self.chat_template_sha256,
            "merkle_root": self.merkle_root,
            "state_root": self.state_root,
            "total_tokens": self.total_tokens,
        }
        return TAG_COMMIT_ROOT + _canonical_json_bytes(body)


def sign_root_commitment(
    engine: WeightSha256Engine,
    *,
    seckey: bytes,
    job_id: str,
    role: str,
    model_weights_sha256: str,
    chat_template_sha256: str,
    tree: PrefixMerkleTree,
) -> SignedRootCommitment:
    if role not in ("worker", "challenger"):
        raise ValueError(f"Invalid role: {role!r}")
    pub, _ = compute_xonly_pubkey(seckey)
    stub = SignedRootCommitment(
        job_id=job_id,
        role=role,
        pubkey_hex=pub.hex(),
        context_sha256=tree.context_sha256.hex(),
        model_weights_sha256=model_weights_sha256,
        chat_template_sha256=chat_template_sha256,
        merkle_root=tree.merkle_root.hex(),
        state_root=tree.state_root.hex(),
        total_tokens=tree.total_tokens,
        sig_bip340="",
    )
    sig = sign_payload_digest(engine, seckey, stub.signing_payload()).hex()
    return SignedRootCommitment(
        job_id=stub.job_id,
        role=stub.role,
        pubkey_hex=stub.pubkey_hex,
        context_sha256=stub.context_sha256,
        model_weights_sha256=stub.model_weights_sha256,
        chat_template_sha256=stub.chat_template_sha256,
        merkle_root=stub.merkle_root,
        state_root=stub.state_root,
        total_tokens=stub.total_tokens,
        sig_bip340=sig,
    )


def verify_root_commitment(engine: WeightSha256Engine, commit: SignedRootCommitment) -> tuple[bool, str]:
    try:
        pub = _require_hex32(commit.pubkey_hex, "pubkey_hex")
        ctx = _require_hex32(commit.context_sha256, "context_sha256")
        _require_hex32(commit.model_weights_sha256, "model_weights_sha256")
        _require_hex32(commit.chat_template_sha256, "chat_template_sha256")
        mroot = _require_hex32(commit.merkle_root, "merkle_root")
        sroot = _require_hex32(commit.state_root, "state_root")
        _require_int(commit.total_tokens, "total_tokens", minimum=1)
        sig = bytes.fromhex(commit.sig_bip340)
    except ValueError as exc:
        return False, f"malformed_commitment:{exc}"
    expected_state = compute_state_root(engine, ctx, mroot, commit.total_tokens)
    if not _ct_equal(expected_state, sroot):
        return False, "state_root_mismatch"
    if not verify_payload_digest(engine, pub, sig, commit.signing_payload()):
        return False, "invalid_commitment_signature"
    return True, "ok"


@dataclass(frozen=True)
class BisectionSplitMessage:
    job_id: str
    round_idx: int
    lo: int
    hi: int
    mid: int
    left_hash: str
    right_hash: str
    block_height: int
    worker_pubkey: str
    sig_bip340: str

    def signing_payload(self) -> bytes:
        return (
            TAG_ROUND_SPLIT
            + struct.pack(">HIIIQ", self.round_idx, self.lo, self.hi, self.mid, self.block_height)
            + bytes.fromhex(self.left_hash)
            + bytes.fromhex(self.right_hash)
            + bytes.fromhex(self.worker_pubkey)
            + self.job_id.encode("utf-8")
        )


@dataclass(frozen=True)
class BisectionChoiceMessage:
    job_id: str
    round_idx: int
    lo: int
    hi: int
    mid: int
    branch: str  # "LEFT" | "RIGHT"
    left_hash: str
    right_hash: str
    block_height: int
    challenger_pubkey: str
    sig_bip340: str

    def signing_payload(self) -> bytes:
        b_flag = 0 if self.branch == "LEFT" else 1
        return (
            TAG_ROUND_CHOICE
            + struct.pack(">HIIIBQ", self.round_idx, self.lo, self.hi, self.mid, b_flag, self.block_height)
            + bytes.fromhex(self.left_hash)
            + bytes.fromhex(self.right_hash)
            + bytes.fromhex(self.challenger_pubkey)
            + self.job_id.encode("utf-8")
        )


@dataclass(frozen=True)
class LeafRevealMessage:
    job_id: str
    role: str  # "worker" | "challenger"
    t_star: int
    token_id: int
    claimed_logprob_mn: int
    margin_gap_mn: int
    block_height: int
    pubkey: str
    sig_bip340: str

    def signing_payload(self) -> bytes:
        r_flag = 0 if self.role == "worker" else 1
        return (
            TAG_LEAF_REVEAL
            + struct.pack(">BIIiiQ", r_flag, self.t_star, self.token_id, self.claimed_logprob_mn, self.margin_gap_mn, self.block_height)
            + bytes.fromhex(self.pubkey)
            + self.job_id.encode("utf-8")
        )


@dataclass(frozen=True)
class DisputeStepProof:
    """Compact self-contained `p4i_dispute_step` fraud proof isolated via O(log2 T) bisection."""

    v: str
    op: str
    job_id: str
    t_star: int
    prefix_sha256: str
    claimed_token: int
    challenger_token: int
    margin_gap_mn: int
    total_tokens: int
    capacity: int
    rounds_taken: int
    context_sha256: str
    model_weights_sha256: str
    chat_template_sha256: str
    worker_pubkey: str
    challenger_pubkey: str
    worker_merkle_root: str
    challenger_merkle_root: str
    worker_state_root: str
    challenger_state_root: str
    worker_leaf_hash: str
    challenger_leaf_hash: str
    worker_claimed_logprob_mn: int
    challenger_logprob_mn: int
    worker_merkle_proof: tuple[str, ...]
    challenger_merkle_proof: tuple[str, ...]
    bisection_transcript_sha256: str
    worker_commit_sig_bip340: str
    challenger_commit_sig_bip340: str
    proof_sha256: str
    challenger_proof_sig_bip340: str
    in_weights: bool = True

    @property
    def agreed_left_subtrees(self) -> tuple[str, ...]:
        """Deterministically derive MSB-to-LSB left-sibling hashes covering `[0, t*)`."""
        sibs = [bytes.fromhex(h) for h in self.worker_merkle_proof]
        return tuple(h.hex() for h in extract_left_subtrees_from_proof(self.t_star, sibs))

    def core_tuple_dict(self) -> dict[str, Any]:
        """Return the compact 6-field `p4i_dispute_step` core tuple."""
        return {
            "job_id": self.job_id,
            "t_star": self.t_star,
            "prefix_sha256": self.prefix_sha256,
            "claimed_token": self.claimed_token,
            "challenger_token": self.challenger_token,
            "margin_gap_mn": self.margin_gap_mn,
        }

    def unsigned_body_dict(self) -> dict[str, Any]:
        return {
            "v": self.v,
            "op": self.op,
            "job_id": self.job_id,
            "t_star": self.t_star,
            "prefix_sha256": self.prefix_sha256,
            "claimed_token": self.claimed_token,
            "challenger_token": self.challenger_token,
            "margin_gap_mn": self.margin_gap_mn,
            "total_tokens": self.total_tokens,
            "capacity": self.capacity,
            "rounds_taken": self.rounds_taken,
            "context_sha256": self.context_sha256,
            "model_weights_sha256": self.model_weights_sha256,
            "chat_template_sha256": self.chat_template_sha256,
            "worker_pubkey": self.worker_pubkey,
            "challenger_pubkey": self.challenger_pubkey,
            "worker_merkle_root": self.worker_merkle_root,
            "challenger_merkle_root": self.challenger_merkle_root,
            "worker_state_root": self.worker_state_root,
            "challenger_state_root": self.challenger_state_root,
            "worker_leaf_hash": self.worker_leaf_hash,
            "challenger_leaf_hash": self.challenger_leaf_hash,
            "worker_claimed_logprob_mn": self.worker_claimed_logprob_mn,
            "challenger_logprob_mn": self.challenger_logprob_mn,
            "worker_merkle_proof": list(self.worker_merkle_proof),
            "challenger_merkle_proof": list(self.challenger_merkle_proof),
            "bisection_transcript_sha256": self.bisection_transcript_sha256,
            "worker_commit_sig_bip340": self.worker_commit_sig_bip340,
            "challenger_commit_sig_bip340": self.challenger_commit_sig_bip340,
            "in_weights": self.in_weights,
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.unsigned_body_dict()
        out["proof_sha256"] = self.proof_sha256
        out["challenger_proof_sig_bip340"] = self.challenger_proof_sig_bip340
        return out

    def serialized_bytes(self) -> bytes:
        return _canonical_json_bytes(self.to_dict())


def compute_dispute_proof_sha256(engine: WeightSha256Engine, proof: DisputeStepProof) -> str:
    return engine.sha256_full(TAG_DISPUTE_PROOF + _canonical_json_bytes(proof.unsigned_body_dict())).hex()


# ---------------------------------------------------------------------------
# Exact-Integer Zero-Sum Bond & Escrow Settlement (ZERO Floats)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SettlementLedger:
    verdict: str
    reason: str
    escrow_in_sats: int
    worker_bond_in_sats: int
    challenger_bond_in_sats: int
    buyer_refund_sats: int
    worker_payout_sats: int
    challenger_payout_sats: int
    committee_payouts_sats: dict[str, int]
    burn_sats: int
    supply_drift: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "reason": self.reason,
            "escrow_in_sats": self.escrow_in_sats,
            "worker_bond_in_sats": self.worker_bond_in_sats,
            "challenger_bond_in_sats": self.challenger_bond_in_sats,
            "buyer_refund_sats": self.buyer_refund_sats,
            "worker_payout_sats": self.worker_payout_sats,
            "challenger_payout_sats": self.challenger_payout_sats,
            "committee_payouts_sats": dict(self.committee_payouts_sats),
            "burn_sats": self.burn_sats,
            "supply_drift": self.supply_drift,
        }


def _settle_zero_sum(
    *,
    verdict: str,
    reason: str,
    escrow_sats: int,
    worker_bond_sats: int,
    challenger_bond_sats: int,
    slash_target: str,  # "worker" | "challenger"
    committee_pubkeys: Sequence[str] = (),
    winner_bounty_bps: int = DEFAULT_CHALLENGER_BOUNTY_BPS,
    committee_fee_bps: int = DEFAULT_COMMITTEE_FEE_BPS,
) -> SettlementLedger:
    """Compute exact-integer closed-system bond/escrow settlement with `supply_drift == 0`."""
    _require_int(escrow_sats, "escrow_sats", minimum=0)
    _require_int(worker_bond_sats, "worker_bond_sats", minimum=0)
    _require_int(challenger_bond_sats, "challenger_bond_sats", minimum=0)
    _require_int(winner_bounty_bps, "winner_bounty_bps", minimum=0, maximum=10_000)
    _require_int(committee_fee_bps, "committee_fee_bps", minimum=0, maximum=10_000)
    if winner_bounty_bps + committee_fee_bps > 10_000:
        raise ValueError("winner_bounty_bps + committee_fee_bps cannot exceed 10000")

    total_in = escrow_sats + worker_bond_sats + challenger_bond_sats
    committee_payouts: dict[str, int] = {}

    if slash_target == "worker":
        slashed = worker_bond_sats
        bounty = (slashed * winner_bounty_bps) // 10_000
        comm_total = (slashed * committee_fee_bps) // 10_000 if committee_pubkeys else 0
        if committee_pubkeys:
            per_peer = comm_total // len(committee_pubkeys)
            comm_distributed = 0
            for pk in committee_pubkeys:
                committee_payouts[pk] = per_peer
                comm_distributed += per_peer
        else:
            comm_distributed = 0
        burn_sats = slashed - bounty - comm_distributed
        buyer_refund = escrow_sats  # 100% buyer refund on proven worker fraud or forfeit
        worker_payout = 0
        challenger_payout = challenger_bond_sats + bounty
    elif slash_target == "challenger":
        slashed = challenger_bond_sats
        bounty = (slashed * winner_bounty_bps) // 10_000
        comm_total = (slashed * committee_fee_bps) // 10_000 if committee_pubkeys else 0
        if committee_pubkeys:
            per_peer = comm_total // len(committee_pubkeys)
            comm_distributed = 0
            for pk in committee_pubkeys:
                committee_payouts[pk] = per_peer
                comm_distributed += per_peer
        else:
            comm_distributed = 0
        burn_sats = slashed - bounty - comm_distributed
        buyer_refund = 0
        worker_payout = escrow_sats + worker_bond_sats + bounty
        challenger_payout = 0
    else:
        raise ValueError(f"Unknown slash_target: {slash_target!r}")

    total_out = buyer_refund + worker_payout + challenger_payout + sum(committee_payouts.values()) + burn_sats
    drift = total_in - total_out
    if drift != 0:
        raise RuntimeError(f"Closed-system zero-sum violation: drift={drift}")

    return SettlementLedger(
        verdict=verdict,
        reason=reason,
        escrow_in_sats=escrow_sats,
        worker_bond_in_sats=worker_bond_sats,
        challenger_bond_in_sats=challenger_bond_sats,
        buyer_refund_sats=buyer_refund,
        worker_payout_sats=worker_payout,
        challenger_payout_sats=challenger_payout,
        committee_payouts_sats=committee_payouts,
        burn_sats=burn_sats,
        supply_drift=drift,
    )


# ---------------------------------------------------------------------------
# Interactive O(log2 T) Binary-Search Bisection Court State Machine
# ---------------------------------------------------------------------------

class BisectionCourtError(Exception):
    """Structured error raised on invalid bisection state transitions or proofs."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class BisectionCourt:
    """Interactive binary-search dispute engine isolating the exact first divergent token `t*`.

    Protocol Phases:
      - `AWAITING_WORKER_SPLIT` (round 1..D): Worker A publishes `(left_A, right_A)`
        whose weight-resident Merkle parent hash MUST equal `current_node_A`.
      - `AWAITING_CHALLENGER_CHOICE` (round 1..D): Challenger B publishes `(left_B, right_B)`
        matching `current_node_B` and selects `"LEFT"` iff `left_A != left_B`, else `"RIGHT"`.
      - `AWAITING_WORKER_REVEAL`: Once `hi - lo == 1` (`t* = lo`), Worker A reveals
        `(claimed_token, claimed_logprob_mn)` matching `current_node_A`.
      - `AWAITING_CHALLENGER_REVEAL`: Challenger B reveals `(challenger_token, margin_gap_mn)`
        matching `current_node_B`, finalizing the compact `DisputeStepProof`.
      - `PROOF_READY`: Self-contained `p4i_dispute_step` emitted for 3-peer tie-breaker.
      - `FORFEITED`: Either side timed out past `deadline_block` or submitted a provably
        invalid Merkle split/branch/reveal, triggering immediate zero-sum settlement.
    """

    def __init__(
        self,
        engine: WeightSha256Engine,
        *,
        worker_commit: SignedRootCommitment,
        challenger_commit: SignedRootCommitment,
        start_block: int,
        round_timeout_blocks: int = DEFAULT_ROUND_TIMEOUT_BLOCKS,
        escrow_sats: int = 10_000,
        worker_bond_sats: int = 100_000,
        challenger_bond_sats: int = 100_000,
    ) -> None:
        self.engine = engine
        self.worker_commit = worker_commit
        self.challenger_commit = challenger_commit
        self.start_block = _require_int(start_block, "start_block", minimum=0)
        self.round_timeout_blocks = _require_int(round_timeout_blocks, "round_timeout_blocks", minimum=1)
        self.escrow_sats = _require_int(escrow_sats, "escrow_sats", minimum=0)
        self.worker_bond_sats = _require_int(worker_bond_sats, "worker_bond_sats", minimum=0)
        self.challenger_bond_sats = _require_int(challenger_bond_sats, "challenger_bond_sats", minimum=0)

        # Verify both signed root commitments strictly in sha256.* weights
        ok_w, reason_w = verify_root_commitment(engine, worker_commit)
        if not ok_w:
            raise BisectionCourtError("INVALID_WORKER_COMMIT", reason_w)
        ok_c, reason_c = verify_root_commitment(engine, challenger_commit)
        if not ok_c:
            raise BisectionCourtError("INVALID_CHALLENGER_COMMIT", reason_c)

        if worker_commit.role != "worker" or challenger_commit.role != "challenger":
            raise BisectionCourtError("INVALID_ROLES", "Expected worker and challenger roles")
        if worker_commit.job_id != challenger_commit.job_id:
            raise BisectionCourtError("JOB_ID_MISMATCH", "Worker and challenger job_id differ")
        if worker_commit.pubkey_hex == challenger_commit.pubkey_hex:
            raise BisectionCourtError("SAME_IDENTITY", "Challenger pubkey must differ from worker pubkey")
        if worker_commit.context_sha256 != challenger_commit.context_sha256:
            raise BisectionCourtError("CONTEXT_MISMATCH", "Worker and challenger context_sha256 differ")
        if worker_commit.model_weights_sha256 != challenger_commit.model_weights_sha256:
            raise BisectionCourtError("MODEL_WEIGHTS_MISMATCH", "Challenger must run same-as-advertised weights")
        if worker_commit.chat_template_sha256 != challenger_commit.chat_template_sha256:
            raise BisectionCourtError("CHAT_TEMPLATE_MISMATCH", "Challenger must use same chat template")
        if worker_commit.total_tokens != challenger_commit.total_tokens:
            raise BisectionCourtError("TOKEN_LENGTH_MISMATCH", "Worker and challenger token counts differ")
        if worker_commit.merkle_root == challenger_commit.merkle_root:
            raise BisectionCourtError("NO_DIVERGENCE", "Identical Merkle roots require no bisection dispute")

        self.job_id = worker_commit.job_id
        self.total_tokens = worker_commit.total_tokens
        self.capacity = _next_power_of_two(self.total_tokens)
        self.max_rounds = self.capacity.bit_length() - 1  # exact log2(N) (12 for T=4096)

        self.lo = 0
        self.hi = self.capacity
        self.round_idx = 0
        self.current_node_worker = bytes.fromhex(worker_commit.merkle_root)
        self.current_node_challenger = bytes.fromhex(challenger_commit.merkle_root)
        self.last_action_block = self.start_block
        self.deadline_block = self.start_block + self.round_timeout_blocks

        self.pending_split: BisectionSplitMessage | None = None
        self.round_history: list[dict[str, Any]] = []
        # Top-down sibling lists (reversed at end to produce bottom-up Merkle proofs)
        self._worker_siblings_top_down: list[bytes] = []
        self._challenger_siblings_top_down: list[bytes] = []
        self._agreed_left_subtrees: list[bytes] = []

        self.worker_reveal: LeafRevealMessage | None = None
        self.challenger_reveal: LeafRevealMessage | None = None
        self.dispute_proof: DisputeStepProof | None = None
        self.forfeit_settlement: SettlementLedger | None = None

        self.phase = "AWAITING_WORKER_REVEAL" if self.max_rounds == 0 else "AWAITING_WORKER_SPLIT"

    def _check_not_terminal(self) -> None:
        if self.phase in ("PROOF_READY", "FORFEITED"):
            raise BisectionCourtError("COURT_TERMINAL", f"Court already in terminal phase {self.phase}")

    def _forfeit(self, *, loser: str, verdict: str, reason: str) -> SettlementLedger:
        self.phase = "FORFEITED"
        self.forfeit_settlement = _settle_zero_sum(
            verdict=verdict,
            reason=reason,
            escrow_sats=self.escrow_sats,
            worker_bond_sats=self.worker_bond_sats,
            challenger_bond_sats=self.challenger_bond_sats,
            slash_target=loser,
        )
        return self.forfeit_settlement

    def claim_timeout_forfeit(self, current_block: int) -> SettlementLedger:
        """Enforce deadline timeout forfeit when the active party fails to respond in time."""
        self._check_not_terminal()
        _require_int(current_block, "current_block", minimum=self.last_action_block)
        if current_block <= self.deadline_block:
            raise BisectionCourtError(
                "DEADLINE_NOT_EXPIRED",
                f"Block {current_block} has not passed deadline {self.deadline_block}",
            )
        if self.phase in ("AWAITING_WORKER_SPLIT", "AWAITING_WORKER_REVEAL"):
            return self._forfeit(
                loser="worker",
                verdict="WORKER_FORFEIT_SLASHED",
                reason=f"timeout_worker_at_phase_{self.phase}_round_{self.round_idx + 1}_block_{current_block}",
            )
        if self.phase in ("AWAITING_CHALLENGER_CHOICE", "AWAITING_CHALLENGER_REVEAL"):
            return self._forfeit(
                loser="challenger",
                verdict="CHALLENGER_FORFEIT_SETTLED",
                reason=f"timeout_challenger_at_phase_{self.phase}_round_{self.round_idx + 1}_block_{current_block}",
            )
        raise BisectionCourtError("UNEXPECTED_PHASE", f"Cannot timeout in phase {self.phase}")

    def submit_worker_split(self, msg: BisectionSplitMessage) -> dict[str, Any]:
        """Process Worker A's bisection split `(left_hash, right_hash)` for `[lo, hi)`."""
        self._check_not_terminal()
        if self.phase != "AWAITING_WORKER_SPLIT":
            raise BisectionCourtError("WRONG_PHASE", f"Expected AWAITING_WORKER_SPLIT, got {self.phase}")
        _require_int(msg.block_height, "block_height", minimum=self.last_action_block)
        if msg.block_height > self.deadline_block:
            settlement = self.claim_timeout_forfeit(msg.block_height)
            return {"accepted": False, "forfeited": True, "settlement": settlement.to_dict()}

        expected_round = self.round_idx + 1
        expected_mid = (self.lo + self.hi) // 2
        if (
            msg.job_id != self.job_id
            or msg.round_idx != expected_round
            or msg.lo != self.lo
            or msg.hi != self.hi
            or msg.mid != expected_mid
            or msg.worker_pubkey != self.worker_commit.pubkey_hex
        ):
            raise BisectionCourtError("INVALID_SPLIT_ENVELOPE", "Split coordinates or worker identity mismatch")

        left_b = _require_hex32(msg.left_hash, "left_hash")
        right_b = _require_hex32(msg.right_hash, "right_hash")
        pub_b = bytes.fromhex(self.worker_commit.pubkey_hex)
        sig_b = bytes.fromhex(msg.sig_bip340)
        if not verify_payload_digest(self.engine, pub_b, sig_b, msg.signing_payload()):
            settlement = self._forfeit(
                loser="worker",
                verdict="WORKER_FORFEIT_SLASHED",
                reason=f"invalid_worker_signature_round_{expected_round}",
            )
            return {"accepted": False, "forfeited": True, "settlement": settlement.to_dict()}

        parent_b = hash_merkle_node(self.engine, left_b, right_b)
        if not _ct_equal(parent_b, self.current_node_worker):
            settlement = self._forfeit(
                loser="worker",
                verdict="WORKER_FORFEIT_SLASHED",
                reason=f"invalid_merkle_split_worker_round_{expected_round}",
            )
            return {"accepted": False, "forfeited": True, "settlement": settlement.to_dict()}

        self.pending_split = msg
        self.last_action_block = msg.block_height
        self.deadline_block = msg.block_height + self.round_timeout_blocks
        self.phase = "AWAITING_CHALLENGER_CHOICE"
        return {
            "accepted": True,
            "forfeited": False,
            "round_idx": expected_round,
            "lo": self.lo,
            "hi": self.hi,
            "mid": expected_mid,
            "next_phase": self.phase,
            "deadline_block": self.deadline_block,
        }

    def submit_challenger_choice(self, msg: BisectionChoiceMessage) -> dict[str, Any]:
        """Process Challenger B's Merkle split and mandatory left-first branch selection."""
        self._check_not_terminal()
        if self.phase != "AWAITING_CHALLENGER_CHOICE" or self.pending_split is None:
            raise BisectionCourtError("WRONG_PHASE", f"Expected AWAITING_CHALLENGER_CHOICE, got {self.phase}")
        _require_int(msg.block_height, "block_height", minimum=self.last_action_block)
        if msg.block_height > self.deadline_block:
            settlement = self.claim_timeout_forfeit(msg.block_height)
            return {"accepted": False, "forfeited": True, "settlement": settlement.to_dict()}

        expected_round = self.round_idx + 1
        expected_mid = (self.lo + self.hi) // 2
        if (
            msg.job_id != self.job_id
            or msg.round_idx != expected_round
            or msg.lo != self.lo
            or msg.hi != self.hi
            or msg.mid != expected_mid
            or msg.challenger_pubkey != self.challenger_commit.pubkey_hex
            or msg.branch not in ("LEFT", "RIGHT")
        ):
            raise BisectionCourtError("INVALID_CHOICE_ENVELOPE", "Choice coordinates, branch, or identity mismatch")

        left_b = _require_hex32(msg.left_hash, "left_hash")
        right_b = _require_hex32(msg.right_hash, "right_hash")
        pub_b = bytes.fromhex(self.challenger_commit.pubkey_hex)
        sig_b = bytes.fromhex(msg.sig_bip340)
        if not verify_payload_digest(self.engine, pub_b, sig_b, msg.signing_payload()):
            settlement = self._forfeit(
                loser="challenger",
                verdict="CHALLENGER_FORFEIT_SETTLED",
                reason=f"invalid_challenger_signature_round_{expected_round}",
            )
            return {"accepted": False, "forfeited": True, "settlement": settlement.to_dict()}

        parent_b = hash_merkle_node(self.engine, left_b, right_b)
        if not _ct_equal(parent_b, self.current_node_challenger):
            settlement = self._forfeit(
                loser="challenger",
                verdict="CHALLENGER_FORFEIT_SETTLED",
                reason=f"invalid_merkle_split_challenger_round_{expected_round}",
            )
            return {"accepted": False, "forfeited": True, "settlement": settlement.to_dict()}

        w_left = bytes.fromhex(self.pending_split.left_hash)
        w_right = bytes.fromhex(self.pending_split.right_hash)
        left_equal = _ct_equal(w_left, left_b)
        right_equal = _ct_equal(w_right, right_b)

        # Enforce mandatory FIRST-divergence rule: if left halves disagree, MUST choose LEFT!
        if not left_equal and msg.branch != "LEFT":
            settlement = self._forfeit(
                loser="challenger",
                verdict="CHALLENGER_FORFEIT_SETTLED",
                reason=f"illegal_branch_must_pick_left_round_{expected_round}",
            )
            return {"accepted": False, "forfeited": True, "settlement": settlement.to_dict()}
        if left_equal and msg.branch != "RIGHT":
            settlement = self._forfeit(
                loser="challenger",
                verdict="CHALLENGER_FORFEIT_SETTLED",
                reason=f"illegal_branch_left_identical_round_{expected_round}",
            )
            return {"accepted": False, "forfeited": True, "settlement": settlement.to_dict()}
        if left_equal and right_equal:
            raise BisectionCourtError("INVARIANT_BROKEN", "Both halves identical despite distinct parents")

        self.round_history.append(
            {
                "round_idx": expected_round,
                "lo": self.lo,
                "hi": self.hi,
                "mid": expected_mid,
                "branch": msg.branch,
                "worker_left": self.pending_split.left_hash,
                "worker_right": self.pending_split.right_hash,
                "challenger_left": msg.left_hash,
                "challenger_right": msg.right_hash,
                "worker_block": self.pending_split.block_height,
                "challenger_block": msg.block_height,
            }
        )

        if msg.branch == "LEFT":
            # Sibling of chosen left child is the right child
            self._worker_siblings_top_down.append(w_right)
            self._challenger_siblings_top_down.append(right_b)
            self.hi = expected_mid
            self.current_node_worker = w_left
            self.current_node_challenger = left_b
        else:
            # Left halves are cryptographically IDENTICAL — fold into agreed prefix subtrees!
            self._worker_siblings_top_down.append(w_left)
            self._challenger_siblings_top_down.append(left_b)
            self._agreed_left_subtrees.append(w_left)
            self.lo = expected_mid
            self.current_node_worker = w_right
            self.current_node_challenger = right_b

        self.round_idx = expected_round
        self.pending_split = None
        self.last_action_block = msg.block_height
        self.deadline_block = msg.block_height + self.round_timeout_blocks
        self.phase = "AWAITING_WORKER_REVEAL" if (self.hi - self.lo == 1) else "AWAITING_WORKER_SPLIT"

        return {
            "accepted": True,
            "forfeited": False,
            "round_idx": self.round_idx,
            "branch": msg.branch,
            "new_lo": self.lo,
            "new_hi": self.hi,
            "next_phase": self.phase,
            "deadline_block": self.deadline_block,
        }

    def submit_worker_reveal(self, msg: LeafRevealMessage) -> dict[str, Any]:
        """Verify Worker A's single-token leaf reveal at isolated `t* = lo`."""
        self._check_not_terminal()
        if self.phase != "AWAITING_WORKER_REVEAL" or (self.hi - self.lo) != 1:
            raise BisectionCourtError("WRONG_PHASE", f"Expected AWAITING_WORKER_REVEAL, got {self.phase}")
        _require_int(msg.block_height, "block_height", minimum=self.last_action_block)
        if msg.block_height > self.deadline_block:
            settlement = self.claim_timeout_forfeit(msg.block_height)
            return {"accepted": False, "forfeited": True, "settlement": settlement.to_dict()}

        t_star = self.lo
        if (
            msg.job_id != self.job_id
            or msg.role != "worker"
            or msg.t_star != t_star
            or msg.pubkey != self.worker_commit.pubkey_hex
            or t_star >= self.total_tokens
        ):
            raise BisectionCourtError("INVALID_REVEAL_ENVELOPE", "Worker reveal coordinates or role mismatch")
        _require_int(msg.token_id, "token_id", minimum=0, maximum=0xFFFFFFFF)
        _require_int(msg.claimed_logprob_mn, "claimed_logprob_mn", maximum=0)

        pub_b = bytes.fromhex(self.worker_commit.pubkey_hex)
        sig_b = bytes.fromhex(msg.sig_bip340)
        if not verify_payload_digest(self.engine, pub_b, sig_b, msg.signing_payload()):
            settlement = self._forfeit(
                loser="worker",
                verdict="WORKER_FORFEIT_SLASHED",
                reason="invalid_worker_reveal_signature",
            )
            return {"accepted": False, "forfeited": True, "settlement": settlement.to_dict()}

        leaf_h = hash_token_leaf(self.engine, t_star, msg.token_id)
        if not _ct_equal(leaf_h, self.current_node_worker):
            settlement = self._forfeit(
                loser="worker",
                verdict="WORKER_FORFEIT_SLASHED",
                reason=f"invalid_leaf_reveal_worker_at_{t_star}",
            )
            return {"accepted": False, "forfeited": True, "settlement": settlement.to_dict()}

        self.worker_reveal = msg
        self.last_action_block = msg.block_height
        self.deadline_block = msg.block_height + self.round_timeout_blocks
        self.phase = "AWAITING_CHALLENGER_REVEAL"
        return {
            "accepted": True,
            "forfeited": False,
            "t_star": t_star,
            "claimed_token": msg.token_id,
            "next_phase": self.phase,
            "deadline_block": self.deadline_block,
        }

    def submit_challenger_reveal(
        self,
        msg: LeafRevealMessage,
        *,
        challenger_seckey_for_proof: bytes,
    ) -> dict[str, Any]:
        """Verify Challenger B's leaf reveal at `t*` and emit compact `p4i_dispute_step` proof."""
        self._check_not_terminal()
        if self.phase != "AWAITING_CHALLENGER_REVEAL" or self.worker_reveal is None:
            raise BisectionCourtError("WRONG_PHASE", f"Expected AWAITING_CHALLENGER_REVEAL, got {self.phase}")
        _require_int(msg.block_height, "block_height", minimum=self.last_action_block)
        if msg.block_height > self.deadline_block:
            settlement = self.claim_timeout_forfeit(msg.block_height)
            return {"accepted": False, "forfeited": True, "settlement": settlement.to_dict()}

        t_star = self.lo
        if (
            msg.job_id != self.job_id
            or msg.role != "challenger"
            or msg.t_star != t_star
            or msg.pubkey != self.challenger_commit.pubkey_hex
            or t_star >= self.total_tokens
        ):
            raise BisectionCourtError("INVALID_REVEAL_ENVELOPE", "Challenger reveal coordinates or role mismatch")
        _require_int(msg.token_id, "token_id", minimum=0, maximum=0xFFFFFFFF)
        _require_int(msg.claimed_logprob_mn, "challenger_logprob_mn", maximum=0)
        _require_int(msg.margin_gap_mn, "margin_gap_mn", minimum=0)

        pub_b = bytes.fromhex(self.challenger_commit.pubkey_hex)
        sig_b = bytes.fromhex(msg.sig_bip340)
        if not verify_payload_digest(self.engine, pub_b, sig_b, msg.signing_payload()):
            settlement = self._forfeit(
                loser="challenger",
                verdict="CHALLENGER_FORFEIT_SETTLED",
                reason="invalid_challenger_reveal_signature",
            )
            return {"accepted": False, "forfeited": True, "settlement": settlement.to_dict()}

        leaf_h = hash_token_leaf(self.engine, t_star, msg.token_id)
        if not _ct_equal(leaf_h, self.current_node_challenger):
            settlement = self._forfeit(
                loser="challenger",
                verdict="CHALLENGER_FORFEIT_SETTLED",
                reason=f"invalid_leaf_reveal_challenger_at_{t_star}",
            )
            return {"accepted": False, "forfeited": True, "settlement": settlement.to_dict()}

        if msg.token_id == self.worker_reveal.token_id:
            settlement = self._forfeit(
                loser="challenger",
                verdict="CHALLENGER_FORFEIT_SETTLED",
                reason="no_token_divergence_at_leaf",
            )
            return {"accepted": False, "forfeited": True, "settlement": settlement.to_dict()}

        self.challenger_reveal = msg
        ctx_b = bytes.fromhex(self.worker_commit.context_sha256)
        prefix_sha = compute_prefix_sha256_from_left_subtrees(
            self.engine, ctx_b, t_star, self._agreed_left_subtrees
        )
        transcript_sha = self.engine.sha256_full(
            TAG_TRANSCRIPT + _canonical_json_bytes(self.round_history)
        ).hex()

        worker_proof_bu = tuple(h.hex() for h in reversed(self._worker_siblings_top_down))
        challenger_proof_bu = tuple(h.hex() for h in reversed(self._challenger_siblings_top_down))

        draft = DisputeStepProof(
            v=P4I_VERSION,
            op=DISPUTE_STEP_OP,
            job_id=self.job_id,
            t_star=t_star,
            prefix_sha256=prefix_sha.hex(),
            claimed_token=self.worker_reveal.token_id,
            challenger_token=msg.token_id,
            margin_gap_mn=msg.margin_gap_mn,
            total_tokens=self.total_tokens,
            capacity=self.capacity,
            rounds_taken=self.round_idx,
            context_sha256=self.worker_commit.context_sha256,
            model_weights_sha256=self.worker_commit.model_weights_sha256,
            chat_template_sha256=self.worker_commit.chat_template_sha256,
            worker_pubkey=self.worker_commit.pubkey_hex,
            challenger_pubkey=self.challenger_commit.pubkey_hex,
            worker_merkle_root=self.worker_commit.merkle_root,
            challenger_merkle_root=self.challenger_commit.merkle_root,
            worker_state_root=self.worker_commit.state_root,
            challenger_state_root=self.challenger_commit.state_root,
            worker_leaf_hash=self.current_node_worker.hex(),
            challenger_leaf_hash=self.current_node_challenger.hex(),
            worker_claimed_logprob_mn=self.worker_reveal.claimed_logprob_mn,
            challenger_logprob_mn=msg.claimed_logprob_mn,
            worker_merkle_proof=worker_proof_bu,
            challenger_merkle_proof=challenger_proof_bu,
            bisection_transcript_sha256=transcript_sha,
            worker_commit_sig_bip340=self.worker_commit.sig_bip340,
            challenger_commit_sig_bip340=self.challenger_commit.sig_bip340,
            proof_sha256="",
            challenger_proof_sig_bip340="",
            in_weights=True,
        )
        proof_id = compute_dispute_proof_sha256(self.engine, draft)
        proof_sig = sign_schnorr(
            self.engine,
            challenger_seckey_for_proof,
            TAG_DISPUTE_PROOF + bytes.fromhex(proof_id),
        ).hex()

        final_proof = DisputeStepProof(
            **{
                **draft.__dict__,
                "proof_sha256": proof_id,
                "challenger_proof_sig_bip340": proof_sig,
            }
        )
        self.dispute_proof = final_proof
        self.last_action_block = msg.block_height
        self.phase = "PROOF_READY"
        return {
            "accepted": True,
            "forfeited": False,
            "phase": self.phase,
            "t_star": t_star,
            "rounds_taken": self.round_idx,
            "proof_sha256": proof_id,
            "proof": final_proof,
        }


# ---------------------------------------------------------------------------
# Interactive Session Driver Helper (Worker A vs Challenger B)
# ---------------------------------------------------------------------------

def make_worker_split(
    engine: WeightSha256Engine,
    *,
    worker_seckey: bytes,
    worker_tree: PrefixMerkleTree,
    job_id: str,
    round_idx: int,
    lo: int,
    hi: int,
    block_height: int,
) -> BisectionSplitMessage:
    pub, _ = compute_xonly_pubkey(worker_seckey)
    mid = (lo + hi) // 2
    left_b, right_b = worker_tree.split_interval(lo, hi)
    stub = BisectionSplitMessage(
        job_id=job_id,
        round_idx=round_idx,
        lo=lo,
        hi=hi,
        mid=mid,
        left_hash=left_b.hex(),
        right_hash=right_b.hex(),
        block_height=block_height,
        worker_pubkey=pub.hex(),
        sig_bip340="",
    )
    sig = sign_payload_digest(engine, worker_seckey, stub.signing_payload()).hex()
    return BisectionSplitMessage(**{**stub.__dict__, "sig_bip340": sig})


def make_challenger_choice(
    engine: WeightSha256Engine,
    *,
    challenger_seckey: bytes,
    challenger_tree: PrefixMerkleTree,
    worker_split: BisectionSplitMessage,
    block_height: int,
    override_branch: str | None = None,
) -> BisectionChoiceMessage:
    pub, _ = compute_xonly_pubkey(challenger_seckey)
    left_b, right_b = challenger_tree.split_interval(worker_split.lo, worker_split.hi)
    branch = override_branch if override_branch is not None else (
        "LEFT" if left_b.hex() != worker_split.left_hash else "RIGHT"
    )
    stub = BisectionChoiceMessage(
        job_id=worker_split.job_id,
        round_idx=worker_split.round_idx,
        lo=worker_split.lo,
        hi=worker_split.hi,
        mid=worker_split.mid,
        branch=branch,
        left_hash=left_b.hex(),
        right_hash=right_b.hex(),
        block_height=block_height,
        challenger_pubkey=pub.hex(),
        sig_bip340="",
    )
    sig = sign_payload_digest(engine, challenger_seckey, stub.signing_payload()).hex()
    return BisectionChoiceMessage(**{**stub.__dict__, "sig_bip340": sig})


def make_leaf_reveal(
    engine: WeightSha256Engine,
    *,
    seckey: bytes,
    job_id: str,
    role: str,
    t_star: int,
    token_id: int,
    claimed_logprob_mn: int,
    margin_gap_mn: int,
    block_height: int,
) -> LeafRevealMessage:
    pub, _ = compute_xonly_pubkey(seckey)
    stub = LeafRevealMessage(
        job_id=job_id,
        role=role,
        t_star=t_star,
        token_id=token_id,
        claimed_logprob_mn=claimed_logprob_mn,
        margin_gap_mn=margin_gap_mn,
        block_height=block_height,
        pubkey=pub.hex(),
        sig_bip340="",
    )
    sig = sign_payload_digest(engine, seckey, stub.signing_payload()).hex()
    return LeafRevealMessage(**{**stub.__dict__, "sig_bip340": sig})


def run_interactive_bisection(
    engine: WeightSha256Engine,
    *,
    job_id: str,
    model_weights_sha256: str,
    chat_template_sha256: str,
    worker_seckey: bytes,
    challenger_seckey: bytes,
    worker_tree: PrefixMerkleTree,
    challenger_tree: PrefixMerkleTree,
    challenger_margin_gap_mn_at_t_star: int,
    start_block: int = 1_000,
    round_timeout_blocks: int = DEFAULT_ROUND_TIMEOUT_BLOCKS,
    escrow_sats: int = 10_000,
    worker_bond_sats: int = 100_000,
    challenger_bond_sats: int = 100_000,
) -> tuple[BisectionCourt, DisputeStepProof]:
    """Execute full `O(log2 T)` interactive bisection between Worker A and Challenger B."""
    worker_commit = sign_root_commitment(
        engine,
        seckey=worker_seckey,
        job_id=job_id,
        role="worker",
        model_weights_sha256=model_weights_sha256,
        chat_template_sha256=chat_template_sha256,
        tree=worker_tree,
    )
    challenger_commit = sign_root_commitment(
        engine,
        seckey=challenger_seckey,
        job_id=job_id,
        role="challenger",
        model_weights_sha256=model_weights_sha256,
        chat_template_sha256=chat_template_sha256,
        tree=challenger_tree,
    )
    court = BisectionCourt(
        engine,
        worker_commit=worker_commit,
        challenger_commit=challenger_commit,
        start_block=start_block,
        round_timeout_blocks=round_timeout_blocks,
        escrow_sats=escrow_sats,
        worker_bond_sats=worker_bond_sats,
        challenger_bond_sats=challenger_bond_sats,
    )

    blk = start_block
    while court.phase == "AWAITING_WORKER_SPLIT":
        blk += 1
        split_msg = make_worker_split(
            engine,
            worker_seckey=worker_seckey,
            worker_tree=worker_tree,
            job_id=job_id,
            round_idx=court.round_idx + 1,
            lo=court.lo,
            hi=court.hi,
            block_height=blk,
        )
        res_w = court.submit_worker_split(split_msg)
        if not res_w["accepted"]:
            raise BisectionCourtError("WORKER_SPLIT_FAILED", str(res_w))

        blk += 1
        choice_msg = make_challenger_choice(
            engine,
            challenger_seckey=challenger_seckey,
            challenger_tree=challenger_tree,
            worker_split=split_msg,
            block_height=blk,
        )
        res_c = court.submit_challenger_choice(choice_msg)
        if not res_c["accepted"]:
            raise BisectionCourtError("CHALLENGER_CHOICE_FAILED", str(res_c))

    t_star = court.lo
    blk += 1
    w_rev = make_leaf_reveal(
        engine,
        seckey=worker_seckey,
        job_id=job_id,
        role="worker",
        t_star=t_star,
        token_id=worker_tree.tokens[t_star],
        claimed_logprob_mn=worker_tree.logprobs_mn[t_star],
        margin_gap_mn=0,
        block_height=blk,
    )
    res_wr = court.submit_worker_reveal(w_rev)
    if not res_wr["accepted"]:
        raise BisectionCourtError("WORKER_REVEAL_FAILED", str(res_wr))

    blk += 1
    c_rev = make_leaf_reveal(
        engine,
        seckey=challenger_seckey,
        job_id=job_id,
        role="challenger",
        t_star=t_star,
        token_id=challenger_tree.tokens[t_star],
        claimed_logprob_mn=challenger_tree.logprobs_mn[t_star],
        margin_gap_mn=challenger_margin_gap_mn_at_t_star,
        block_height=blk,
    )
    res_cr = court.submit_challenger_reveal(c_rev, challenger_seckey_for_proof=challenger_seckey)
    if not res_cr["accepted"] or court.dispute_proof is None:
        raise BisectionCourtError("CHALLENGER_REVEAL_FAILED", str(res_cr))

    return court, court.dispute_proof


# ---------------------------------------------------------------------------
# Self-Contained `p4i_dispute_step` Structural Verification + 3-Peer Tie-Breaker
# ---------------------------------------------------------------------------

def verify_dispute_step_proof_structure(
    engine: WeightSha256Engine,
    proof: DisputeStepProof,
    *,
    prefix_tokens: Sequence[int] | None = None,
) -> tuple[bool, str]:
    """Cryptographically verify a `p4i_dispute_step` fraud proof strictly in `sha256.*` weights.

    Checks:
      1. Envelope version, op, exact-integer fields, and `claimed_token != challenger_token`.
      2. Weight-resident `proof_sha256` and Challenger BIP-340 signature.
      3. Both root commitments (`worker_state_root`, `challenger_state_root`, BIP-340 sigs).
      4. Both token leaf hashes (`LEAF(t*, claimed_token)` and `LEAF(t*, challenger_token)`).
      5. Both `D`-step Merkle inclusion proofs up to `worker_merkle_root` and `challenger_merkle_root`.
      6. Exact equality of ALL left-sibling subtrees covering `[0, t*)` between Worker and Challenger.
      7. Exact recomputation of `prefix_sha256` from `(context_sha256, t*, agreed_left_subtrees)`.
      8. If `prefix_tokens` is provided: verifies `len(prefix_tokens) == t_star` and that
         `compute_prefix_sha256_from_tokens(engine, context_sha256, prefix_tokens) == prefix_sha256`.
    """
    if proof.v != P4I_VERSION or proof.op != DISPUTE_STEP_OP:
        return False, "invalid_version_or_op"
    if proof.claimed_token == proof.challenger_token:
        return False, "identical_claimed_and_challenger_token"
    if proof.worker_pubkey == proof.challenger_pubkey:
        return False, "identical_worker_and_challenger_pubkey"
    if proof.worker_merkle_root == proof.challenger_merkle_root:
        return False, "identical_merkle_roots"

    try:
        _require_int(proof.t_star, "t_star", minimum=0, maximum=proof.total_tokens - 1)
        _require_int(proof.total_tokens, "total_tokens", minimum=1)
        _require_int(proof.capacity, "capacity", minimum=1)
        _require_int(proof.rounds_taken, "rounds_taken", minimum=0)
        _require_int(proof.claimed_token, "claimed_token", minimum=0, maximum=0xFFFFFFFF)
        _require_int(proof.challenger_token, "challenger_token", minimum=0, maximum=0xFFFFFFFF)
        _require_int(proof.margin_gap_mn, "margin_gap_mn", minimum=0)

        ctx_b = _require_hex32(proof.context_sha256, "context_sha256")
        w_pub = _require_hex32(proof.worker_pubkey, "worker_pubkey")
        c_pub = _require_hex32(proof.challenger_pubkey, "challenger_pubkey")
        w_mroot = _require_hex32(proof.worker_merkle_root, "worker_merkle_root")
        c_mroot = _require_hex32(proof.challenger_merkle_root, "challenger_merkle_root")
        w_sroot = _require_hex32(proof.worker_state_root, "worker_state_root")
        c_sroot = _require_hex32(proof.challenger_state_root, "challenger_state_root")
        w_leaf = _require_hex32(proof.worker_leaf_hash, "worker_leaf_hash")
        c_leaf = _require_hex32(proof.challenger_leaf_hash, "challenger_leaf_hash")
        pfx_b = _require_hex32(proof.prefix_sha256, "prefix_sha256")
        proof_id_b = _require_hex32(proof.proof_sha256, "proof_sha256")
        c_proof_sig = bytes.fromhex(proof.challenger_proof_sig_bip340)
        w_proof_sibs = [_require_hex32(h, "worker_merkle_proof") for h in proof.worker_merkle_proof]
        c_proof_sibs = [_require_hex32(h, "challenger_merkle_proof") for h in proof.challenger_merkle_proof]
    except ValueError as exc:
        return False, f"malformed_field:{exc}"

    expected_capacity = _next_power_of_two(proof.total_tokens)
    expected_depth = expected_capacity.bit_length() - 1
    if proof.capacity != expected_capacity or proof.rounds_taken != expected_depth:
        return False, "invalid_capacity_or_rounds"
    if len(w_proof_sibs) != expected_depth or len(c_proof_sibs) != expected_depth:
        return False, "invalid_merkle_proof_depth"

    # 1. Verify proof_sha256 & challenger signature strictly in sha256.* weights
    expected_proof_id = compute_dispute_proof_sha256(engine, proof)
    if not _ct_equal(bytes.fromhex(expected_proof_id), proof_id_b):
        return False, "proof_sha256_mismatch"
    if not verify_schnorr(engine, c_pub, c_proof_sig, TAG_DISPUTE_PROOF + proof_id_b):
        return False, "invalid_challenger_proof_signature"

    # 2. Verify signed root commitments for Worker A and Challenger B
    w_commit = SignedRootCommitment(
        job_id=proof.job_id,
        role="worker",
        pubkey_hex=proof.worker_pubkey,
        context_sha256=proof.context_sha256,
        model_weights_sha256=proof.model_weights_sha256,
        chat_template_sha256=proof.chat_template_sha256,
        merkle_root=proof.worker_merkle_root,
        state_root=proof.worker_state_root,
        total_tokens=proof.total_tokens,
        sig_bip340=proof.worker_commit_sig_bip340,
    )
    ok_wc, r_wc = verify_root_commitment(engine, w_commit)
    if not ok_wc:
        return False, f"worker_commit_invalid:{r_wc}"

    c_commit = SignedRootCommitment(
        job_id=proof.job_id,
        role="challenger",
        pubkey_hex=proof.challenger_pubkey,
        context_sha256=proof.context_sha256,
        model_weights_sha256=proof.model_weights_sha256,
        chat_template_sha256=proof.chat_template_sha256,
        merkle_root=proof.challenger_merkle_root,
        state_root=proof.challenger_state_root,
        total_tokens=proof.total_tokens,
        sig_bip340=proof.challenger_commit_sig_bip340,
    )
    ok_cc, r_cc = verify_root_commitment(engine, c_commit)
    if not ok_cc:
        return False, f"challenger_commit_invalid:{r_cc}"

    # 3. Verify token leaves and full D-step Merkle inclusion proofs
    expected_w_leaf = hash_token_leaf(engine, proof.t_star, proof.claimed_token)
    if not _ct_equal(expected_w_leaf, w_leaf):
        return False, "worker_leaf_hash_mismatch"
    expected_c_leaf = hash_token_leaf(engine, proof.t_star, proof.challenger_token)
    if not _ct_equal(expected_c_leaf, c_leaf):
        return False, "challenger_leaf_hash_mismatch"

    if not verify_merkle_inclusion(engine, w_leaf, proof.t_star, w_proof_sibs, w_mroot):
        return False, "worker_merkle_inclusion_failed"
    if not verify_merkle_inclusion(engine, c_leaf, proof.t_star, c_proof_sibs, c_mroot):
        return False, "challenger_merkle_inclusion_failed"

    # 4. Verify left-sibling equality -> proves [0, t*) is identical & t* is exact first divergence!
    w_lefts = extract_left_subtrees_from_proof(proof.t_star, w_proof_sibs)
    c_lefts = extract_left_subtrees_from_proof(proof.t_star, c_proof_sibs)
    if len(w_lefts) != len(c_lefts) or any(not _ct_equal(a, b) for a, b in zip(w_lefts, c_lefts)):
        return False, "prefix_left_subtrees_disagree"

    # 5. Recompute canonical prefix_sha256 strictly in sha256.* weights
    recomputed_pfx = compute_prefix_sha256_from_left_subtrees(engine, ctx_b, proof.t_star, w_lefts)
    if not _ct_equal(recomputed_pfx, pfx_b):
        return False, "prefix_sha256_mismatch"

    # 6. Optional raw prefix_tokens verification (used before 1-step prefill!)
    if prefix_tokens is not None:
        if len(prefix_tokens) != proof.t_star:
            return False, f"prefix_tokens_length_mismatch:{len(prefix_tokens)}!={proof.t_star}"
        raw_pfx = compute_prefix_sha256_from_tokens(engine, ctx_b, prefix_tokens)
        if not _ct_equal(raw_pfx, pfx_b):
            return False, "raw_prefix_tokens_sha256_mismatch"

    # Explicit unused sanity check on state roots already verified via verify_root_commitment
    if not (_ct_equal(w_sroot, compute_state_root(engine, ctx_b, w_mroot, proof.total_tokens)) and _ct_equal(c_sroot, compute_state_root(engine, ctx_b, c_mroot, proof.total_tokens))):
        return False, "state_root_recheck_failed"

    _ = w_pub  # verified above
    return True, "dispute_step_verified_in_weights"


@dataclass(frozen=True)
class SinglePrefillResult:
    """Output of a single forward prefill evaluation at token position `t*` (exact milli-nats)."""

    top1_token: int
    top1_logprob_mn: int
    top2_token: int
    top2_logprob_mn: int
    token_logprobs_mn: dict[int, int]  # exact milli-nats logprob lookup for candidate tokens
    prefill_steps_executed: int = 1
    decode_steps_executed: int = 0


PrefillEvalFn = Callable[[bytes, Sequence[int], int], SinglePrefillResult]


@dataclass(frozen=True)
class TieBreakerPeer:
    """Independent same-as-advertised tie-breaker peer evaluating `t*` in 1 single prefill step."""

    peer_id: str
    seckey: bytes
    pubkey_hex: str
    model_weights_sha256: str
    chat_template_sha256: str
    prefill_fn: PrefillEvalFn


@dataclass(frozen=True)
class TieBreakerVote:
    job_id: str
    proof_sha256: str
    peer_id: str
    peer_pubkey: str
    t_star: int
    verdict: str  # "SLASH_WORKER" | "EXONERATE_WORKER"
    peer_top1_token: int
    peer_top1_mn: int
    peer_top2_mn: int
    peer_claimed_mn: int
    peer_margin_gap_mn: int
    eps_tie_mn: int
    prefill_steps_executed: int
    decode_steps_executed: int
    sig_bip340: str

    def signing_payload(self) -> bytes:
        body = {
            "job_id": self.job_id,
            "proof_sha256": self.proof_sha256,
            "peer_id": self.peer_id,
            "peer_pubkey": self.peer_pubkey,
            "t_star": self.t_star,
            "verdict": self.verdict,
            "peer_top1_token": self.peer_top1_token,
            "peer_top1_mn": self.peer_top1_mn,
            "peer_top2_mn": self.peer_top2_mn,
            "peer_claimed_mn": self.peer_claimed_mn,
            "peer_margin_gap_mn": self.peer_margin_gap_mn,
            "eps_tie_mn": self.eps_tie_mn,
            "prefill_steps_executed": self.prefill_steps_executed,
            "decode_steps_executed": self.decode_steps_executed,
        }
        return TAG_TIE_VOTE + _canonical_json_bytes(body)

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "proof_sha256": self.proof_sha256,
            "peer_id": self.peer_id,
            "peer_pubkey": self.peer_pubkey,
            "t_star": self.t_star,
            "verdict": self.verdict,
            "peer_top1_token": self.peer_top1_token,
            "peer_top1_mn": self.peer_top1_mn,
            "peer_top2_mn": self.peer_top2_mn,
            "peer_claimed_mn": self.peer_claimed_mn,
            "peer_margin_gap_mn": self.peer_margin_gap_mn,
            "eps_tie_mn": self.eps_tie_mn,
            "prefill_steps_executed": self.prefill_steps_executed,
            "decode_steps_executed": self.decode_steps_executed,
            "sig_bip340": self.sig_bip340,
        }


def adjudicate_dispute_step_committee(
    engine: WeightSha256Engine,
    *,
    proof: DisputeStepProof,
    prefix_tokens: Sequence[int],
    committee: Sequence[TieBreakerPeer],
    eps_tie_mn: int = DEFAULT_EPS_TIE_MN,
    escrow_sats: int = 10_000,
    worker_bond_sats: int = 100_000,
    challenger_bond_sats: int = 100_000,
    out_of_topk_floor_mn: int = -10_000,
) -> dict[str, Any]:
    """Adjudicate a compact `p4i_dispute_step` fraud proof with a 3-peer tie-breaker committee.

    Each peer independently verifies the proof & prefix commitment strictly in `sha256.*`
    weights and executes **EXACTLY ONE single prefill step** at `t*` (`decode_steps == 0`),
    voting under exact-integer milli-nat margin rules (`margin_gap_mn <= eps_tie_mn`
    accepts cross-hardware near-ties; `margin_gap_mn > eps_tie_mn` confirms fraud).
    """
    _require_int(eps_tie_mn, "eps_tie_mn", minimum=0)
    _require_int(out_of_topk_floor_mn, "out_of_topk_floor_mn", maximum=0)

    if len(committee) != REQUIRED_TIEBREAKER_COUNT:
        raise BisectionCourtError(
            "INVALID_COMMITTEE_SIZE",
            f"Tie-breaker committee requires exactly {REQUIRED_TIEBREAKER_COUNT} peers, got {len(committee)}",
        )

    # 1. Enforce strict committee independence & same-as-advertised model matching
    seen_pubkeys: set[str] = set()
    for peer in committee:
        if peer.pubkey_hex in seen_pubkeys:
            raise BisectionCourtError("DUPLICATE_COMMITTEE_PEER", f"Duplicate pubkey {peer.pubkey_hex[:12]}")
        seen_pubkeys.add(peer.pubkey_hex)
        if peer.pubkey_hex in (proof.worker_pubkey, proof.challenger_pubkey):
            raise BisectionCourtError("COMMITTEE_CONFLICT_OF_INTEREST", f"Peer {peer.peer_id} is a dispute party")
        if peer.model_weights_sha256 != proof.model_weights_sha256:
            raise BisectionCourtError("COMMITTEE_MODEL_MISMATCH", f"Peer {peer.peer_id} weights hash mismatch")
        if peer.chat_template_sha256 != proof.chat_template_sha256:
            raise BisectionCourtError("COMMITTEE_TEMPLATE_MISMATCH", f"Peer {peer.peer_id} chat template mismatch")

    # 2. Verify self-contained `p4i_dispute_step` proof & raw `prefix_tokens` in sha256.* weights
    ok_proof, reason_proof = verify_dispute_step_proof_structure(engine, proof, prefix_tokens=prefix_tokens)
    if not ok_proof:
        raise BisectionCourtError("INVALID_DISPUTE_STEP_PROOF", reason_proof)

    ctx_b = bytes.fromhex(proof.context_sha256)
    votes: list[TieBreakerVote] = []
    slash_votes = 0
    exonerate_votes = 0

    # 3. Each peer evaluates position t* in 1 single prefill step (0 decode steps!)
    for peer in committee:
        pf = peer.prefill_fn(ctx_b, prefix_tokens, proof.t_star)
        if pf.prefill_steps_executed != 1 or pf.decode_steps_executed != 0:
            raise BisectionCourtError(
                "PREFILL_STEP_CONTRACT_VIOLATION",
                f"Peer {peer.peer_id} must run 1 prefill step and 0 decode steps",
            )
        top1_mn = _require_int(pf.top1_logprob_mn, "top1_logprob_mn", maximum=0)
        top2_mn = _require_int(pf.top2_logprob_mn, "top2_logprob_mn", maximum=top1_mn)
        if proof.claimed_token == pf.top1_token:
            claimed_mn = _require_int(
                pf.token_logprobs_mn.get(proof.claimed_token, top1_mn),
                "claimed_mn",
                maximum=top1_mn,
            )
        else:
            claimed_mn = _require_int(
                pf.token_logprobs_mn.get(proof.claimed_token, out_of_topk_floor_mn),
                "claimed_mn",
                maximum=top1_mn,
            )
        margin_gap_mn = top1_mn - claimed_mn

        # Exact-integer cross-hardware near-tie tolerance & high-confidence argmax invariance:
        # If claimed == top1 OR margin_gap_mn <= eps_tie_mn -> EXONERATE_WORKER (no false slash!)
        # Else (margin_gap_mn > eps_tie_mn) -> SLASH_WORKER!
        if proof.claimed_token == pf.top1_token or margin_gap_mn <= eps_tie_mn:
            vote_str = "EXONERATE_WORKER"
            exonerate_votes += 1
        else:
            vote_str = "SLASH_WORKER"
            slash_votes += 1

        stub = TieBreakerVote(
            job_id=proof.job_id,
            proof_sha256=proof.proof_sha256,
            peer_id=peer.peer_id,
            peer_pubkey=peer.pubkey_hex,
            t_star=proof.t_star,
            verdict=vote_str,
            peer_top1_token=pf.top1_token,
            peer_top1_mn=top1_mn,
            peer_top2_mn=top2_mn,
            peer_claimed_mn=claimed_mn,
            peer_margin_gap_mn=margin_gap_mn,
            eps_tie_mn=eps_tie_mn,
            prefill_steps_executed=pf.prefill_steps_executed,
            decode_steps_executed=pf.decode_steps_executed,
            sig_bip340="",
        )
        sig_hex = sign_payload_digest(engine, peer.seckey, stub.signing_payload()).hex()
        vote = TieBreakerVote(**{**stub.__dict__, "sig_bip340": sig_hex})

        # Verify each peer vote signature strictly in sha256.* weights
        if not verify_payload_digest(engine, bytes.fromhex(peer.pubkey_hex), bytes.fromhex(vote.sig_bip340), vote.signing_payload()):
            raise BisectionCourtError("INVALID_TIEBREAKER_VOTE_SIG", f"Peer {peer.peer_id} signature failed")
        votes.append(vote)

    peer_pubkeys = [p.pubkey_hex for p in committee]
    if slash_votes >= DEFAULT_TIEBREAKER_QUORUM:
        settlement = _settle_zero_sum(
            verdict="WORKER_FRAUD_SLASHED",
            reason=f"tiebreaker_quorum_{slash_votes}_of_{len(committee)}_confirmed_fraud_at_t_{proof.t_star}",
            escrow_sats=escrow_sats,
            worker_bond_sats=worker_bond_sats,
            challenger_bond_sats=challenger_bond_sats,
            slash_target="worker",
            committee_pubkeys=peer_pubkeys,
        )
    else:
        settlement = _settle_zero_sum(
            verdict="CHALLENGER_FALSE_DISPUTE_SLASHED",
            reason=f"tiebreaker_quorum_{exonerate_votes}_of_{len(committee)}_exonerated_worker_at_t_{proof.t_star}",
            escrow_sats=escrow_sats,
            worker_bond_sats=worker_bond_sats,
            challenger_bond_sats=challenger_bond_sats,
            slash_target="challenger",
            committee_pubkeys=peer_pubkeys,
        )

    return {
        "verdict": settlement.verdict,
        "t_star": proof.t_star,
        "rounds_taken": proof.rounds_taken,
        "proof_sha256": proof.proof_sha256,
        "proof_bytes": len(proof.serialized_bytes()),
        "slash_votes": slash_votes,
        "exonerate_votes": exonerate_votes,
        "quorum_required": DEFAULT_TIEBREAKER_QUORUM,
        "prefill_steps_per_peer": 1,
        "decode_steps_per_peer": 0,
        "votes": [v.to_dict() for v in votes],
        "settlement": settlement.to_dict(),
        "in_weights": True,
    }


# ---------------------------------------------------------------------------
# Causal `--ablate=round` Weight-Circuit Proof
# ---------------------------------------------------------------------------

def run_ablate_round_proof(shard_path: Path | str | None = None) -> dict[str, Any]:
    """Prove causally that Merkle commitments, `p4i_dispute_step`, and BIP-340 sigs run in `sha256.round` weights."""
    resolved = Path(shard_path).resolve(strict=True) if shard_path else default_shard_path()
    with WeightSha256Engine(resolved, ablate="") as intact, WeightSha256Engine(resolved, ablate="round") as ablated:
        kat_intact = intact.sha256_bytes(b"abc").hex()
        kat_ablated = ablated.sha256_bytes(b"abc").hex()

        ctx_intact = intact.sha256_bytes(b"p4i/v2/ablate-demo-context")
        model_hash = intact.sha256_bytes(b"model-weights-v2").hex()
        tmpl_hash = intact.sha256_bytes(b"chat-template-v2").hex()

        base_tokens = [100 + ((i * 7 + 3) % 500) for i in range(64)]
        honest_tree_intact = PrefixMerkleTree.build(intact, ctx_intact, base_tokens)
        honest_tree_ablated = PrefixMerkleTree.build(ablated, ctx_intact, base_tokens)

        bad_tree_intact = honest_tree_intact.with_updates(intact, {27: 9999})
        w_sec, _ = keypair_from_seed(intact, b"ablate-worker")
        c_sec, _ = keypair_from_seed(intact, b"ablate-challenger")

        _, proof = run_interactive_bisection(
            intact,
            job_id="job-ablate-round-proof",
            model_weights_sha256=model_hash,
            chat_template_sha256=tmpl_hash,
            worker_seckey=w_sec,
            challenger_seckey=c_sec,
            worker_tree=bad_tree_intact,
            challenger_tree=honest_tree_intact,
            challenger_margin_gap_mn_at_t_star=3_200,
        )

        ok_intact, reason_intact = verify_dispute_step_proof_structure(
            intact, proof, prefix_tokens=base_tokens[: proof.t_star]
        )
        ok_ablated, reason_ablated = verify_dispute_step_proof_structure(
            ablated, proof, prefix_tokens=base_tokens[: proof.t_star]
        )

        sig_intact = verify_schnorr(
            intact,
            bytes.fromhex(proof.challenger_pubkey),
            bytes.fromhex(proof.challenger_proof_sig_bip340),
            TAG_DISPUTE_PROOF + bytes.fromhex(proof.proof_sha256),
        )
        sig_ablated = verify_schnorr(
            ablated,
            bytes.fromhex(proof.challenger_pubkey),
            bytes.fromhex(proof.challenger_proof_sig_bip340),
            TAG_DISPUTE_PROOF + bytes.fromhex(proof.proof_sha256),
        )

        merkle_root_diverges = honest_tree_intact.merkle_root != honest_tree_ablated.merkle_root
        prefix_sha_intact = honest_tree_intact.prefix_sha256(intact, 27).hex()
        prefix_sha_ablated = honest_tree_ablated.prefix_sha256(ablated, 27).hex()
        prefix_sha_diverges = prefix_sha_intact != prefix_sha_ablated

        all_breaks_verified = (
            kat_intact == FIPS_SHA256_ABC_HEX
            and kat_ablated != FIPS_SHA256_ABC_HEX
            and merkle_root_diverges
            and prefix_sha_diverges
            and ok_intact
            and (not ok_ablated)
            and sig_intact
            and (not sig_ablated)
        )
        return {
            "ablate_selector": "round",
            "shard_filename": resolved.name,
            "canonical_shard_sha256": CANONICAL_SHARD_SHA256,
            "kat_intact_ok": kat_intact == FIPS_SHA256_ABC_HEX,
            "kat_ablated_ok": kat_ablated == FIPS_SHA256_ABC_HEX,
            "kat_intact_hex": kat_intact,
            "kat_ablated_hex": kat_ablated,
            "merkle_root_intact": honest_tree_intact.merkle_root.hex(),
            "merkle_root_ablated": honest_tree_ablated.merkle_root.hex(),
            "merkle_root_diverges": merkle_root_diverges,
            "prefix_sha256_diverges": prefix_sha_diverges,
            "dispute_proof_verify_intact": ok_intact,
            "dispute_proof_verify_intact_reason": reason_intact,
            "dispute_proof_verify_ablated": ok_ablated,
            "dispute_proof_verify_ablated_reason": reason_ablated,
            "bip340_sig_verify_intact": sig_intact,
            "bip340_sig_verify_ablated": sig_ablated,
            "causal_ablation_break_proved": all_breaks_verified,
        }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def _cli_main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="p4i/v2 Interactive Log-N Binary-Search Token Bisection & Fraud Proof Court"
    )
    parser.add_argument("--shard", default=None, help="Path to model-qwencoin-circuits.safetensors")
    parser.add_argument(
        "--ablate",
        default="",
        choices=("", "round", "pad", "schedule", "feed", "all"),
        help="Run causal ablation break proof (e.g. --ablate=round)",
    )
    parser.add_argument("--tokens", type=int, default=64, help="Token trace length T for --demo (e.g. 64 or 4096)")
    parser.add_argument("--diverge-at", type=int, default=27, help="First divergent token index t* for --demo")
    parser.add_argument("--demo", action="store_true", help="Run interactive bisection + 3-peer tie-breaker demo")
    args = parser.parse_args(argv)

    if args.ablate == "round":
        report = run_ablate_round_proof(args.shard)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["causal_ablation_break_proved"] else 1

    if args.ablate:
        with WeightSha256Engine(args.shard, ablate=args.ablate) as eng:
            att = eng.shard_attestation()
            print(json.dumps(att, indent=2, sort_keys=True))
            return 0 if not att["kat_sha256_abc_ok"] else 1

    t_len = _require_int(args.tokens, "tokens", minimum=2, maximum=65536)
    div_idx = _require_int(args.diverge_at, "diverge_at", minimum=0, maximum=t_len - 1)

    t0 = time.perf_counter()
    with WeightSha256Engine(args.shard, ablate="") as eng:
        ctx = eng.sha256_bytes(b"p4i/v2/cli-demo-context")
        model_hash = eng.sha256_bytes(b"staccs/demo-model-weights").hex()
        tmpl_hash = eng.sha256_bytes(b"staccs/demo-chat-template").hex()

        honest_tokens = [100 + ((i * 13 + 7) % 32000) for i in range(t_len)]
        honest_tree = PrefixMerkleTree.build(eng, ctx, honest_tokens)
        fraud_tree = honest_tree.with_updates(eng, {div_idx: (honest_tokens[div_idx] + 42) % 32000})

        w_sec, _ = keypair_from_seed(eng, b"demo-worker-A")
        c_sec, _ = keypair_from_seed(eng, b"demo-challenger-B")

        _, proof = run_interactive_bisection(
            eng,
            job_id=f"job-demo-T{t_len}-t{div_idx}",
            model_weights_sha256=model_hash,
            chat_template_sha256=tmpl_hash,
            worker_seckey=w_sec,
            challenger_seckey=c_sec,
            worker_tree=fraud_tree,
            challenger_tree=honest_tree,
            challenger_margin_gap_mn_at_t_star=3_400,
        )

        def _honest_prefill(_ctx: bytes, pfx: Sequence[int], idx: int) -> SinglePrefillResult:
            assert len(pfx) == idx == div_idx
            true_tok = honest_tokens[idx]
            return SinglePrefillResult(
                top1_token=true_tok,
                top1_logprob_mn=-80,
                top2_token=(true_tok + 1) % 32000,
                top2_logprob_mn=-2_100,
                token_logprobs_mn={true_tok: -80, proof.claimed_token: -3_480},
            )

        committee: list[TieBreakerPeer] = []
        for j in range(3):
            p_sec, p_pub = keypair_from_seed(eng, f"demo-tiebreaker-{j}".encode("utf-8"))
            committee.append(
                TieBreakerPeer(
                    peer_id=f"tiebreaker-{j + 1}",
                    seckey=p_sec,
                    pubkey_hex=p_pub.hex(),
                    model_weights_sha256=model_hash,
                    chat_template_sha256=tmpl_hash,
                    prefill_fn=_honest_prefill,
                )
            )

        verdict = adjudicate_dispute_step_committee(
            eng,
            proof=proof,
            prefix_tokens=honest_tokens[: proof.t_star],
            committee=committee,
        )
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        summary = {
            "total_tokens": t_len,
            "isolated_t_star": proof.t_star,
            "rounds_taken": proof.rounds_taken,
            "core_dispute_step": proof.core_tuple_dict(),
            "proof_bytes": verdict["proof_bytes"],
            "verdict": verdict["verdict"],
            "supply_drift": verdict["settlement"]["supply_drift"],
            "elapsed_ms": elapsed_ms,
            "in_weights": True,
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli_main())
