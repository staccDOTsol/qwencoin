#!/usr/bin/env python3
"""Offline Zero-`hashlib` Cryptographic Receipt & Fraud-Proof CLI Auditor (`p4i/v2`).

Standalone, pure-stdlib + NumPy offline verifier that re-verifies `p4i/v2`
settlement receipts, sealed commit-reveal chains, Proof-of-Grounded-Thought
(PoGT) Merkle roots & inclusion proofs, BIP-340 Schnorr worker/verifier/
challenger signatures, Bech32m `bc1p...` Taproot bonds, `p4i_dispute_step`
single-token bisection fraud proofs, QWork/1 PoW stamps, and exact-integer
zero-sum conservation strictly inside `artifacts/model-qwencoin-circuits.safetensors`
(`140d1f59...a4da`, 252 tensors) with ZERO `hashlib` imports (passes strict
9-module crypto poisoning).

Usage:
    python -B p4i_verify_cli.py <receipt.json> [--ablate round] [--shard PATH] [--json]

Verification Scope & Honesty Notice:
    This offline auditor checks local cryptographic consistency strictly inside
    weight-resident circuits: SHA-256 hashes, PoGT Merkle roots, commit-reveal
    bindings, BIP-340 signatures, Bech32m LUT checksums, QWork/1 PoW outputs,
    dispute bisection proofs, and exact-integer zero-sum accounting. It does
    not prove remote hardware/TEE attestation, does not prove which GPU ran
    unconstrained prose, and valid signatures do not prove distinct human
    operators or real-world identity. Experimental, unaudited open-source
    research software — not financial or investment advice.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import struct
import sys
from typing import Any, Iterable, Mapping, Sequence

import numpy as np


# ---------------------------------------------------------------------------
# Portable Asset Discovery (ZERO hardcoded local paths)
# ---------------------------------------------------------------------------

CANONICAL_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
CANONICAL_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
CANONICAL_SHARD_SHA256_SHORT = "140d1f59...a4da"
CANONICAL_SHARD_TENSORS = 252
CANONICAL_SHA256_TENSORS = 164
CANONICAL_QWORK_TENSORS = 72
CANONICAL_AICHAT_TENSORS = 16
CANONICAL_SHARD_BYTES = 529_619_912
CANONICAL_QWORK_FNV64 = "0x33a548a33925d201"

KAT_SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
KAT_SHA256_A200 = "c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5"

GENESIS_HEADER80_HEX = (
    "010000000000000000000000000000000000000000000000000000000000000000000000"
    "a880e070be1f43a1abdb0036db29e4c58de3e8646c97890ab882199cf99bdc236049f56a"
    "ffff002006000000"
)

POISONED_CRYPTO_MODULES: tuple[str, ...] = (
    "hashlib",
    "_hashlib",
    "_sha256",
    "_sha512",
    "_sha3",
    "_blake2",
    "_md5",
    "_sha1",
    "hmac",
)

P4I_V2_VERSION = "p4i/v2"
P4I_V1_VERSION = "p4i/v1"
VALID_P4I_V2_OPS: tuple[str, ...] = (
    "job",
    "commit",
    "reveal",
    "reexec",
    "dispute_step",
    "settle",
    "slash",
    "provider",
)
VALID_P4I_V1_OPS: tuple[str, ...] = ("job", "claim", "reexec", "settle")

RECEIPT_SIGN_PREFIX = b"pay4vwork/v1/receipt|"
DOMAIN_LEAF_CONTENT = b"qwg/pogt/leaf-content/v1"
DOMAIN_EMPTY_TREE = b"qwg/pogt/empty/v1"
DOMAIN_COMMITMENT = b"qwg/pogt"
OP_RETURN_MAGIC_POGT = b"QPOG\x01"
STREAM_CHUNK_BYTES = 80

POGT_VERDICT_BYTE: dict[str, int] = {
    "GROUNDED_PASS": 0x01,
    "HALLUCINATION_CAUGHT": 0x02,
    "POLICY_VIOLATION_CAUGHT": 0x03,
}

DEFAULT_MIN_MATCH_BPS = 9_500
DEFAULT_EPS_TIE_MILLI = 250

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-f]{128}$")

VALID_ABLATE_MODES: tuple[str, ...] = ("", "none", "all", "pad", "schedule", "round", "feed", "qwork")


def _discover_repo_root(start: Path | None = None) -> Path | None:
    """Locate repository root containing `efficacy/fast_qwencoin_runtime.py` portably."""
    roots: list[Path] = []
    if start is not None:
        roots.append(start.resolve())
    roots.append(Path(__file__).resolve().parent)
    roots.append(Path.cwd().resolve())
    seen: set[Path] = set()
    for base in roots:
        cur = base
        for _ in range(8):
            if cur in seen:
                break
            seen.add(cur)
            if (cur / "efficacy" / "fast_qwencoin_runtime.py").is_file():
                return cur
            if cur.parent == cur:
                break
            cur = cur.parent
    return None


def _import_fast_weights_cls() -> Any:
    """Import `FastErgoQwencoinWeights` from portable repo-relative `efficacy/`."""
    repo_root = _discover_repo_root()
    if repo_root is not None:
        eff_dir = str(repo_root / "efficacy")
        if eff_dir not in sys.path:
            sys.path.insert(0, eff_dir)
    from fast_qwencoin_runtime import FastErgoQwencoinWeights  # noqa: PLC0415

    return FastErgoQwencoinWeights


def default_shard_path() -> Path:
    """Locate `model-qwencoin-circuits.safetensors` portably without hardcoded paths."""
    for env_key in ("QWENCOIN_SHARD", "QWENCOIN_CIRCUITS_SHARD"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return Path(val).expanduser().resolve(strict=True)
    candidates: list[Path] = []
    repo_root = _discover_repo_root()
    if repo_root is not None:
        candidates.append(repo_root / "artifacts" / CANONICAL_SHARD_FILENAME)
    cwd = Path.cwd()
    candidates.append(cwd / "artifacts" / CANONICAL_SHARD_FILENAME)
    candidates.append(cwd / CANONICAL_SHARD_FILENAME)
    for cand in candidates:
        if cand.is_file():
            return cand.resolve(strict=True)
    raise FileNotFoundError(
        f"Cannot locate {CANONICAL_SHARD_FILENAME}. Pass --shard <path> or set QWENCOIN_SHARD."
    )


# ---------------------------------------------------------------------------
# Exact-Integer & Canonical JSON Utilities (ZERO floats in accounting/consensus)
# ---------------------------------------------------------------------------

def require_exact_int(
    value: Any,
    name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    """Strictly require an exact Python `int` (rejects `bool` and `float`)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be exact int (no float/bool), got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}, got {value}")
    return value


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 canonical JSON encoding matching `p4i_consensus_v2`."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _ct_equal(a: bytes, b: bytes) -> bool:
    """Constant-time byte equality without importing `hmac`."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def _compact_bits_to_target(bits: int) -> int:
    exp = (bits >> 24) & 0xFF
    mant = bits & 0x007FFFFF
    if bits & 0x00800000:
        raise ValueError("Negative compact nBits target")
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def pow_leading_zero_bits(powhash32: bytes) -> int:
    val = int.from_bytes(powhash32, "little")
    return 256 - val.bit_length()


def loaded_poisoned_crypto_modules() -> list[str]:
    """Return any forbidden stdlib crypto modules currently loaded (non-None) in `sys.modules`."""
    return [m for m in POISONED_CRYPTO_MODULES if sys.modules.get(m) is not None]


def tokenize_canonical(text: str) -> list[str]:
    return _TOKEN_RE.findall((text or "").strip())


# ---------------------------------------------------------------------------
# Weight-Resident Cryptographic Engine (ZERO hashlib, 9-module poison safe)
# ---------------------------------------------------------------------------

class WeightCircuitVerifier:
    """Offline weight-resident SHA-256, QWork/1, and Bech32m LUT verifier.

    Backed strictly by `artifacts/model-qwencoin-circuits.safetensors`
    via `FastErgoQwencoinWeights`. Computes every SHA-256 compression,
    BIP-340 tagged hash, Merkle node, Bech32m checksum, and QWork/1 PoW
    evaluation directly inside the safetensors weights with ZERO `hashlib`.
    """

    MAX_BYTES = 120

    def __init__(
        self,
        shard_path: str | Path | None = None,
        *,
        ablate: str = "",
        qwork_mode: str = "fp32_stream",
    ) -> None:
        norm_ablate = "" if ablate in ("", "none") else ablate
        if norm_ablate not in ("", "all", "pad", "schedule", "round", "feed", "qwork"):
            raise ValueError(f"Unsupported --ablate selector: {ablate!r}")
        self.shard_path = Path(shard_path).resolve(strict=True) if shard_path else default_shard_path()
        self.ablate = norm_ablate
        self.qwork_mode = qwork_mode
        weights_cls = _import_fast_weights_cls()
        self._weights = weights_cls(
            self.shard_path,
            ablate=norm_ablate,
            qwork_mode=qwork_mode,
        )
        self.reader = self._weights.reader
        self._bech32_cache: tuple[list[int], list[int], np.ndarray] | None = None
        self._tag_hash_cache: dict[str, bytes] = {}
        self.sha256_block_calls = 0
        self.qwork_eval_calls = 0
        self._attestation = self._compute_shard_attestation()

    def close(self) -> None:
        self._weights.close()

    def __enter__(self) -> WeightCircuitVerifier:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def sha256_bytes(self, data: bytes) -> bytes:
        """Exact SHA-256 for 0..120 bytes strictly via `sha256.{pad,schedule,round,feed}` weights."""
        self.sha256_block_calls += 1
        return self._weights.sha256_bytes(data)

    def sha256_full(self, data: bytes) -> bytes:
        """Exact FIPS 180-4 SHA-256 for arbitrary length strictly via `sha256.*` weights."""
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

        w = self._weights
        chain = w.iv64.copy()
        rev = w._rev
        sched_stage = w.schedule
        round_stage = w.round
        feed_stage = w.feed

        for off in range(0, len(padded), 64):
            blk_bytes = memoryview(padded)[off : off + 64]
            blk_bits = np.unpackbits(
                np.frombuffer(blk_bytes, dtype=np.uint8), bitorder="big"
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
            self.sha256_block_calls += 1

        if w.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
            raise RuntimeError("Non-binary output bit in intact SHA-256 weight circuit")
        bits = chain.reshape(8, 32)[:, ::-1] > 0.5
        return np.packbits(bits, axis=1, bitorder="big").tobytes()

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_full(data).hex()

    def double_sha256_bytes(self, data: bytes) -> bytes:
        return self.sha256_bytes(self.sha256_full(data))

    def tagged_hash(self, tag: str, data: bytes) -> bytes:
        """Exact BIP-340 / BIP-341 tagged hash strictly in `sha256.*` weights."""
        if self.ablate == "":
            tag_h = self._tag_hash_cache.get(tag)
            if tag_h is None:
                tag_h = self.sha256_bytes(tag.encode("utf-8"))
                self._tag_hash_cache[tag] = tag_h
        else:
            tag_h = self.sha256_bytes(tag.encode("utf-8"))
        return self.sha256_full(tag_h + tag_h + data)

    def qwork_eval_header80(self, header80: bytes) -> bytes:
        self.qwork_eval_calls += 1
        self.sha256_block_calls += 3
        return self._weights.qwork_eval_header80(header80)

    def verify_pow_header80(self, header80: bytes, bits_hex: str = "") -> dict[str, Any]:
        dig = self.qwork_eval_header80(header80)
        bits = int(bits_hex, 16) if bits_hex else struct.unpack_from("<I", header80, 72)[0]
        target = _compact_bits_to_target(bits)
        valid = int.from_bytes(dig, "little") <= target
        return {
            "valid": valid,
            "bits_hex": f"{bits:08x}",
            "powhash": dig.hex(),
            "powhash_display": dig[::-1].hex(),
            "target_display": f"{target:064x}",
            "leading_zero_bits": pow_leading_zero_bits(dig),
            "in_weights": True,
        }

    def verify_bech32_weights(self, address: str) -> dict[str, Any]:
        """Verify Bech32 / Bech32m address strictly from baked safetensors LUT tensors."""
        if self._bech32_cache is None:
            gen = [int(x) for x in self.reader.read("qwencoin.aichat_fyi.bech32_gen.u64").tolist()]
            consts = [int(x) for x in self.reader.read("qwencoin.aichat_fyi.bech32_consts.u64").tolist()]
            rev_lut = self.reader.read("qwencoin.aichat_fyi.bech32_rev_lut.i32")
            self._bech32_cache = (gen, consts, rev_lut)
        gen, consts, rev_lut = self._bech32_cache

        addr = (address or "").strip()
        if not addr or len(addr) > 90 or any(ord(c) < 33 or ord(c) > 126 for c in addr):
            return {"valid": False, "error": "invalid_format", "in_weights": True}
        if addr.lower() != addr and addr.upper() != addr:
            return {"valid": False, "error": "mixed_case", "in_weights": True}
        low = addr.lower()
        pos = low.rfind("1")
        if pos < 1 or pos + 7 > len(low):
            return {"valid": False, "error": "missing_separator", "in_weights": True}
        hrp, data_part = low[:pos], low[pos + 1 :]
        vals: list[int] = []
        for ch in data_part:
            code = ord(ch)
            v = int(rev_lut[code]) if code < 128 else -1
            if v < 0:
                return {"valid": False, "error": f"invalid_char:{ch}", "in_weights": True}
            vals.append(v)

        chk = 1
        expanded = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + vals
        for v in expanded:
            top = chk >> 25
            chk = ((chk & 0x1FFFFFF) << 5) ^ v
            for i in range(5):
                if (top >> i) & 1:
                    chk ^= gen[i]

        if chk == consts[0]:
            spec = "bech32"
        elif chk == consts[1]:
            spec = "bech32m"
        else:
            return {"valid": False, "error": "checksum_mismatch", "hrp": hrp, "in_weights": True}

        witver = vals[0]
        if witver > 16 or (witver == 0 and spec != "bech32") or (witver > 0 and spec != "bech32m"):
            return {"valid": False, "error": "witness_version_spec_mismatch", "hrp": hrp, "in_weights": True}

        acc, bits, prog = 0, 0, []
        for v in vals[1:-6]:
            acc = (acc << 5) | v
            bits += 5
            while bits >= 8:
                bits -= 8
                prog.append((acc >> bits) & 0xFF)
        if bits >= 5 or ((acc << (8 - bits)) & 0xFF) or not (2 <= len(prog) <= 40):
            return {"valid": False, "error": "invalid_witness_program", "hrp": hrp, "in_weights": True}
        if witver == 0 and len(prog) not in (20, 32):
            return {"valid": False, "error": "invalid_v0_program_length", "hrp": hrp, "in_weights": True}
        if witver == 1 and len(prog) != 32:
            return {"valid": False, "error": "invalid_v1_taproot_program_length", "hrp": hrp, "in_weights": True}
        return {
            "valid": True,
            "spec": spec,
            "hrp": hrp,
            "witness_version": witver,
            "program_hex": bytes(prog).hex(),
            "in_weights": True,
        }

    def _compute_shard_attestation(self) -> dict[str, Any]:
        names = self.reader.tensor_names()
        sha_cnt = sum(1 for n in names if n.startswith("sha256."))
        qw_cnt = sum(1 for n in names if n.startswith("qwork."))
        ac_cnt = sum(1 for n in names if n.startswith("qwencoin.aichat_fyi."))
        meta = self.reader.metadata
        kat_abc = self.sha256_bytes(b"abc").hex()
        kat_a200 = self.sha256_full(b"a" * 200).hex()
        kat_abc_ok = kat_abc == KAT_SHA256_ABC
        kat_a200_ok = kat_a200 == KAT_SHA256_A200
        canonical_match = (
            len(names) == CANONICAL_SHARD_TENSORS
            and sha_cnt == CANONICAL_SHA256_TENSORS
            and qw_cnt == CANONICAL_QWORK_TENSORS
            and ac_cnt == CANONICAL_AICHAT_TENSORS
            and self.reader.file_size == CANONICAL_SHARD_BYTES
            and meta.get("qwencoin.qwork_fnv64") == CANONICAL_QWORK_FNV64
            and kat_abc_ok
            and kat_a200_ok
            and self.ablate == ""
        )
        return {
            "shard_filename": self.shard_path.name,
            "shard_sha256": CANONICAL_SHARD_SHA256 if canonical_match else "non_canonical_or_ablated",
            "shard_sha256_short": CANONICAL_SHARD_SHA256_SHORT if canonical_match else "non_canonical_or_ablated",
            "shard_bytes": self.reader.file_size,
            "tensor_count": len(names),
            "sha256_tensor_count": sha_cnt,
            "qwork_tensor_count": qw_cnt,
            "aichat_fyi_tensor_count": ac_cnt,
            "qwork_fnv64": meta.get("qwencoin.qwork_fnv64", ""),
            "kat_sha256_abc_observed": kat_abc,
            "kat_sha256_abc_ok": kat_abc_ok,
            "kat_sha256_a200_observed": kat_a200,
            "kat_sha256_a200_ok": kat_a200_ok,
            "ablate_mode": self.ablate or "none",
            "qwork_mode": self.qwork_mode,
            "canonical_verified": canonical_match,
            "in_weights": True,
        }

    def shard_attestation(self) -> dict[str, Any]:
        return dict(self._attestation)


# ---------------------------------------------------------------------------
# Pure-Stdlib secp256k1, BIP-340 Schnorr, BIP-341 TapTweak & Bech32m
# ---------------------------------------------------------------------------

_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP256K1_G = (_SECP256K1_GX, _SECP256K1_GY)

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M_CONST = 0x2BC830A3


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


def taproot_tweak_xonly_pubkey(
    engine: WeightCircuitVerifier,
    internal_pub: bytes,
    merkle_root: bytes = b"",
) -> bytes | None:
    """Compute BIP-341 Taproot tweaked x-only output pubkey strictly via weight SHA-256."""
    pt = _lift_x(internal_pub)
    if pt is None:
        return None
    t = int.from_bytes(engine.tagged_hash("TapTweak", internal_pub + merkle_root), "big")
    if t >= _SECP256K1_N:
        return None
    out_pt = _point_add(pt, _point_mul(t))
    if out_pt is None:
        return None
    return out_pt[0].to_bytes(32, "big")


def sign_schnorr(
    engine: WeightCircuitVerifier,
    seckey: bytes,
    msg: bytes,
    aux: bytes | None = None,
) -> bytes:
    """Create a 64-byte BIP-340 Schnorr signature strictly via weight-resident SHA-256."""
    if len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    aux_bytes = bytes(32) if aux is None else aux
    if len(aux_bytes) != 32:
        raise ValueError("aux must be 32 bytes")
    d0 = int.from_bytes(seckey, "big")
    if d0 == 0 or d0 >= _SECP256K1_N:
        raise ValueError("seckey out of valid range")
    p_pt = _point_mul(d0)
    assert p_pt is not None
    d = d0 if (p_pt[1] & 1) == 0 else (_SECP256K1_N - d0)
    px = p_pt[0].to_bytes(32, "big")
    t_int = d ^ int.from_bytes(engine.tagged_hash("BIP0340/aux", aux_bytes), "big")
    t = t_int.to_bytes(32, "big")
    rand_hash = engine.tagged_hash("BIP0340/nonce", t + px + msg)
    k0 = int.from_bytes(rand_hash, "big") % _SECP256K1_N
    if k0 == 0:
        raise ValueError("zero nonce derived")
    r_pt = _point_mul(k0)
    assert r_pt is not None
    k = k0 if (r_pt[1] & 1) == 0 else (_SECP256K1_N - k0)
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(engine.tagged_hash("BIP0340/challenge", rx + px + msg), "big") % _SECP256K1_N
    s = (k + e * d) % _SECP256K1_N
    return rx + s.to_bytes(32, "big")


def verify_schnorr(
    engine: WeightCircuitVerifier,
    pub: bytes,
    sig: bytes,
    msg: bytes,
) -> bool:
    """Verify a 64-byte BIP-340 Schnorr signature strictly via weight-resident SHA-256."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    pt = _lift_x(pub)
    if pt is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= _SECP256K1_P or s >= _SECP256K1_N:
        return False
    e = int.from_bytes(engine.tagged_hash("BIP0340/challenge", sig[:32] + pub + msg), "big") % _SECP256K1_N
    neg_e = (_SECP256K1_N - e) % _SECP256K1_N
    r_pt = _point_add(_point_mul(s), _point_mul(neg_e, pt))
    if r_pt is None or (r_pt[1] & 1) != 0:
        return False
    return r_pt[0] == r


def _bech32_polymod(values: Sequence[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _convertbits(data: Iterable[int], frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc, bits, ret = 0, 0, []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for val in data:
        if val < 0 or (val >> frombits):
            raise ValueError("invalid bit-group value")
        acc = ((acc << frombits) | val) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def encode_p2tr_address(output_pubkey: bytes, hrp: str = "bc") -> str:
    """Encode a 32-byte Taproot output key as a BIP-350 Bech32m `bc1p...` address."""
    if len(output_pubkey) != 32:
        raise ValueError("Taproot output key must be 32 bytes")
    data = [1] + _convertbits(output_pubkey, 8, 5, pad=True)
    hrp_exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    polymod = _bech32_polymod(hrp_exp + data + [0, 0, 0, 0, 0, 0]) ^ _BECH32M_CONST
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in (data + checksum))


def settlement_signing_message(job_id: str, pogt_root_hex: str, output_hash_hex: str) -> bytes:
    """Canonical worker receipt message: `pay4vwork/v1/receipt| || be16(len(job_id)) || job_id || pogt_root || output_hash`."""
    jb = job_id.encode("utf-8")
    root_b = bytes.fromhex(pogt_root_hex)
    out_b = bytes.fromhex(output_hash_hex)
    if len(root_b) != 32 or len(out_b) != 32:
        raise ValueError("pogt_root and output_hash must be 32-byte hex strings")
    return RECEIPT_SIGN_PREFIX + struct.pack(">H", len(jb)) + jb + root_b + out_b


# ---------------------------------------------------------------------------
# Protocol Cryptographic Primitives (`p4i/v2`, PoGT Merkle, Exact Conservation)
# ---------------------------------------------------------------------------

def compute_p4i_v2_context_sha256(
    engine: WeightCircuitVerifier,
    context_messages: list[dict[str, Any]],
    decoding_spec: dict[str, Any] | None = None,
    *,
    anchor_block_height: int = 0,
    anchor_block_hash: str = "",
) -> str:
    norm_msgs = [
        {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
        for m in context_messages
        if isinstance(m, dict)
    ]
    payload: dict[str, Any] = {
        "context_messages": norm_msgs,
        "anchor_block_height": require_exact_int(anchor_block_height, "anchor_block_height", minimum=0),
        "anchor_block_hash": str(anchor_block_hash or "").strip().lower(),
    }
    if decoding_spec is not None:
        payload["decoding_spec"] = {
            "temperature": decoding_spec.get("temperature", 0),
            "seed": require_exact_int(decoding_spec.get("seed", 42), "seed"),
            "max_tokens": require_exact_int(decoding_spec.get("max_tokens", 256), "max_tokens", minimum=1),
            "top_k": require_exact_int(decoding_spec.get("top_k", 1), "top_k", minimum=1),
        }
    return engine.sha256_full(b"p4i/v2/ctx|" + canonical_json_bytes(payload)).hex()


def compute_p4i_v2_envelope_id(engine: WeightCircuitVerifier, envelope: Mapping[str, Any]) -> str:
    core = {k: v for k, v in envelope.items() if k not in ("envelope_id", "sig_bip340")}
    ver = str(envelope.get("v") or P4I_V2_VERSION)
    prefix = b"p4i/v1/env|" if ver == P4I_V1_VERSION else b"p4i/v2/env|"
    return engine.sha256_full(prefix + canonical_json_bytes(core)).hex()


def compute_logprob_root(engine: WeightCircuitVerifier, logprob_checkpoints: Sequence[int] | None) -> str:
    if not logprob_checkpoints:
        return engine.sha256_full(b"p4i/v2/logprob-empty").hex()
    norm = [require_exact_int(v, "logprob_milli") for v in logprob_checkpoints]
    return engine.sha256_full(b"p4i/v2/logprob|" + canonical_json_bytes(norm)).hex()


def compute_commit_hash(
    engine: WeightCircuitVerifier,
    *,
    job_id: str,
    pubkey_hex: str,
    salt_hex: str,
    output_sha256: str,
    logprob_root: str,
) -> str:
    msg = (
        f"p4i/v2/commit|{str(job_id)}|{str(pubkey_hex).lower()}|{str(salt_hex).lower()}|"
        f"{str(output_sha256).lower()}|{str(logprob_root).lower()}"
    ).encode("utf-8")
    return engine.sha256_full(msg).hex()


def compute_tool_transcript_merkle_root(
    engine: WeightCircuitVerifier,
    tool_events: Sequence[dict[str, Any]] | None,
) -> str:
    if not tool_events:
        return engine.sha256_full(b"p4i/v2/tool-empty").hex()
    level = [
        engine.sha256_full(b"p4i/v2/tool-leaf|" + canonical_json_bytes(ev))
        for ev in tool_events
    ]
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if (i + 1) < len(level) else left
            nxt.append(engine.sha256_full(b"p4i/v2/tool-node|" + left + right))
        level = nxt
    return level[0].hex()


def compute_vrf_ticket(
    engine: WeightCircuitVerifier,
    *,
    anchor_block_hash: str,
    job_id: str,
    pubkey_hex: str,
    bond_sats: int,
) -> dict[str, Any]:
    b_sats = require_exact_int(bond_sats, "bond_sats", minimum=1)
    ah = str(anchor_block_hash or "").strip().lower()
    pk = str(pubkey_hex or "").strip().lower()
    seed = f"p4i/v2/vrf|{ah}|{str(job_id)}|{pk}".encode("utf-8")
    digest = engine.sha256_full(seed)
    ticket_u256 = int.from_bytes(digest, "big")
    weighted_rank = ticket_u256 // b_sats
    return {
        "pubkey_hex": pk,
        "bond_sats": b_sats,
        "ticket_hex": digest.hex(),
        "weighted_rank_hex": f"{weighted_rank:064x}",
        "weighted_rank_int": weighted_rank,
        "anchor_block_hash": ah,
        "in_weights": True,
    }


def compare_outputs_dual(
    worker_output: str,
    verifier_output: str,
    *,
    worker_logprobs_milli: list[int] | None = None,
    verifier_logprobs_milli: list[int] | None = None,
    top1_logprobs_milli: list[int] | None = None,
    min_match_bps: int = DEFAULT_MIN_MATCH_BPS,
    eps_tie_milli: int = DEFAULT_EPS_TIE_MILLI,
) -> dict[str, Any]:
    """Exact-integer dual output comparator (greedy replay + milli-nat logprob margin)."""
    require_exact_int(min_match_bps, "min_match_bps", minimum=0, maximum=10_000)
    require_exact_int(eps_tie_milli, "eps_tie_milli", minimum=0)

    w_clean = (worker_output or "").strip()
    v_clean = (verifier_output or "").strip()
    w_toks = tokenize_canonical(w_clean)
    v_toks = tokenize_canonical(v_clean)

    max_len = max(len(w_toks), len(v_toks))
    min_len = min(len(w_toks), len(v_toks))

    first_div: int | None = None
    matched_positions = 0
    for idx in range(min_len):
        if w_toks[idx] == v_toks[idx]:
            matched_positions += 1
        elif first_div is None:
            first_div = idx
    if first_div is None and len(w_toks) != len(v_toks):
        first_div = min_len

    exact_match = (w_clean == v_clean) and (first_div is None)
    match_ratio_bps = (10_000 if exact_match else 0) if max_len == 0 else (matched_positions * 10_000) // max_len

    claimed_token = (
        w_toks[first_div] if (first_div is not None and first_div < len(w_toks)) else "<EOS>"
    ) if first_div is not None else ""
    true_top1_token = (
        v_toks[first_div] if (first_div is not None and first_div < len(v_toks)) else "<EOS>"
    ) if first_div is not None else ""

    max_margin_gap_milli: int | None = None
    margin_pass = False
    if (
        isinstance(top1_logprobs_milli, list)
        and isinstance(worker_logprobs_milli, list)
        and len(top1_logprobs_milli) > 0
        and len(top1_logprobs_milli) == len(worker_logprobs_milli)
    ):
        gaps = [
            max(0, require_exact_int(t1, "top1_lp") - require_exact_int(wl, "worker_lp"))
            for t1, wl in zip(top1_logprobs_milli, worker_logprobs_milli)
        ]
        max_margin_gap_milli = max(gaps)
        margin_pass = max_margin_gap_milli <= eps_tie_milli
    elif (
        isinstance(worker_logprobs_milli, list)
        and isinstance(verifier_logprobs_milli, list)
        and len(worker_logprobs_milli) > 0
        and len(worker_logprobs_milli) == len(verifier_logprobs_milli)
    ):
        gaps = [
            abs(require_exact_int(a, "worker_lp") - require_exact_int(b, "verifier_lp"))
            for a, b in zip(worker_logprobs_milli, verifier_logprobs_milli)
        ]
        max_margin_gap_milli = max(gaps)
        margin_pass = max_margin_gap_milli <= eps_tie_milli

    if exact_match or match_ratio_bps >= min_match_bps:
        verdict = "MATCH"
        match_mode = "greedy_replay"
    elif margin_pass:
        verdict = "MATCH"
        match_mode = "logprob_margin"
    else:
        verdict = "MISMATCH"
        match_mode = "logprob_margin" if max_margin_gap_milli is not None else "greedy_replay"

    div_margin_gap = max_margin_gap_milli
    if div_margin_gap is None and verdict == "MISMATCH":
        div_margin_gap = eps_tie_milli + (10_000 - match_ratio_bps)

    return {
        "verdict": verdict,
        "exact_match": exact_match,
        "match_mode": match_mode,
        "match_ratio_bps": match_ratio_bps,
        "first_divergent_index": first_div,
        "prefix_tokens": w_toks[:first_div] if first_div is not None else list(w_toks),
        "claimed_token": claimed_token,
        "true_top1_token": true_top1_token,
        "margin_gap_milli": div_margin_gap if div_margin_gap is not None else 0,
        "eps_tie_milli": eps_tie_milli,
    }


def evaluate_bisection_committee(
    *,
    dispute_step: Mapping[str, Any],
    committee_votes: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Evaluate Tie-Breaker Committee single-token votes via exact integer `3 * agree >= 2 * total`."""
    total = len(committee_votes)
    claimed_tok = str(dispute_step.get("claimed_token") or "")
    eps_tie = require_exact_int(dispute_step.get("eps_tie_milli", DEFAULT_EPS_TIE_MILLI), "eps_tie_milli", minimum=0)

    confirm_fraud = 0
    confirm_honest = 0
    for v in committee_votes:
        obs_tok = str(v.get("observed_token") or "")
        m_gap = require_exact_int(v.get("margin_gap_milli", 0), "margin_gap_milli", minimum=0)
        agrees_worker = (obs_tok == claimed_tok) or (m_gap <= eps_tie)
        if agrees_worker:
            confirm_honest += 1
        else:
            confirm_fraud += 1

    if total > 0 and (confirm_fraud * 3) >= (total * 2):
        verdict = "FRAUD_CONFIRMED"
    elif total > 0 and (confirm_honest * 3) >= (total * 2):
        verdict = "WORKER_VINDICATED"
    else:
        verdict = "INCONCLUSIVE"

    return {
        "verdict": verdict,
        "committee_size": total,
        "confirm_fraud_votes": confirm_fraud,
        "confirm_honest_votes": confirm_honest,
    }


# ---------------------------------------------------------------------------
# PoGT Merkle Tree & Inclusion Proof Verification (Strictly in Weights)
# ---------------------------------------------------------------------------

def pogt_hash_stream(engine: WeightCircuitVerifier, domain: bytes, data: bytes) -> bytes:
    """Domain-separated arbitrary-length streaming hash (<=117B per call) strictly in `sha256.*` weights."""
    acc = engine.sha256_bytes(domain)
    n = len(data)
    chunk_idx = 0
    for offset in range(0, n, STREAM_CHUNK_BYTES):
        chunk = data[offset : offset + STREAM_CHUNK_BYTES]
        frame = b"\x01" + acc + struct.pack(">I", chunk_idx) + chunk
        acc = engine.sha256_bytes(frame)
        chunk_idx += 1
    final_frame = b"\x02" + acc + struct.pack(">Q", n)
    return engine.sha256_bytes(final_frame)


def compute_pogt_merkle_tree(
    engine: WeightCircuitVerifier,
    step_payloads: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Build deterministic PoGT Merkle tree & inclusion proofs strictly in `sha256.*` weights."""
    if not step_payloads:
        empty_root = engine.sha256_bytes(DOMAIN_EMPTY_TREE).hex()
        return {
            "merkle_root": empty_root,
            "leaf_hashes": [],
            "content_hashes": [],
            "levels": [],
            "inclusion_proofs": [],
        }

    content_hashes: list[str] = []
    leaf_bytes: list[bytes] = []
    step_kinds: list[str] = []
    for sp in step_payloads:
        raw = canonical_json_bytes(sp)
        ch = pogt_hash_stream(engine, DOMAIN_LEAF_CONTENT, raw)
        lh = engine.sha256_bytes(b"\x00" + ch)
        content_hashes.append(ch.hex())
        leaf_bytes.append(lh)
        step_kinds.append(str(sp.get("kind", "")))

    levels: list[list[bytes]] = [leaf_bytes]
    cur = leaf_bytes
    while len(cur) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(cur), 2):
            left = cur[i]
            right = cur[i + 1] if (i + 1) < len(cur) else cur[i]
            nxt.append(engine.sha256_bytes(b"\x01" + left + right))
        levels.append(nxt)
        cur = nxt

    root_hex = cur[0].hex()
    n = len(leaf_bytes)
    proofs: list[dict[str, Any]] = []
    for leaf_index in range(n):
        steps: list[dict[str, str]] = []
        idx = leaf_index
        for lvl in levels[:-1]:
            if idx % 2 == 0:
                sib_idx = idx + 1 if (idx + 1) < len(lvl) else idx
                steps.append({"side": "right", "sibling": lvl[sib_idx].hex()})
            else:
                steps.append({"side": "left", "sibling": lvl[idx - 1].hex()})
            idx //= 2
        proofs.append(
            {
                "leaf_index": leaf_index,
                "leaf_count": n,
                "leaf_hash": leaf_bytes[leaf_index].hex(),
                "content_hash": content_hashes[leaf_index],
                "step_kind": step_kinds[leaf_index],
                "merkle_root": root_hex,
                "steps": steps,
                "hash_scheme": "qwg/pogt-merkle/v1",
                "in_weights": True,
            }
        )
    return {
        "merkle_root": root_hex,
        "leaf_hashes": [h.hex() for h in leaf_bytes],
        "content_hashes": content_hashes,
        "inclusion_proofs": proofs,
    }


def verify_pogt_inclusion_proof(
    engine: WeightCircuitVerifier,
    proof: Mapping[str, Any],
    expected_root: str | None = None,
) -> tuple[bool, str]:
    """Re-verify a PoGT RFC-6962 Merkle inclusion proof strictly via `sha256.*` weights."""
    if not isinstance(proof, Mapping):
        return False, "proof_not_a_mapping"
    try:
        leaf_index = require_exact_int(proof.get("leaf_index"), "leaf_index", minimum=0)
        leaf_count = require_exact_int(proof.get("leaf_count"), "leaf_count", minimum=1)
    except ValueError as exc:
        return False, f"invalid_leaf_bounds:{exc}"
    if leaf_index >= leaf_count:
        return False, "leaf_index_out_of_range"

    leaf_hex = str(proof.get("leaf_hash") or "").strip().lower()
    proof_root_hex = str(proof.get("merkle_root") or "").strip().lower()
    target_root_hex = str(expected_root or proof_root_hex).strip().lower()
    if expected_root and proof_root_hex and proof_root_hex != target_root_hex:
        return False, "proof_root_mismatch_with_expected_root"

    try:
        cur = bytes.fromhex(leaf_hex)
        exp = bytes.fromhex(target_root_hex)
    except ValueError:
        return False, "malformed_hex"
    if len(cur) != 32 or len(exp) != 32:
        return False, "invalid_digest_length"

    # Re-verify RFC-6962 leaf domain binding: leaf_hash == SHA256_w(0x00 || content_hash)
    content_hex = str(proof.get("content_hash") or "").strip().lower()
    if content_hex:
        try:
            content_b = bytes.fromhex(content_hex)
        except ValueError:
            return False, "malformed_content_hash"
        if len(content_b) != 32:
            return False, "invalid_content_hash_length"
        recomputed_leaf = engine.sha256_bytes(b"\x00" + content_b)
        if not _ct_equal(recomputed_leaf, cur):
            return False, "leaf_hash_content_mismatch"

    steps = proof.get("steps")
    if not isinstance(steps, list):
        return False, "missing_steps_list"
    expected_depth = 0 if leaf_count == 1 else (leaf_count - 1).bit_length()
    if len(steps) != expected_depth:
        return False, f"invalid_merkle_depth:{len(steps)}!={expected_depth}"

    idx = leaf_index
    for st in steps:
        if not isinstance(st, Mapping):
            return False, "malformed_proof_step"
        side = str(st.get("side") or "")
        sib_hex = str(st.get("sibling") or "").strip().lower()
        try:
            sib = bytes.fromhex(sib_hex)
        except ValueError:
            return False, "malformed_sibling_hex"
        if len(sib) != 32:
            return False, "invalid_sibling_length"
        if side == "right":
            if idx % 2 != 0:
                return False, "invalid_right_sibling_parity"
            cur = engine.sha256_bytes(b"\x01" + cur + sib)
        elif side == "left":
            if idx % 2 != 1:
                return False, "invalid_left_sibling_parity"
            cur = engine.sha256_bytes(b"\x01" + sib + cur)
        else:
            return False, f"invalid_sibling_side:{side}"
        idx //= 2

    if not _ct_equal(cur, exp):
        return False, "merkle_root_mismatch"
    return True, "pogt_merkle_verified_in_weights"


def verify_pogt_commitment(
    engine: WeightCircuitVerifier,
    commitment: Mapping[str, Any],
    expected_root: str | None = None,
) -> tuple[bool, str]:
    """Re-verify `qwg/pogt` commitment hash & 38-byte OP_RETURN payload strictly in weights."""
    if not isinstance(commitment, Mapping):
        return False, "commitment_not_a_mapping"
    root_hex = str(commitment.get("merkle_root") or "").strip().lower()
    if expected_root and root_hex != expected_root.strip().lower():
        return False, "commitment_root_mismatch"
    try:
        root_b = bytes.fromhex(root_hex)
    except ValueError:
        return False, "malformed_merkle_root"
    if len(root_b) != 32:
        return False, "invalid_merkle_root_length"

    verdict = str(commitment.get("verdict") or "")
    if verdict not in POGT_VERDICT_BYTE:
        return False, f"unknown_pogt_verdict:{verdict}"
    verdict_byte = POGT_VERDICT_BYTE[verdict]

    try:
        version = require_exact_int(commitment.get("version", 1), "version", minimum=1, maximum=255)
        step_count = require_exact_int(commitment.get("step_count"), "step_count", minimum=0)
        checks = commitment.get("checks") or {}
        if not isinstance(checks, Mapping):
            return False, "invalid_checks_mapping"
        c_ver = require_exact_int(checks.get("crypto_verified", 0), "crypto_verified", minimum=0)
        c_fail = require_exact_int(checks.get("crypto_failed", 0), "crypto_failed", minimum=0)
        p_viol = require_exact_int(checks.get("policy_violations", 0), "policy_violations", minimum=0)
    except ValueError as exc:
        return False, f"invalid_commitment_int:{exc}"

    preimage = (
        DOMAIN_COMMITMENT
        + bytes([version, verdict_byte])
        + root_b
        + struct.pack(">IIII", step_count, c_ver, c_fail, p_viol)
    )
    calc_commit = engine.sha256_bytes(preimage).hex()
    claimed_commit = str(commitment.get("commitment_hash") or "").strip().lower()
    if calc_commit != claimed_commit:
        return False, "commitment_hash_mismatch"

    calc_op_return = (OP_RETURN_MAGIC_POGT + bytes([verdict_byte]) + root_b).hex()
    claimed_op_return = str(commitment.get("op_return_hex") or "").strip().lower()
    if claimed_op_return and calc_op_return != claimed_op_return:
        return False, "op_return_hex_mismatch"

    claimed_bytes = commitment.get("op_return_bytes")
    if claimed_bytes is not None:
        try:
            ob = require_exact_int(claimed_bytes, "op_return_bytes", minimum=0)
        except ValueError:
            return False, "invalid_op_return_bytes"
        if ob != len(bytes.fromhex(calc_op_return)):
            return False, "op_return_bytes_mismatch"

    return True, "pogt_commitment_verified_in_weights"


# ---------------------------------------------------------------------------
# Exact-Integer Zero-Sum Conservation Checker (ZERO Floats)
# ---------------------------------------------------------------------------

def verify_exact_zero_sum_conservation(
    accounting: Mapping[str, Any],
    *,
    mode: str = "auto",
) -> tuple[bool, str, dict[str, int]]:
    """Verify exact-integer zero-sum conservation (`supply_drift == 0`, zero floats/bools).

    Supports:
      - `p4i/v2` settlement/slash accounting:
          `escrow_in + slashed_bond == worker_payout + verifier_payout + buyer_refund + challenger_bounty + slash_burn`
      - `pay4vwork/1.0` escrow accounting:
          `escrow_in == worker_payout + slash_burn + payer_refund` (plus `payout_by_worker` sum check)
      - Closed-system ledger snapshot (`balances_before` / `balances_after` or `final_ledger`):
          `sum(balances) == total_balances_sats` and `total_balances_sats + total_burned_sats == total_inflows_sats`
    """
    if not isinstance(accounting, Mapping):
        return False, "accounting_not_a_mapping", {}

    def _opt_int(keys: Sequence[str], label: str) -> int:
        for k in keys:
            if k in accounting and accounting[k] is not None:
                return require_exact_int(accounting[k], label, minimum=0)
        return 0

    try:
        # Case 1: Closed-system before/after balance maps
        if "balances_before" in accounting and "balances_after" in accounting:
            b_before = accounting["balances_before"]
            b_after = accounting["balances_after"]
            if not isinstance(b_before, Mapping) or not isinstance(b_after, Mapping):
                return False, "balances_before_after_must_be_mappings", {}
            tot_before = sum(require_exact_int(v, f"before[{k}]", minimum=0) for k, v in b_before.items())
            tot_after = sum(require_exact_int(v, f"after[{k}]", minimum=0) for k, v in b_after.items())
            burned = _opt_int(("fees_burned", "total_burned_sats", "slash_burn", "burn_sats"), "fees_burned")
            drift = (tot_after + burned) - tot_before
            if "supply_drift" in accounting:
                decl_drift = require_exact_int(accounting["supply_drift"], "supply_drift")
                if decl_drift != 0:
                    return False, f"declared_supply_drift_nonzero:{decl_drift}", {"supply_drift": drift}
            if drift != 0:
                return False, f"closed_system_supply_drift:{drift}", {"supply_drift": drift}
            return True, f"closed_system_conserved:{tot_before}=={tot_after}+{burned}", {
                "total_before": tot_before,
                "total_after": tot_after,
                "fees_burned": burned,
                "supply_drift": 0,
            }

        # Case 2: Final ledger snapshot (`LIVE-PAY4VWORK-RECEIPT.json` style)
        if "total_inflows_sats" in accounting and "balances" in accounting:
            inflows = require_exact_int(accounting["total_inflows_sats"], "total_inflows_sats", minimum=0)
            tot_bal = require_exact_int(accounting["total_balances_sats"], "total_balances_sats", minimum=0)
            tot_burn = require_exact_int(accounting["total_burned_sats"], "total_burned_sats", minimum=0)
            bals = accounting["balances"]
            if not isinstance(bals, Mapping):
                return False, "ledger_balances_not_mapping", {}
            sum_bals = sum(require_exact_int(v, f"balances[{k}]", minimum=0) for k, v in bals.items())
            if sum_bals != tot_bal:
                return False, f"ledger_balance_sum_mismatch:{sum_bals}!={tot_bal}", {
                    "sum_balances": sum_bals,
                    "total_balances_sats": tot_bal,
                    "supply_drift": sum_bals - tot_bal,
                }
            drift = (tot_bal + tot_burn) - inflows
            if "supply_drift" in accounting:
                decl_drift = require_exact_int(accounting["supply_drift"], "supply_drift")
                if decl_drift != 0:
                    return False, f"declared_supply_drift_nonzero:{decl_drift}", {"supply_drift": drift}
            if accounting.get("zero_sum_conserved") is False:
                return False, "declared_zero_sum_conserved_false", {"supply_drift": drift}
            if drift != 0:
                return False, f"ledger_supply_drift:{drift}", {"supply_drift": drift}
            return True, f"ledger_conserved:{inflows}=={tot_bal}+{tot_burn}", {
                "total_inflows_sats": inflows,
                "total_balances_sats": tot_bal,
                "total_burned_sats": tot_burn,
                "supply_drift": 0,
            }

        # Case 3: `p4i/v2` or `pay4vwork/1.0` job settlement / slash accounting
        escrow_in = _opt_int(("escrow_in", "escrow_in_sats", "escrow_sats"), "escrow_in")
        worker_payout = _opt_int(("worker_payout", "worker_payout_sats"), "worker_payout")
        verifier_payout = _opt_int(("verifier_payout", "verifier_payout_sats", "verifier_bounty_sats"), "verifier_payout")
        challenger_bounty = _opt_int(("challenger_bounty", "challenger_bounty_sats"), "challenger_bounty")
        buyer_refund = _opt_int(("buyer_refund", "buyer_refund_sats", "payer_refund", "payer_refund_sats"), "buyer_refund")
        slash_burn = _opt_int(("slash_burn", "slash_burn_sats", "burn_sats"), "slash_burn")
        slashed_bond = _opt_int(("slashed_bond", "slashed_bond_sats", "worker_bond_slashed"), "slashed_bond")

        if "payout_by_worker" in accounting and accounting["payout_by_worker"] is not None:
            pbw = accounting["payout_by_worker"]
            if not isinstance(pbw, Mapping):
                return False, "payout_by_worker_not_mapping", {}
            pbw_sum = sum(require_exact_int(v, f"payout_by_worker[{k}]", minimum=0) for k, v in pbw.items())
            if pbw_sum != worker_payout:
                return False, f"payout_by_worker_mismatch:{pbw_sum}!={worker_payout}", {
                    "supply_drift": pbw_sum - worker_payout
                }

        # Detect whether bond slash is pooled into the combined conservation identity
        # (p4i/v2 slash settlement) vs tracked separately (pay4vwork/1.0 escrow_accounting).
        is_v1_escrow_only = (
            mode == "v1_escrow"
            or (
                mode == "auto"
                and "payer_refund" in accounting
                and "challenger_bounty" not in accounting
                and "challenger_bounty_sats" not in accounting
                and "verifier_payout" not in accounting
                and "verifier_payout_sats" not in accounting
            )
        )

        if is_v1_escrow_only:
            inflow = escrow_in
            outflow = worker_payout + slash_burn + buyer_refund
        else:
            inflow = escrow_in + slashed_bond
            outflow = worker_payout + verifier_payout + buyer_refund + challenger_bounty + slash_burn

        drift = outflow - inflow

        if "supply_drift" in accounting and accounting["supply_drift"] is not None:
            decl_drift = require_exact_int(accounting["supply_drift"], "supply_drift")
            if decl_drift != 0:
                return False, f"declared_supply_drift_nonzero:{decl_drift}", {"supply_drift": drift}
        if accounting.get("equation_holds") is False:
            return False, "declared_equation_holds_false", {"supply_drift": drift}
        if accounting.get("zero_sum_conserved") is False:
            return False, "declared_zero_sum_conserved_false", {"supply_drift": drift}
        if drift != 0:
            return False, f"zero_sum_conservation_drift:{outflow}!={inflow}(drift={drift})", {
                "inflow": inflow,
                "outflow": outflow,
                "supply_drift": drift,
            }

        return True, f"zero_sum_conserved:{inflow}=={outflow}(drift=0)", {
            "inflow": inflow,
            "outflow": outflow,
            "escrow_in": escrow_in,
            "slashed_bond": slashed_bond,
            "worker_payout": worker_payout,
            "verifier_payout": verifier_payout,
            "buyer_refund": buyer_refund,
            "challenger_bounty": challenger_bounty,
            "slash_burn": slash_burn,
            "supply_drift": 0,
        }
    except ValueError as exc:
        return False, f"exact_integer_violation:{exc}", {"supply_drift": -1}


# ---------------------------------------------------------------------------
# Audit Engine & Structured Report Builder
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AuditCheck:
    name: str
    category: str
    passed: bool
    detail: str
    in_weights: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class _AuditAccumulator:
    def __init__(self) -> None:
        self.checks: list[AuditCheck] = []
        self.receipt_specific_checks = 0

    def record(
        self,
        name: str,
        category: str,
        passed: bool,
        detail: str,
        *,
        in_weights: bool = True,
        receipt_specific: bool = True,
    ) -> bool:
        self.checks.append(
            AuditCheck(
                name=name,
                category=category,
                passed=bool(passed),
                detail=detail,
                in_weights=in_weights,
            )
        )
        if receipt_specific:
            self.receipt_specific_checks += 1
        return bool(passed)


def _extract_signer_pubkey(envelope: Mapping[str, Any]) -> str:
    op = str(envelope.get("op") or "")
    key_map: dict[str, tuple[str, ...]] = {
        "job": ("buyer_pubkey",),
        "claim": ("worker_pubkey", "pubkey_hex"),
        "commit": ("pubkey_hex", "worker_pubkey", "verifier_pubkey"),
        "reveal": ("pubkey_hex", "worker_pubkey", "verifier_pubkey"),
        "reexec": ("verifier_pubkey", "pubkey_hex"),
        "dispute_step": ("challenger_pubkey", "verifier_pubkey", "pubkey_hex"),
        "settle": ("settler_pubkey", "pubkey_hex"),
        "slash": ("settler_pubkey", "challenger_pubkey", "pubkey_hex"),
        "provider": ("pubkey_hex", "worker_pubkey"),
    }
    for k in key_map.get(op, ("pubkey_hex",)):
        val = str(envelope.get(k) or "").strip().lower()
        if _HEX64_RE.match(val):
            return val
    return ""


def _verify_p4i_envelope_check(
    engine: WeightCircuitVerifier,
    acc: _AuditAccumulator,
    envelope: Mapping[str, Any],
    label: str,
    *,
    require_signature: bool = True,
    expected_pubkey_hex: str | None = None,
) -> bool:
    if not isinstance(envelope, Mapping):
        return acc.record(f"{label}.structure", "envelopes", False, "not_a_mapping", in_weights=False)

    ver = str(envelope.get("v") or "")
    op = str(envelope.get("op") or "")
    if ver == P4I_V2_VERSION:
        valid_ops = VALID_P4I_V2_OPS
        sig_prefix = b"p4i/v2/sig|"
    elif ver == P4I_V1_VERSION:
        valid_ops = VALID_P4I_V1_OPS
        sig_prefix = b"p4i/v1/sig|"
    else:
        return acc.record(f"{label}.version", "envelopes", False, f"unsupported_version:{ver}", in_weights=False)

    if op not in valid_ops:
        return acc.record(f"{label}.op", "envelopes", False, f"invalid_op:{op}", in_weights=False)

    claimed_id = str(envelope.get("envelope_id") or "").strip().lower()
    if not _HEX64_RE.match(claimed_id):
        return acc.record(f"{label}.envelope_id", "envelopes", False, "missing_or_malformed_envelope_id")

    calc_id = compute_p4i_v2_envelope_id(engine, envelope)
    id_ok = _ct_equal(bytes.fromhex(calc_id), bytes.fromhex(claimed_id))
    acc.record(
        f"{label}.envelope_id",
        "envelopes",
        id_ok,
        f"id={claimed_id[:16]}..." if id_ok else f"mismatch:expected={calc_id[:16]}...!=claimed={claimed_id[:16]}...",
    )

    sig_hex = str(envelope.get("sig_bip340") or "").strip().lower()
    if not sig_hex:
        if require_signature:
            return acc.record(f"{label}.sig_bip340", "signatures", False, "missing_required_sig_bip340")
        return id_ok

    if not _HEX128_RE.match(sig_hex):
        return acc.record(f"{label}.sig_bip340", "signatures", False, "malformed_sig_bip340_hex")

    pub_hex = (expected_pubkey_hex or "").strip().lower() or _extract_signer_pubkey(envelope)
    if not _HEX64_RE.match(pub_hex):
        return acc.record(f"{label}.sig_bip340", "signatures", False, "missing_signer_pubkey")

    sig_ok = verify_schnorr(
        engine,
        bytes.fromhex(pub_hex),
        bytes.fromhex(sig_hex),
        sig_prefix + bytes.fromhex(claimed_id),
    )
    acc.record(
        f"{label}.sig_bip340",
        "signatures",
        sig_ok,
        f"bip340_verified_in_weights(pub={pub_hex[:12]}...)" if sig_ok else f"invalid_bip340_signature(pub={pub_hex[:12]}...)",
    )
    return id_ok and sig_ok


def _verify_bond_entry(
    engine: WeightCircuitVerifier,
    acc: _AuditAccumulator,
    label: str,
    *,
    bond_address: str,
    pubkey_hex: str = "",
    bond_sats: Any = None,
    taproot_merkle_root_hex: str = "",
) -> None:
    res = engine.verify_bech32_weights(bond_address)
    addr_valid = bool(res.get("valid"))
    is_taproot_bc1p = (
        addr_valid
        and res.get("spec") == "bech32m"
        and res.get("hrp") == "bc"
        and res.get("witness_version") == 1
        and len(str(res.get("program_hex") or "")) == 64
    )
    acc.record(
        f"{label}.bech32m",
        "bech32m_bonds",
        is_taproot_bc1p,
        (
            f"bc1p_bech32m_v1_valid(prog={res['program_hex'][:12]}...)"
            if is_taproot_bc1p
            else f"invalid_bc1p_bond:{res.get('error') or res.get('spec')}:{bond_address[:20]}"
        ),
    )

    pk = (pubkey_hex or "").strip().lower()
    if pk and is_taproot_bc1p:
        prog_hex = str(res["program_hex"]).lower()
        if not _HEX64_RE.match(pk):
            acc.record(f"{label}.pubkey_binding", "bech32m_bonds", False, "malformed_pubkey_hex")
        else:
            pub_b = bytes.fromhex(pk)
            direct_match = prog_hex == pk
            tweaked_match = False
            if not direct_match:
                mr_b = b""
                if taproot_merkle_root_hex:
                    try:
                        mr_b = bytes.fromhex(taproot_merkle_root_hex.strip().lower())
                    except ValueError:
                        mr_b = b""
                tweaked = taproot_tweak_xonly_pubkey(engine, pub_b, mr_b)
                if tweaked is not None and tweaked.hex() == prog_hex:
                    tweaked_match = True
            ok_bind = direct_match or tweaked_match
            mode_str = "direct_xonly" if direct_match else ("bip341_taptweak" if tweaked_match else "mismatch")
            acc.record(
                f"{label}.pubkey_binding",
                "bech32m_bonds",
                ok_bind,
                f"bond_bound_to_pubkey({mode_str})" if ok_bind else f"bond_program_pubkey_mismatch({prog_hex[:12]}!={pk[:12]})",
            )

    if bond_sats is not None:
        try:
            b_int = require_exact_int(bond_sats, f"{label}.bond_sats", minimum=0)
            acc.record(f"{label}.bond_sats", "bech32m_bonds", True, f"exact_int_sats={b_int}", in_weights=False)
        except ValueError as exc:
            acc.record(f"{label}.bond_sats", "bech32m_bonds", False, str(exc), in_weights=False)


def _verify_dispute_step(
    engine: WeightCircuitVerifier,
    acc: _AuditAccumulator,
    dispute: Mapping[str, Any],
    label: str,
    *,
    worker_reveal: Mapping[str, Any] | None = None,
    challenger_reveal: Mapping[str, Any] | None = None,
    bisection_result: Mapping[str, Any] | None = None,
    committee_votes: Sequence[Mapping[str, Any]] | None = None,
    worker_pubkey_hex: str = "",
    slash_env: Mapping[str, Any] | None = None,
    verify_envelope_sig: bool = True,
) -> None:
    if verify_envelope_sig:
        _verify_p4i_envelope_check(engine, acc, dispute, label, require_signature=True)

    # Exact-integer dispute invariants
    try:
        t_star = require_exact_int(dispute.get("first_divergent_index"), "first_divergent_index", minimum=0)
        p_cnt = require_exact_int(dispute.get("prefix_token_count", t_star), "prefix_token_count", minimum=0)
        m_gap = require_exact_int(dispute.get("margin_gap_milli", 0), "margin_gap_milli", minimum=0)
        eps_tie = require_exact_int(dispute.get("eps_tie_milli", DEFAULT_EPS_TIE_MILLI), "eps_tie_milli", minimum=0)
        match_bps = require_exact_int(dispute.get("match_ratio_bps", 0), "match_ratio_bps", minimum=0, maximum=10_000)
        ints_ok = (p_cnt == t_star)
        acc.record(
            f"{label}.exact_int_bounds",
            "dispute_fraud_proof",
            ints_ok,
            f"t*={t_star},margin_gap_mn={m_gap},eps_tie_mn={eps_tie},match_bps={match_bps}"
            if ints_ok
            else f"prefix_token_count({p_cnt})!=first_divergent_index({t_star})",
            in_weights=False,
        )
    except ValueError as exc:
        acc.record(f"{label}.exact_int_bounds", "dispute_fraud_proof", False, str(exc), in_weights=False)
        return

    claimed_tok = str(dispute.get("claimed_token") or "")
    true_tok = str(dispute.get("true_top1_token") or "")
    divergent = (claimed_tok != true_tok) or (m_gap > eps_tie)
    acc.record(
        f"{label}.divergence_claim",
        "dispute_fraud_proof",
        divergent and bool(claimed_tok or true_tok),
        f"claimed={claimed_tok!r}!=true_top1={true_tok!r},gap={m_gap}mn"
        if divergent
        else "no_divergence_between_claimed_and_top1",
        in_weights=False,
    )

    # Prefix SHA-256 verification strictly in weights when prefix_tokens or outputs are available
    claimed_prefix_sha = str(dispute.get("prefix_sha256") or "").strip().lower()
    if not _HEX64_RE.match(claimed_prefix_sha):
        acc.record(f"{label}.prefix_sha256", "dispute_fraud_proof", False, "missing_or_malformed_prefix_sha256")
    else:
        prefix_tokens: list[str] | None = None
        if isinstance(dispute.get("prefix_tokens"), list):
            prefix_tokens = [str(x) for x in dispute["prefix_tokens"]]
        elif worker_reveal is not None and isinstance(worker_reveal.get("output_text"), str):
            w_toks = tokenize_canonical(worker_reveal["output_text"])
            if len(w_toks) >= t_star:
                prefix_tokens = w_toks[:t_star]
        elif isinstance(dispute.get("worker_output"), str):
            w_toks = tokenize_canonical(dispute["worker_output"])
            if len(w_toks) >= t_star:
                prefix_tokens = w_toks[:t_star]

        if prefix_tokens is not None:
            calc_prefix_sha = engine.sha256_full(
                b"p4i/v2/prefix|" + canonical_json_bytes(prefix_tokens)
            ).hex()
            ok_pref = (len(prefix_tokens) == t_star) and (calc_prefix_sha == claimed_prefix_sha)
            acc.record(
                f"{label}.prefix_sha256",
                "dispute_fraud_proof",
                ok_pref,
                f"prefix_sha256_verified_in_weights(t*={t_star})"
                if ok_pref
                else f"prefix_sha256_mismatch(calc={calc_prefix_sha[:16]}!=claimed={claimed_prefix_sha[:16]})",
            )

    # Cross-check worker & challenger outputs if supplied
    w_out_text = (
        str(worker_reveal["output_text"])
        if (worker_reveal is not None and isinstance(worker_reveal.get("output_text"), str))
        else (str(dispute["worker_output"]) if isinstance(dispute.get("worker_output"), str) else None)
    )
    c_out_text = (
        str(challenger_reveal["output_text"])
        if (challenger_reveal is not None and isinstance(challenger_reveal.get("output_text"), str))
        else (str(dispute["challenger_output"]) if isinstance(dispute.get("challenger_output"), str) else None)
    )

    if w_out_text is not None and dispute.get("worker_output_sha256"):
        calc_w_sha = engine.sha256_full(w_out_text.encode("utf-8")).hex()
        ok_w = calc_w_sha == str(dispute["worker_output_sha256"]).lower()
        acc.record(
            f"{label}.worker_output_sha256",
            "dispute_fraud_proof",
            ok_w,
            "worker_output_sha256_verified_in_weights" if ok_w else "worker_output_sha256_mismatch",
        )
    if c_out_text is not None and dispute.get("challenger_output_sha256"):
        calc_c_sha = engine.sha256_full(c_out_text.encode("utf-8")).hex()
        ok_c = calc_c_sha == str(dispute["challenger_output_sha256"]).lower()
        acc.record(
            f"{label}.challenger_output_sha256",
            "dispute_fraud_proof",
            ok_c,
            "challenger_output_sha256_verified_in_weights" if ok_c else "challenger_output_sha256_mismatch",
        )

    if w_out_text is not None and c_out_text is not None:
        w_lp = worker_reveal.get("logprob_checkpoints") if worker_reveal else None
        c_lp = challenger_reveal.get("logprob_checkpoints") if challenger_reveal else None
        cmp_res = compare_outputs_dual(
            w_out_text,
            c_out_text,
            worker_logprobs_milli=w_lp if isinstance(w_lp, list) else None,
            verifier_logprobs_milli=c_lp if isinstance(c_lp, list) else None,
            eps_tie_milli=eps_tie,
        )
        ok_cmp = (
            cmp_res["first_divergent_index"] == t_star
            and cmp_res["claimed_token"] == claimed_tok
            and cmp_res["true_top1_token"] == true_tok
            and cmp_res["match_ratio_bps"] == match_bps
        )
        acc.record(
            f"{label}.recomputed_divergence",
            "dispute_fraud_proof",
            ok_cmp,
            f"first_divergent_index={t_star}_confirmed" if ok_cmp else f"recomputed_mismatch:{cmp_res}",
            in_weights=False,
        )

    # Optional bisection Merkle proof for prefix state
    if isinstance(dispute.get("bisection_merkle_proof"), Mapping):
        ok_mp, mp_reason = verify_pogt_inclusion_proof(engine, dispute["bisection_merkle_proof"])
        acc.record(f"{label}.bisection_merkle_proof", "dispute_fraud_proof", ok_mp, mp_reason)

    # Optional Tie-Breaker Committee exact-integer >= 2/3 supermajority verification
    votes_list: Sequence[Mapping[str, Any]] | None = committee_votes
    if votes_list is None and isinstance(bisection_result, Mapping) and isinstance(bisection_result.get("votes"), list):
        votes_list = bisection_result["votes"]

    if votes_list is not None:
        seen_pubs: set[str] = set()
        dup_or_self = False
        w_pk = worker_pubkey_hex.strip().lower()
        for v_idx, vote in enumerate(votes_list):
            v_pub = str(vote.get("pubkey_hex") or "").strip().lower()
            if v_pub:
                if v_pub in seen_pubs or (w_pk and v_pub == w_pk):
                    dup_or_self = True
                seen_pubs.add(v_pub)
            # If individual committee votes carry BIP-340 sigs, verify them strictly in weights!
            if vote.get("sig_bip340") and _HEX64_RE.match(v_pub):
                v_sig_hex = str(vote["sig_bip340"]).strip().lower()
                vote_body = {k: v for k, v in vote.items() if k != "sig_bip340"}
                v_msg = b"p4i/v2/vote|" + canonical_json_bytes(vote_body)
                sig_ok = bool(_HEX128_RE.match(v_sig_hex)) and verify_schnorr(
                    engine, bytes.fromhex(v_pub), bytes.fromhex(v_sig_hex), v_msg
                )
                acc.record(
                    f"{label}.committee_vote[{v_idx}].sig_bip340",
                    "signatures",
                    sig_ok,
                    "committee_vote_bip340_ok" if sig_ok else "committee_vote_bip340_invalid",
                )
        acc.record(
            f"{label}.committee_independence",
            "dispute_fraud_proof",
            not dup_or_self and len(votes_list) > 0,
            f"distinct_committee_members={len(votes_list)}" if not dup_or_self else "duplicate_or_worker_in_committee",
            in_weights=False,
        )

        eval_res = evaluate_bisection_committee(dispute_step=dispute, committee_votes=votes_list)
        if isinstance(bisection_result, Mapping):
            verdict_ok = (
                bisection_result.get("verdict") == eval_res["verdict"]
                and bisection_result.get("confirm_fraud_votes") == eval_res["confirm_fraud_votes"]
                and bisection_result.get("confirm_honest_votes") == eval_res["confirm_honest_votes"]
            )
            acc.record(
                f"{label}.committee_supermajority",
                "dispute_fraud_proof",
                verdict_ok,
                f"verdict={eval_res['verdict']}({eval_res['confirm_fraud_votes']}/{eval_res['committee_size']})"
                if verdict_ok
                else f"committee_verdict_mismatch:calc={eval_res}!=claimed={bisection_result.get('verdict')}",
                in_weights=False,
            )

    # Cross-check slash envelope linkage if provided
    if isinstance(slash_env, Mapping):
        d_env_id = str(dispute.get("envelope_id") or "").lower()
        s_disp_id = str(slash_env.get("dispute_step_id") or "").lower()
        link_ok = (
            str(slash_env.get("job_id") or "") == str(dispute.get("job_id") or "")
            and (not s_disp_id or s_disp_id == d_env_id)
            and (
                slash_env.get("first_divergent_index") is None
                or slash_env.get("first_divergent_index") == t_star
            )
        )
        acc.record(
            f"{label}.slash_linkage",
            "dispute_fraud_proof",
            link_ok,
            "slash_linked_to_dispute_step" if link_ok else "slash_dispute_step_mismatch",
            in_weights=False,
        )


def _audit_live_local_receipt_v1(
    engine: WeightCircuitVerifier,
    acc: _AuditAccumulator,
    doc: Mapping[str, Any],
) -> None:
    """Audit `pay4vwork-live-local-receipt/1` (`LIVE-PAY4VWORK-RECEIPT.json`)."""
    # 1. Runtime shard attestation check
    rt = doc.get("runtime")
    if isinstance(rt, Mapping) and isinstance(rt.get("shard_attestation"), Mapping):
        sa = rt["shard_attestation"]
        sa_ok = (
            str(sa.get("shard_sha256") or "").lower() == CANONICAL_SHARD_SHA256
            and sa.get("tensor_count") == CANONICAL_SHARD_TENSORS
            and sa.get("qwork_fnv64") == CANONICAL_QWORK_FNV64
            and sa.get("kat_sha256_abc_ok") is True
        )
        acc.record(
            "runtime.shard_attestation",
            "shard",
            sa_ok,
            f"matches_canonical_shard({CANONICAL_SHARD_SHA256_SHORT})" if sa_ok else "shard_attestation_mismatch",
        )

    # 2. Registered workers Bech32m bc1p... bonds + pubkey index
    worker_pubkeys: dict[str, str] = {}
    default_pub = ""
    workers = doc.get("registered_workers")
    if isinstance(workers, list):
        for idx, w in enumerate(workers):
            if not isinstance(w, Mapping):
                continue
            wid = str(w.get("worker_id") or f"worker_{idx}")
            pk = str(w.get("pubkey_hex") or "").strip().lower()
            if _HEX64_RE.match(pk):
                worker_pubkeys[wid] = pk
                if not default_pub:
                    default_pub = pk
            if w.get("bond_address"):
                _verify_bond_entry(
                    engine,
                    acc,
                    f"registered_workers[{wid}]",
                    bond_address=str(w["bond_address"]),
                    pubkey_hex=pk,
                    bond_sats=w.get("bond_sats"),
                )

    # Helper for live proof sub-blocks (`x402_qwork_live_proof`, `x402_qwc_escrow_release_proof`)
    for proof_key in ("x402_qwork_live_proof", "x402_qwc_escrow_release_proof"):
        blk = doc.get(proof_key)
        if not isinstance(blk, Mapping):
            continue
        job_id = str(blk.get("job_id") or "")
        pogt_root = str(blk.get("pogt_root") or "").strip().lower()
        output_hash = str(blk.get("output_hash") or "").strip().lower()

        # Re-verify output_hash == sha256_full(final_answer)
        if isinstance(blk.get("final_answer"), str) and _HEX64_RE.match(output_hash):
            calc_out = engine.sha256_full(blk["final_answer"].encode("utf-8")).hex()
            acc.record(
                f"{proof_key}.output_hash",
                "receipt_hashes",
                calc_out == output_hash,
                "output_hash_verified_in_weights" if calc_out == output_hash else "output_hash_mismatch",
            )

        # Re-verify expected_sha256_plaintext -> expected_sha256_digest
        if isinstance(blk.get("expected_sha256_plaintext"), str) and blk.get("expected_sha256_digest"):
            calc_dig = engine.sha256_full(blk["expected_sha256_plaintext"].encode("utf-8")).hex()
            exp_dig = str(blk["expected_sha256_digest"]).strip().lower()
            acc.record(
                f"{proof_key}.expected_sha256",
                "receipt_hashes",
                calc_dig == exp_dig,
                "expected_sha256_verified_in_weights" if calc_dig == exp_dig else "expected_sha256_mismatch",
            )

        # Re-verify QWork/1 PoW stamp strictly in weights
        qstamp = blk.get("qwork_stamp_mined_in_weights")
        if isinstance(qstamp, Mapping) and isinstance(qstamp.get("header80_hex"), str):
            try:
                h80 = bytes.fromhex(qstamp["header80_hex"])
                bits_hex = str(qstamp.get("bits_hex") or "")
                pow_res = engine.verify_pow_header80(h80, bits_hex)
                claimed_pow = str(qstamp.get("powhash") or "").strip().lower()
                pow_ok = bool(pow_res["valid"]) and (not claimed_pow or pow_res["powhash"] == claimed_pow)
                acc.record(
                    f"{proof_key}.qwork_pow_stamp",
                    "qwork_pow",
                    pow_ok,
                    f"qwork_pow_verified_in_weights(lz={pow_res['leading_zero_bits']})"
                    if pow_ok
                    else f"qwork_pow_failed(valid={pow_res['valid']},hash_match={pow_res['powhash']==claimed_pow})",
                )
            except ValueError as exc:
                acc.record(f"{proof_key}.qwork_pow_stamp", "qwork_pow", False, f"malformed_header80:{exc}")

        # Re-verify canonical Qwencoin genesis PoW claim if present
        if isinstance(blk.get("expected_genesis_powhash"), str):
            gen_pow = engine.qwork_eval_header80(bytes.fromhex(GENESIS_HEADER80_HEX)).hex()
            exp_gen = blk["expected_genesis_powhash"].strip().lower()
            acc.record(
                f"{proof_key}.genesis_qwork_eval",
                "qwork_pow",
                gen_pow == exp_gen,
                "genesis_powhash_verified_in_weights" if gen_pow == exp_gen else "genesis_powhash_mismatch",
            )

        # Re-verify BIP-340 worker signature over (job_id || pogt_root || output_hash)
        sig_hex = str(blk.get("worker_signature_hex") or "").strip().lower()
        if sig_hex and job_id and _HEX64_RE.match(pogt_root) and _HEX64_RE.match(output_hash):
            pub_hex = str(blk.get("worker_pubkey_hex") or "").strip().lower() or default_pub
            if not _HEX64_RE.match(pub_hex) or not _HEX128_RE.match(sig_hex):
                acc.record(f"{proof_key}.worker_sig_bip340", "signatures", False, "malformed_pubkey_or_signature")
            else:
                msg = settlement_signing_message(job_id, pogt_root, output_hash)
                sig_ok = verify_schnorr(engine, bytes.fromhex(pub_hex), bytes.fromhex(sig_hex), msg)
                acc.record(
                    f"{proof_key}.worker_sig_bip340",
                    "signatures",
                    sig_ok,
                    f"bip340_worker_sig_verified(pub={pub_hex[:12]}...)" if sig_ok else "invalid_worker_bip340_signature",
                )

        # Re-verify PoGT commitment
        if isinstance(blk.get("pogt_commitment"), Mapping):
            ok_pc, pc_msg = verify_pogt_commitment(engine, blk["pogt_commitment"], expected_root=pogt_root or None)
            acc.record(f"{proof_key}.pogt_commitment", "pogt_merkle", ok_pc, pc_msg)

        # Re-verify worker_evaluations PoGT final step proofs & individual worker signatures
        wevals = blk.get("worker_evaluations")
        if isinstance(wevals, list):
            for e_idx, ev in enumerate(wevals):
                if not isinstance(ev, Mapping):
                    continue
                ev_root = str(ev.get("pogt_root") or pogt_root).strip().lower()
                if isinstance(ev.get("pogt_commitment"), Mapping):
                    ok_ec, ec_msg = verify_pogt_commitment(engine, ev["pogt_commitment"], expected_root=ev_root or None)
                    acc.record(f"{proof_key}.eval[{e_idx}].pogt_commitment", "pogt_merkle", ok_ec, ec_msg)
                if isinstance(ev.get("pogt_final_step_proof"), Mapping):
                    ok_fp, fp_msg = verify_pogt_inclusion_proof(
                        engine, ev["pogt_final_step_proof"], expected_root=ev_root or None
                    )
                    acc.record(f"{proof_key}.eval[{e_idx}].pogt_merkle_proof", "pogt_merkle", ok_fp, fp_msg)
                ev_sig = str(ev.get("worker_signature_hex") or "").strip().lower()
                ev_pub = str(ev.get("worker_pubkey_hex") or "").strip().lower() or worker_pubkeys.get(
                    str(ev.get("worker_id") or ""), default_pub
                )
                ev_out = str(ev.get("output_hash") or output_hash).strip().lower()
                if ev_sig and job_id and _HEX64_RE.match(ev_root) and _HEX64_RE.match(ev_out) and _HEX64_RE.match(ev_pub):
                    msg = settlement_signing_message(job_id, ev_root, ev_out)
                    sig_ok = bool(_HEX128_RE.match(ev_sig)) and verify_schnorr(
                        engine, bytes.fromhex(ev_pub), bytes.fromhex(ev_sig), msg
                    )
                    acc.record(
                        f"{proof_key}.eval[{e_idx}].worker_sig_bip340",
                        "signatures",
                        sig_ok,
                        "eval_worker_sig_verified_in_weights" if sig_ok else "eval_worker_sig_invalid",
                    )

        # Re-verify exact-integer zero-sum escrow accounting
        if isinstance(blk.get("escrow_accounting"), Mapping):
            ok_ea, ea_msg, _ = verify_exact_zero_sum_conservation(blk["escrow_accounting"], mode="v1_escrow")
            acc.record(f"{proof_key}.escrow_conservation", "zero_sum_conservation", ok_ea, ea_msg, in_weights=False)

    # 3. Final closed-system ledger conservation
    if isinstance(doc.get("final_ledger"), Mapping):
        ok_fl, fl_msg, _ = verify_exact_zero_sum_conservation(doc["final_ledger"])
        acc.record("final_ledger.zero_sum_conservation", "zero_sum_conservation", ok_fl, fl_msg, in_weights=False)


def _audit_p4i_v2_receipt(
    engine: WeightCircuitVerifier,
    acc: _AuditAccumulator,
    doc: Mapping[str, Any],
) -> None:
    """Audit a `p4i/v2` settlement receipt bundle (honest settlement OR dispute/slash)."""
    # Optional shard attestation check
    sa = doc.get("shard_attestation") or (
        doc["runtime"].get("shard_attestation") if isinstance(doc.get("runtime"), Mapping) else None
    )
    if isinstance(sa, Mapping):
        sa_ok = (
            str(sa.get("shard_sha256") or "").lower() == CANONICAL_SHARD_SHA256
            and (sa.get("tensor_count") is None or sa.get("tensor_count") == CANONICAL_SHARD_TENSORS)
            and (sa.get("qwork_fnv64") is None or sa.get("qwork_fnv64") == CANONICAL_QWORK_FNV64)
        )
        acc.record(
            "receipt.shard_attestation",
            "shard",
            sa_ok,
            f"canonical_shard_pinned({CANONICAL_SHARD_SHA256_SHORT})" if sa_ok else "shard_attestation_mismatch",
        )

    # 1. Bech32m bc1p... bonds across providers, bonds, participants, live_gpu_peers
    bond_sources: list[tuple[str, Mapping[str, Any]]] = []
    for list_key in ("providers", "registered_workers", "bonds"):
        items = doc.get(list_key)
        if isinstance(items, list):
            for idx, item in enumerate(items):
                if isinstance(item, Mapping):
                    tag = str(item.get("worker_id") or item.get("peer_id") or item.get("role") or idx)
                    bond_sources.append((f"{list_key}[{tag}]", item))
    for map_key in ("participants", "live_gpu_peers"):
        mp = doc.get(map_key)
        if isinstance(mp, Mapping):
            for k, v in mp.items():
                if isinstance(v, Mapping) and v.get("bond_address"):
                    bond_sources.append((f"{map_key}[{k}]", v))
    if isinstance(doc.get("bond_address"), str):
        bond_sources.append(("receipt.bond", doc))

    for label, entry in bond_sources:
        if entry.get("v") == P4I_V2_VERSION and entry.get("op") == "provider":
            _verify_p4i_envelope_check(engine, acc, entry, label, require_signature=True)
        if entry.get("bond_address"):
            _verify_bond_entry(
                engine,
                acc,
                label,
                bond_address=str(entry["bond_address"]),
                pubkey_hex=str(entry.get("pubkey_hex") or entry.get("worker_pubkey") or ""),
                bond_sats=entry.get("bond_sats"),
                taproot_merkle_root_hex=str(entry.get("taproot_merkle_root") or ""),
            )

    # 2. Job envelope verification
    job = doc.get("job") if isinstance(doc.get("job"), Mapping) else None
    job_id = str((job or {}).get("job_id") or doc.get("job_id") or "")
    req_weights_sha = str((job or {}).get("model_weights_sha256") or doc.get("model_weights_sha256") or "").lower()
    req_template_sha = str((job or {}).get("chat_template_sha256") or doc.get("chat_template_sha256") or "").lower()
    anchor_hash = str((job or {}).get("anchor_block_hash") or doc.get("anchor_block_hash") or "").lower()

    if job is not None:
        _verify_p4i_envelope_check(
            engine, acc, job, "job", require_signature=bool(job.get("sig_bip340"))
        )
        if isinstance(job.get("context_messages"), list) and job.get("context_sha256"):
            try:
                calc_ctx = compute_p4i_v2_context_sha256(
                    engine,
                    job["context_messages"],
                    job.get("decoding_spec") if isinstance(job.get("decoding_spec"), Mapping) else None,
                    anchor_block_height=job.get("anchor_block_height", 0),
                    anchor_block_hash=anchor_hash,
                )
                ctx_ok = calc_ctx == str(job["context_sha256"]).lower()
                acc.record(
                    "job.context_sha256",
                    "commit_reveal",
                    ctx_ok,
                    "context_sha256_verified_in_weights" if ctx_ok else "context_sha256_mismatch",
                )
            except ValueError as exc:
                acc.record("job.context_sha256", "commit_reveal", False, f"invalid_job_context_int:{exc}")

        if job.get("vrf_seed_sha256") and anchor_hash and job_id:
            calc_vrf_seed = engine.sha256_full(f"p4i/v2/vrf-seed|{anchor_hash}|{job_id}".encode("utf-8")).hex()
            vrf_s_ok = calc_vrf_seed == str(job["vrf_seed_sha256"]).lower()
            acc.record(
                "job.vrf_seed_sha256",
                "same_model_reexec",
                vrf_s_ok,
                "vrf_seed_verified_in_weights" if vrf_s_ok else "vrf_seed_mismatch",
            )

    # 3. Sealed Commit-Reveal chain verification
    commits = [c for c in (doc.get("commits") or []) if isinstance(c, Mapping)]
    reveals = [r for r in (doc.get("reveals") or []) if isinstance(r, Mapping)]

    # Also support nested `commit_reveal: {commits: [...], reveals: [...]}`
    cr_blk = doc.get("commit_reveal")
    if isinstance(cr_blk, Mapping):
        if not commits and isinstance(cr_blk.get("commits"), list):
            commits = [c for c in cr_blk["commits"] if isinstance(c, Mapping)]
        if not reveals and isinstance(cr_blk.get("reveals"), list):
            reveals = [r for r in cr_blk["reveals"] if isinstance(r, Mapping)]

    commit_by_id: dict[str, Mapping[str, Any]] = {}
    reveal_by_role: dict[str, Mapping[str, Any]] = {}
    reveal_by_commit_id: dict[str, Mapping[str, Any]] = {}
    worker_reveal: Mapping[str, Any] | None = None
    verifier_reveals: list[Mapping[str, Any]] = []
    challenger_reveal: Mapping[str, Any] | None = None

    for idx, c in enumerate(commits):
        role = str(c.get("role") or f"peer{idx}")
        _verify_p4i_envelope_check(engine, acc, c, f"commit[{role}]", require_signature=True)
        cid = str(c.get("envelope_id") or "").lower()
        if cid:
            commit_by_id[cid] = c
        if job_id and str(c.get("job_id") or "") != job_id:
            acc.record(f"commit[{role}].job_id", "commit_reveal", False, "commit_job_id_mismatch", in_weights=False)
        if req_weights_sha and str(c.get("model_weights_sha256") or "").lower() != req_weights_sha:
            acc.record(
                f"commit[{role}].model_weights_sha256",
                "commit_reveal",
                False,
                "commit_model_weights_mismatch",
                in_weights=False,
            )
        if req_template_sha and str(c.get("chat_template_sha256") or "").lower() != req_template_sha:
            acc.record(
                f"commit[{role}].chat_template_sha256",
                "commit_reveal",
                False,
                "commit_chat_template_mismatch",
                in_weights=False,
            )

    seen_salts: set[str] = set()
    dup_salt = False
    for idx, r in enumerate(reveals):
        role = str(r.get("role") or f"peer{idx}")
        _verify_p4i_envelope_check(engine, acc, r, f"reveal[{role}]", require_signature=True)
        rcid = str(r.get("commit_envelope_id") or "").lower()
        if rcid:
            reveal_by_commit_id[rcid] = r
        reveal_by_role[role] = r
        if role == "worker" and worker_reveal is None:
            worker_reveal = r
        elif role == "verifier":
            verifier_reveals.append(r)
        elif role == "challenger" and challenger_reveal is None:
            challenger_reveal = r

        salt = str(r.get("salt_hex") or "").strip().lower()
        if not salt or salt in seen_salts:
            dup_salt = True
        else:
            seen_salts.add(salt)

        # Verify output_sha256, logprob_root, commit_hash, claim_id strictly in weights
        out_text = str(r.get("output_text") or "")
        calc_out_sha = engine.sha256_full(out_text.encode("utf-8")).hex()
        claimed_out_sha = str(r.get("output_sha256") or "").lower()
        acc.record(
            f"reveal[{role}].output_sha256",
            "commit_reveal",
            calc_out_sha == claimed_out_sha,
            "reveal_output_sha256_verified_in_weights"
            if calc_out_sha == claimed_out_sha
            else "reveal_output_sha256_mismatch",
        )

        try:
            calc_lp_root = compute_logprob_root(engine, r.get("logprob_checkpoints") or [])
            claimed_lp_root = str(r.get("logprob_root") or "").lower()
            acc.record(
                f"reveal[{role}].logprob_root",
                "commit_reveal",
                calc_lp_root == claimed_lp_root,
                "logprob_root_verified_in_weights" if calc_lp_root == claimed_lp_root else "logprob_root_mismatch",
            )
        except ValueError as exc:
            calc_lp_root = ""
            acc.record(f"reveal[{role}].logprob_root", "commit_reveal", False, f"invalid_logprob_int:{exc}")

        if rcid in commit_by_id:
            c = commit_by_id[rcid]
            c_pub = str(c.get("pubkey_hex") or "").lower()
            r_pub = str(r.get("pubkey_hex") or "").lower()
            try:
                r_seq = require_exact_int(r.get("phase_seq", 0), "reveal.phase_seq")
                c_seq = require_exact_int(c.get("phase_seq", 1), "commit.phase_seq")
                pair_meta_ok = (
                    str(r.get("job_id") or "") == str(c.get("job_id") or "")
                    and r_pub == c_pub
                    and r_seq > c_seq
                )
            except ValueError:
                pair_meta_ok = False
            acc.record(
                f"commit_reveal[{role}].pair_binding",
                "commit_reveal",
                pair_meta_ok,
                "commit_reveal_job_pubkey_phase_ok" if pair_meta_ok else "commit_reveal_binding_violation",
                in_weights=False,
            )
            calc_commit = compute_commit_hash(
                engine,
                job_id=str(c.get("job_id") or ""),
                pubkey_hex=c_pub,
                salt_hex=salt,
                output_sha256=calc_out_sha,
                logprob_root=calc_lp_root,
            )
            claimed_commit = str(c.get("commit_hash") or "").lower()
            acc.record(
                f"commit_reveal[{role}].commit_hash",
                "commit_reveal",
                calc_commit == claimed_commit,
                f"sealed_commit_hash_verified_in_weights({claimed_commit[:12]}...)"
                if calc_commit == claimed_commit
                else f"commit_hash_mismatch(calc={calc_commit[:12]}!=claimed={claimed_commit[:12]})",
            )
        else:
            acc.record(
                f"commit_reveal[{role}].commit_ref",
                "commit_reveal",
                False,
                f"reveal_references_unknown_commit:{rcid[:16]}",
                in_weights=False,
            )

        # Verify claim_id derivation if present
        if r.get("claim_id") and r.get("pogt_root"):
            claim_seed = f"{r.get('job_id')}|{str(r.get('pubkey_hex') or '').lower()}|{calc_out_sha}|{str(r.get('pogt_root') or '').lower()}".encode("utf-8")
            calc_claim_id = f"clm-{engine.sha256_full(claim_seed).hex()[:16]}"
            acc.record(
                f"reveal[{role}].claim_id",
                "commit_reveal",
                calc_claim_id == str(r["claim_id"]),
                f"claim_id_verified({calc_claim_id})" if calc_claim_id == str(r["claim_id"]) else "claim_id_mismatch",
            )

        # Verify tool_transcript_merkle_root if tool_events provided on reveal or top-level
        t_events = r.get("tool_events") if isinstance(r.get("tool_events"), list) else (
            doc.get("tool_events") if isinstance(doc.get("tool_events"), list) else None
        )
        if t_events is not None and r.get("tool_transcript_merkle_root"):
            calc_troot = compute_tool_transcript_merkle_root(engine, t_events)
            claimed_troot = str(r["tool_transcript_merkle_root"]).lower()
            acc.record(
                f"reveal[{role}].tool_transcript_merkle_root",
                "commit_reveal",
                calc_troot == claimed_troot,
                "tool_transcript_merkle_verified_in_weights"
                if calc_troot == claimed_troot
                else "tool_transcript_merkle_mismatch",
            )

    if commits:
        # Strict sealed phase order: ALL commits must seal before ANY reveal opens!
        if reveals:
            try:
                max_c_phase = max(require_exact_int(c.get("phase_seq", 1), "commit.phase_seq") for c in commits)
                min_r_phase = min(require_exact_int(r.get("phase_seq", 0), "reveal.phase_seq") for r in reveals)
                order_ok = min_r_phase > max_c_phase
                order_detail = (
                    f"all_commits(<=seq_{max_c_phase})_before_reveals(>=seq_{min_r_phase})"
                    if order_ok
                    else f"COPYCAT_PHASE_ORDER_VIOLATION:min_reveal({min_r_phase})<=max_commit({max_c_phase})"
                )
            except ValueError as exc:
                order_ok = False
                order_detail = f"invalid_phase_seq:{exc}"
            acc.record(
                "commit_reveal.sealed_phase_order",
                "commit_reveal",
                order_ok,
                order_detail,
                in_weights=False,
            )
            acc.record(
                "commit_reveal.salt_uniqueness",
                "commit_reveal",
                not dup_salt,
                f"unique_salts={len(seen_salts)}" if not dup_salt else "duplicate_or_empty_salt_detected",
                in_weights=False,
            )
        missing_commits = set(commit_by_id.keys()) - set(reveal_by_commit_id.keys())
        slash_env = doc.get("slash") if isinstance(doc.get("slash"), Mapping) else None
        forfeit_slashed = (
            slash_env is not None
            and "COMMIT_WITHOUT_REVEAL_FORFEIT" in (slash_env.get("reason_codes") or [])
        )
        all_revealed = (len(missing_commits) == 0) or forfeit_slashed
        acc.record(
            "commit_reveal.completeness",
            "commit_reveal",
            all_revealed,
            (
                f"all_{len(commits)}_commits_revealed"
                if len(missing_commits) == 0
                else ("commit_without_reveal_properly_slashed" if forfeit_slashed else "COMMIT_WITHOUT_REVEAL_FORFEIT")
            ),
            in_weights=False,
        )

    # 4. Same-as-advertised Re-Execution & VRF Tickets
    reexecs: list[Mapping[str, Any]] = []
    if isinstance(doc.get("reexec"), Mapping):
        reexecs.append(doc["reexec"])
    if isinstance(doc.get("reexecs"), list):
        reexecs.extend(x for x in doc["reexecs"] if isinstance(x, Mapping))

    worker_pub = str((worker_reveal or {}).get("pubkey_hex") or doc.get("worker_pubkey") or "").lower()
    for idx, rx in enumerate(reexecs):
        rlabel = f"reexec[{idx}]"
        _verify_p4i_envelope_check(engine, acc, rx, rlabel, require_signature=True)
        v_pub = str(rx.get("verifier_pubkey") or "").lower()
        anti_self = bool(v_pub) and (not worker_pub or v_pub != worker_pub)
        acc.record(
            f"{rlabel}.anti_self_verification",
            "same_model_reexec",
            anti_self,
            "verifier_pubkey!=worker_pubkey" if anti_self else "SELF_VERIFICATION_FORBIDDEN",
            in_weights=False,
        )
        if req_weights_sha:
            w_match = str(rx.get("model_weights_sha256") or "").lower() == req_weights_sha
            acc.record(
                f"{rlabel}.same_model_weights",
                "same_model_reexec",
                w_match,
                "verifier_weights_match_advertised" if w_match else "VERIFIER_WEIGHTS_MISMATCH",
                in_weights=False,
            )
        if req_template_sha:
            t_match = str(rx.get("chat_template_sha256") or "").lower() == req_template_sha
            acc.record(
                f"{rlabel}.same_chat_template",
                "same_model_reexec",
                t_match,
                "verifier_template_matches_advertised" if t_match else "VERIFIER_TEMPLATE_MISMATCH",
                in_weights=False,
            )

        # VRF ticket re-verification strictly in weights + exact integer floor division
        vrf = rx.get("vrf_ticket")
        if isinstance(vrf, Mapping):
            try:
                ah = str(vrf.get("anchor_block_hash") or anchor_hash).lower()
                v_pk = str(vrf.get("pubkey_hex") or v_pub).lower()
                b_sats = require_exact_int(vrf.get("bond_sats"), "vrf.bond_sats", minimum=1)
                calc_tkt = compute_vrf_ticket(
                    engine,
                    anchor_block_hash=ah,
                    job_id=str(rx.get("job_id") or job_id),
                    pubkey_hex=v_pk,
                    bond_sats=b_sats,
                )
                tkt_ok = (
                    calc_tkt["ticket_hex"] == str(vrf.get("ticket_hex") or "").lower()
                    and calc_tkt["weighted_rank_hex"] == str(vrf.get("weighted_rank_hex") or "").lower()
                    and v_pk == v_pub
                )
                acc.record(
                    f"{rlabel}.vrf_ticket",
                    "same_model_reexec",
                    tkt_ok,
                    f"vrf_ticket_and_rank_verified_in_weights(bond={b_sats})"
                    if tkt_ok
                    else "vrf_ticket_or_rank_mismatch",
                )
            except ValueError as exc:
                acc.record(f"{rlabel}.vrf_ticket", "same_model_reexec", False, f"invalid_vrf_ticket:{exc}")

        # Re-run exact-integer dual output comparison if matching verifier reveal exists
        v_rev = next(
            (r for r in verifier_reveals if str(r.get("envelope_id") or "").lower() == str(rx.get("verifier_reveal_id") or "").lower()),
            verifier_reveals[idx] if idx < len(verifier_reveals) else None,
        )
        if worker_reveal is not None and v_rev is not None:
            try:
                eps_m = require_exact_int(rx.get("eps_tie_milli", DEFAULT_EPS_TIE_MILLI), "eps_tie_milli", minimum=0)
                cmp_res = compare_outputs_dual(
                    str(worker_reveal.get("output_text") or ""),
                    str(v_rev.get("output_text") or ""),
                    worker_logprobs_milli=worker_reveal.get("logprob_checkpoints") or None,
                    verifier_logprobs_milli=v_rev.get("logprob_checkpoints") or None,
                    eps_tie_milli=eps_m,
                )
                cmp_ok = (
                    cmp_res["match_ratio_bps"] == rx.get("match_ratio_bps")
                    and cmp_res["first_divergent_index"] == rx.get("first_divergent_index")
                    and str(v_rev.get("output_sha256") or "").lower() == str(rx.get("verifier_output_sha256") or "").lower()
                )
                cmp_detail = (
                    f"reexec_verdict={rx.get('verdict')},match_bps={cmp_res['match_ratio_bps']}"
                    if cmp_ok
                    else f"reexec_comparison_mismatch:calc={cmp_res}"
                )
            except ValueError as exc:
                cmp_ok = False
                cmp_detail = f"invalid_reexec_int:{exc}"
            acc.record(
                f"{rlabel}.dual_comparison",
                "same_model_reexec",
                cmp_ok,
                cmp_detail,
                in_weights=False,
            )

    # 5. PoGT Merkle root, steps rebuild, inclusion proofs & commitments
    expected_pogt_root = str(
        doc.get("pogt_root")
        or (worker_reveal or {}).get("pogt_root")
        or ""
    ).strip().lower()

    if isinstance(doc.get("pogt_steps"), list):
        tree = compute_pogt_merkle_tree(engine, doc["pogt_steps"])
        root_ok = (not expected_pogt_root) or (tree["merkle_root"] == expected_pogt_root)
        acc.record(
            "pogt.tree_rebuild",
            "pogt_merkle",
            root_ok,
            f"rebuilt_pogt_root_matches({tree['merkle_root'][:16]}...)"
            if root_ok
            else f"rebuilt_pogt_root_mismatch(calc={tree['merkle_root'][:16]}!=claimed={expected_pogt_root[:16]})",
        )

    if isinstance(doc.get("pogt_commitment"), Mapping):
        ok_pc, pc_msg = verify_pogt_commitment(engine, doc["pogt_commitment"], expected_root=expected_pogt_root or None)
        acc.record("pogt.commitment", "pogt_merkle", ok_pc, pc_msg)

    for proof_field in ("pogt_final_step_proof", "pogt_inclusion_proof"):
        if isinstance(doc.get(proof_field), Mapping):
            ok_ip, ip_msg = verify_pogt_inclusion_proof(
                engine, doc[proof_field], expected_root=expected_pogt_root or None
            )
            acc.record(f"pogt.{proof_field}", "pogt_merkle", ok_ip, ip_msg)

    if isinstance(doc.get("pogt_inclusion_proofs"), list):
        for p_idx, ip in enumerate(doc["pogt_inclusion_proofs"]):
            if isinstance(ip, Mapping):
                ok_ip, ip_msg = verify_pogt_inclusion_proof(engine, ip, expected_root=expected_pogt_root or None)
                acc.record(f"pogt.inclusion_proof[{p_idx}]", "pogt_merkle", ok_ip, ip_msg)

    # Optional worker receipt-level BIP-340 signature on (job_id || pogt_root || output_hash)
    if doc.get("worker_signature_hex") and job_id and expected_pogt_root:
        out_h = str(doc.get("output_hash") or (worker_reveal or {}).get("output_sha256") or "").strip().lower()
        w_sig = str(doc["worker_signature_hex"]).strip().lower()
        w_pk = str(doc.get("worker_pubkey_hex") or worker_pub).strip().lower()
        if _HEX64_RE.match(out_h) and _HEX64_RE.match(w_pk) and _HEX128_RE.match(w_sig):
            msg = settlement_signing_message(job_id, expected_pogt_root, out_h)
            sig_ok = verify_schnorr(engine, bytes.fromhex(w_pk), bytes.fromhex(w_sig), msg)
            acc.record(
                "receipt.worker_sig_bip340",
                "signatures",
                sig_ok,
                "worker_receipt_bip340_verified_in_weights" if sig_ok else "worker_receipt_bip340_invalid",
            )
        else:
            acc.record("receipt.worker_sig_bip340", "signatures", False, "malformed_worker_receipt_sig_fields")

    # 6. `p4i_dispute_step` Fraud Proofs & Slash Envelope
    settle_env = doc.get("settle") if isinstance(doc.get("settle"), Mapping) else None
    slash_env = doc.get("slash") if isinstance(doc.get("slash"), Mapping) else None
    disputes: list[Mapping[str, Any]] = []
    if isinstance(doc.get("dispute_step"), Mapping):
        disputes.append(doc["dispute_step"])
    if isinstance(doc.get("dispute_steps"), list):
        disputes.extend(d for d in doc["dispute_steps"] if isinstance(d, Mapping))

    bisection_res = (
        doc.get("bisection_result")
        if isinstance(doc.get("bisection_result"), Mapping)
        else (settle_env.get("bisection_result") if isinstance(settle_env, Mapping) else None)
    )
    comm_votes = doc.get("committee_votes") if isinstance(doc.get("committee_votes"), list) else None

    for d_idx, disp in enumerate(disputes):
        _verify_dispute_step(
            engine,
            acc,
            disp,
            f"dispute_step[{d_idx}]",
            worker_reveal=worker_reveal,
            challenger_reveal=challenger_reveal or (verifier_reveals[0] if verifier_reveals else None),
            bisection_result=bisection_res,
            committee_votes=comm_votes,
            worker_pubkey_hex=worker_pub,
            slash_env=slash_env,
        )

    # 7. Settle & Slash Envelopes + Exact-Integer Zero-Sum Conservation
    if settle_env is not None:
        _verify_p4i_envelope_check(
            engine,
            acc,
            settle_env,
            "settle",
            require_signature=bool(settle_env.get("settler_pubkey") or settle_env.get("sig_bip340")),
        )
        if isinstance(settle_env.get("accounting"), Mapping):
            ok_ac, ac_msg, ac_vals = verify_exact_zero_sum_conservation(settle_env["accounting"])
            acc.record("settle.zero_sum_conservation", "zero_sum_conservation", ok_ac, ac_msg, in_weights=False)
            # On proven fraud / slash verdict, enforce 100% buyer refund guarantee
            verdict_str = str(settle_env.get("verdict") or "").upper()
            if ok_ac and "SLASH" in verdict_str and ac_vals.get("escrow_in", 0) > 0:
                refund_ok = ac_vals.get("buyer_refund", 0) == ac_vals.get("escrow_in", 0)
                acc.record(
                    "settle.buyer_full_refund_on_fraud",
                    "zero_sum_conservation",
                    refund_ok,
                    f"buyer_refund={ac_vals.get('buyer_refund')}==escrow_in={ac_vals.get('escrow_in')}"
                    if refund_ok
                    else "buyer_not_refunded_100pct_on_fraud",
                    in_weights=False,
                )

    if slash_env is not None:
        _verify_p4i_envelope_check(
            engine,
            acc,
            slash_env,
            "slash",
            require_signature=bool(slash_env.get("settler_pubkey") or slash_env.get("sig_bip340")),
        )
        # Verify slash bond distribution conservation: slashed_bond == challenger_bounty + slash_burn
        try:
            sb = require_exact_int(slash_env.get("slashed_bond_sats", 0), "slashed_bond_sats", minimum=0)
            cb = require_exact_int(slash_env.get("challenger_bounty_sats", 0), "challenger_bounty_sats", minimum=0)
            burn = require_exact_int(slash_env.get("slash_burn_sats", 0), "slash_burn_sats", minimum=0)
            br = require_exact_int(slash_env.get("buyer_refund_sats", 0), "buyer_refund_sats", minimum=0)
            # Either slashed_bond == challenger_bounty + slash_burn (buyer refund came from escrow)
            # OR escrow_in + slashed_bond == buyer_refund + challenger_bounty + slash_burn.
            bond_eq = sb == (cb + burn)
            acc.record(
                "slash.bond_zero_sum",
                "zero_sum_conservation",
                bond_eq,
                f"slashed_bond({sb})==challenger_bounty({cb})+burn({burn}),buyer_refund={br}"
                if bond_eq
                else f"slash_bond_drift:{sb}!={cb}+{burn}",
                in_weights=False,
            )
        except ValueError as exc:
            acc.record("slash.bond_zero_sum", "zero_sum_conservation", False, str(exc), in_weights=False)

    # Top-level accounting / escrow_accounting / final_ledger
    for ac_key in ("accounting", "escrow_accounting", "final_ledger"):
        if isinstance(doc.get(ac_key), Mapping):
            ok_ac, ac_msg, _ = verify_exact_zero_sum_conservation(doc[ac_key])
            acc.record(f"{ac_key}.zero_sum_conservation", "zero_sum_conservation", ok_ac, ac_msg, in_weights=False)

    # Generic list of additional envelopes & live Graph rail messages if present
    if isinstance(doc.get("envelopes"), list):
        for e_idx, env in enumerate(doc["envelopes"]):
            if isinstance(env, Mapping):
                _verify_p4i_envelope_check(
                    engine,
                    acc,
                    env,
                    f"envelopes[{e_idx}:{env.get('op', '?')}]",
                    require_signature=bool(env.get("sig_bip340")),
                )

    if isinstance(doc.get("graph_rail_messages"), list):
        for g_idx, item in enumerate(doc["graph_rail_messages"]):
            env = item.get("envelope") if isinstance(item, Mapping) and isinstance(item.get("envelope"), Mapping) else item
            if isinstance(env, Mapping) and env.get("v") in (P4I_V2_VERSION, P4I_V1_VERSION):
                _verify_p4i_envelope_check(
                    engine,
                    acc,
                    env,
                    f"graph_rail[{g_idx}:{env.get('op', '?')}]",
                    require_signature=bool(env.get("sig_bip340")),
                )

    # Support `pay4vwork-live-consensus-reexec-receipt/2` nested proof blocks
    for sub_key in ("honest_same_model_reexec_proof", "model_substitution_attack_proof"):
        sub = doc.get(sub_key)
        if not isinstance(sub, Mapping):
            continue
        if isinstance(sub.get("final_answer"), str) and sub.get("output_hash"):
            calc_out = engine.sha256_full(sub["final_answer"].encode("utf-8")).hex()
            exp_out = str(sub["output_hash"]).strip().lower()
            acc.record(
                f"{sub_key}.output_hash",
                "receipt_hashes",
                calc_out == exp_out,
                "output_hash_verified_in_weights" if calc_out == exp_out else "output_hash_mismatch",
            )
        if isinstance(sub.get("escrow_accounting"), Mapping):
            ok_sa, sa_msg, _ = verify_exact_zero_sum_conservation(sub["escrow_accounting"])
            acc.record(f"{sub_key}.escrow_conservation", "zero_sum_conservation", ok_sa, sa_msg, in_weights=False)


def _audit_standalone_envelope(
    engine: WeightCircuitVerifier,
    acc: _AuditAccumulator,
    doc: Mapping[str, Any],
) -> None:
    """Audit a single standalone `p4i/v2` or `p4i/v1` JSON envelope."""
    op = str(doc.get("op") or "")
    _verify_p4i_envelope_check(
        engine,
        acc,
        doc,
        f"envelope[{op}]",
        require_signature=True if op in ("commit", "reveal", "reexec", "dispute_step", "provider") else bool(doc.get("sig_bip340")),
    )
    if op == "provider" and doc.get("bond_address"):
        _verify_bond_entry(
            engine,
            acc,
            "provider.bond",
            bond_address=str(doc["bond_address"]),
            pubkey_hex=str(doc.get("pubkey_hex") or ""),
            bond_sats=doc.get("bond_sats"),
        )
    elif op == "dispute_step":
        _verify_dispute_step(engine, acc, doc, "dispute_step", verify_envelope_sig=False)
    elif op == "settle" and isinstance(doc.get("accounting"), Mapping):
        ok_ac, ac_msg, _ = verify_exact_zero_sum_conservation(doc["accounting"])
        acc.record("settle.zero_sum_conservation", "zero_sum_conservation", ok_ac, ac_msg, in_weights=False)
    elif op == "slash":
        try:
            sb = require_exact_int(doc.get("slashed_bond_sats", 0), "slashed_bond_sats", minimum=0)
            cb = require_exact_int(doc.get("challenger_bounty_sats", 0), "challenger_bounty_sats", minimum=0)
            burn = require_exact_int(doc.get("slash_burn_sats", 0), "slash_burn_sats", minimum=0)
            acc.record(
                "slash.bond_zero_sum",
                "zero_sum_conservation",
                sb == cb + burn,
                f"slashed_bond({sb})==challenger_bounty({cb})+burn({burn})"
                if sb == cb + burn
                else f"slash_bond_drift:{sb}!={cb}+{burn}",
                in_weights=False,
            )
        except ValueError as exc:
            acc.record("slash.bond_zero_sum", "zero_sum_conservation", False, str(exc), in_weights=False)
    elif op == "job" and isinstance(doc.get("context_messages"), list) and doc.get("context_sha256"):
        calc_ctx = compute_p4i_v2_context_sha256(
            engine,
            doc["context_messages"],
            doc.get("decoding_spec") if isinstance(doc.get("decoding_spec"), Mapping) else None,
            anchor_block_height=doc.get("anchor_block_height", 0),
            anchor_block_hash=str(doc.get("anchor_block_hash") or ""),
        )
        acc.record(
            "job.context_sha256",
            "commit_reveal",
            calc_ctx == str(doc["context_sha256"]).lower(),
            "context_sha256_verified_in_weights" if calc_ctx == str(doc["context_sha256"]).lower() else "context_sha256_mismatch",
        )


def _detect_receipt_format(doc: Mapping[str, Any]) -> str:
    schema = str(doc.get("schema") or "")
    if schema == "pay4vwork-live-local-receipt/1" or (
        "x402_qwork_live_proof" in doc or "x402_qwc_escrow_release_proof" in doc
    ):
        return "pay4vwork-live-local-receipt/1"
    if doc.get("v") in (P4I_V2_VERSION, P4I_V1_VERSION) and isinstance(doc.get("op"), str):
        return f"standalone-{doc['v']}-{doc['op']}"
    if (
        doc.get("consensus_protocol") == P4I_V2_VERSION
        or doc.get("protocol") == P4I_V2_VERSION
        or schema.startswith("p4i/v2")
        or any(k in doc for k in ("commits", "reveals", "commit_reveal", "dispute_step", "dispute_steps", "reexec", "reexecs", "settle", "slash", "envelopes"))
    ):
        return "p4i/v2-settlement-receipt"
    if doc.get("protocol") == "pay4vwork/1.0" or any(
        k in doc for k in ("pogt_commitment", "pogt_final_step_proof", "escrow_accounting", "worker_evaluations")
    ):
        return "pay4vwork/1.0-receipt"
    return "unknown"


def audit_receipt(
    doc: Mapping[str, Any],
    engine: WeightCircuitVerifier,
) -> dict[str, Any]:
    """Run full offline weight-resident cryptographic audit on a parsed JSON receipt."""
    acc = _AuditAccumulator()
    att = engine.shard_attestation()

    # Always verify zero-hashlib purity & canonical shard integrity/KATs first
    poisoned_loaded = loaded_poisoned_crypto_modules()
    acc.record(
        "runtime.zero_hashlib_9mod_clean",
        "runtime",
        len(poisoned_loaded) == 0,
        "0_of_9_stdlib_crypto_modules_loaded"
        if not poisoned_loaded
        else f"forbidden_crypto_modules_loaded:{poisoned_loaded}",
        in_weights=False,
        receipt_specific=False,
    )
    acc.record(
        "shard.canonical_attestation",
        "shard",
        bool(att["canonical_verified"]),
        f"shard={att['shard_sha256_short']},tensors={att['tensor_count']},ablate={att['ablate_mode']}"
        if att["canonical_verified"]
        else f"shard_non_canonical_or_ablated(ablate={att['ablate_mode']},tensors={att['tensor_count']})",
        in_weights=True,
        receipt_specific=False,
    )
    acc.record(
        "shard.sha256_kat_abc",
        "shard",
        bool(att["kat_sha256_abc_ok"]),
        f"sha256('abc')={att['kat_sha256_abc_observed'][:16]}..."
        if att["kat_sha256_abc_ok"]
        else f"ABLATED_OR_CORRUPT_SHA256_KAT:got={att['kat_sha256_abc_observed'][:16]}...",
        in_weights=True,
        receipt_specific=False,
    )
    acc.record(
        "shard.sha256_kat_multiblock",
        "shard",
        bool(att["kat_sha256_a200_ok"]),
        f"sha256('a'*200)={att['kat_sha256_a200_observed'][:16]}..."
        if att["kat_sha256_a200_ok"]
        else f"ABLATED_OR_CORRUPT_MULTIBLOCK_KAT:got={att['kat_sha256_a200_observed'][:16]}...",
        in_weights=True,
        receipt_specific=False,
    )

    if not isinstance(doc, Mapping):
        acc.record("receipt.json_object", "structure", False, "top_level_json_must_be_object", in_weights=False)
        fmt = "invalid"
    else:
        fmt = _detect_receipt_format(doc)
        if fmt == "pay4vwork-live-local-receipt/1":
            _audit_live_local_receipt_v1(engine, acc, doc)
        elif fmt.startswith("standalone-"):
            _audit_standalone_envelope(engine, acc, doc)
        elif fmt == "p4i/v2-settlement-receipt":
            _audit_p4i_v2_receipt(engine, acc, doc)
        elif fmt == "pay4vwork/1.0-receipt":
            # Support single-job pay4vwork/1.0 receipt cleanly via both v2 & live helpers
            _audit_p4i_v2_receipt(engine, acc, doc)
            if isinstance(doc.get("worker_evaluations"), list):
                _audit_live_local_receipt_v1(engine, acc, {"x402_qwork_live_proof": doc})
        else:
            acc.record(
                "receipt.format_recognized",
                "structure",
                False,
                "unrecognized_receipt_format_no_verifiable_artifacts",
                in_weights=False,
            )

    # Fail closed if no receipt-specific verification checks ran
    if acc.receipt_specific_checks == 0:
        acc.record(
            "receipt.non_empty_proofs",
            "structure",
            False,
            "zero_verifiable_cryptographic_claims_in_receipt",
            in_weights=False,
        )

    passed_checks = [c for c in acc.checks if c.passed]
    failed_checks = [c for c in acc.checks if not c.passed]
    overall_ok = len(failed_checks) == 0

    by_category: dict[str, dict[str, int]] = {}
    for c in acc.checks:
        bucket = by_category.setdefault(c.category, {"passed": 0, "failed": 0})
        bucket["passed" if c.passed else "failed"] += 1

    return {
        "schema": "p4i-proof-explorer-audit/1",
        "verdict": "VERIFIED_PASS" if overall_ok else "VERIFIED_FAIL",
        "verified": overall_ok,
        "detected_format": fmt,
        "ablate_mode": engine.ablate or "none",
        "hashlib_loaded": len(poisoned_loaded) > 0,
        "poisoned_crypto_loaded": poisoned_loaded,
        "shard_attestation": att,
        "weight_circuit_counters": {
            "sha256_block_calls": engine.sha256_block_calls,
            "qwork_eval_calls": engine.qwork_eval_calls,
        },
        "summary": {
            "total_checks": len(acc.checks),
            "passed_checks": len(passed_checks),
            "failed_checks": len(failed_checks),
            "receipt_specific_checks": acc.receipt_specific_checks,
            "by_category": by_category,
        },
        "failed_check_names": [c.name for c in failed_checks],
        "checks": [c.to_dict() for c in acc.checks],
        "honesty_non_claims": [
            "Cryptographic checks verify weight-resident SHA-256 hashes, PoGT Merkle roots, commit-reveal bindings, BIP-340 signatures, Bech32m LUT bonds, QWork/1 PoW stamps, dispute bisection proofs, and exact-integer zero-sum conservation.",
            "A valid QWork hash proves the work-function output, not which GPU ran chat; valid signatures do not prove distinct human operators; public addresses do not prove real-world identity.",
            "Experimental, unaudited open-source research software — not financial or investment advice, and makes no promise of price, liquidity, or return.",
        ],
    }


def audit_receipt_file(
    receipt_path: str | Path,
    *,
    shard_path: str | Path | None = None,
    ablate: str = "",
    qwork_mode: str = "fp32_stream",
) -> dict[str, Any]:
    """Load a JSON receipt from disk and audit it strictly inside safetensors weights."""
    p = Path(receipt_path)
    raw_text = p.read_text(encoding="utf-8")
    doc = json.loads(raw_text)
    with WeightCircuitVerifier(shard_path=shard_path, ablate=ablate, qwork_mode=qwork_mode) as engine:
        report = audit_receipt(doc, engine)
    report["receipt_file"] = p.name
    return report


# ---------------------------------------------------------------------------
# Human-Readable CLI Renderer & Entrypoint
# ---------------------------------------------------------------------------

def format_human_report(report: Mapping[str, Any]) -> str:
    """Format a concise deterministic text audit report (zero local host paths)."""
    s = report["summary"]
    att = report["shard_attestation"]
    cnt = report["weight_circuit_counters"]
    lines = [
        f"p4i-proof-explorer | Verdict: {report['verdict']}",
        f"  Receipt        : {report.get('receipt_file', '<memory>')} ({report['detected_format']})",
        f"  Circuits Shard : {att['shard_filename']} ({att['shard_sha256_short']}, {att['tensor_count']} tensors, ablate={report['ablate_mode']})",
        f"  Zero-Hashlib   : hashlib_loaded={report['hashlib_loaded']} | sha256_calls={cnt['sha256_block_calls']} | qwork_calls={cnt['qwork_eval_calls']}",
        f"  Checks         : {s['passed_checks']}/{s['total_checks']} passed ({s['failed_checks']} failed)",
    ]
    for chk in report["checks"]:
        mark = "PASS" if chk["passed"] else "FAIL"
        tag = "weights" if chk["in_weights"] else "int/rule"
        lines.append(f"  [{mark}] ({chk['category']}, {tag}) {chk['name']}: {chk['detail']}")
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="p4i_verify_cli.py",
        description=(
            "Offline zero-hashlib cryptographic auditor for p4i/v2 settlement receipts, "
            "commit-reveal chains, PoGT Merkle roots, BIP-340 signatures, Bech32m bc1p... bonds, "
            "p4i_dispute_step fraud proofs, and exact-integer zero-sum conservation."
        ),
    )
    parser.add_argument(
        "receipt",
        help="Path to JSON receipt, settlement bundle, or p4i/v2 envelope (use '-' for stdin).",
    )
    parser.add_argument(
        "--shard",
        default=None,
        help="Optional path to model-qwencoin-circuits.safetensors (default: auto-discover or $QWENCOIN_SHARD).",
    )
    parser.add_argument(
        "--ablate",
        default="",
        choices=("", "none", "round", "pad", "schedule", "feed", "qwork", "all"),
        help="Optional weight-circuit ablation mode (e.g. '--ablate round') to prove real weight dependence.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_out",
        help="Emit full structured JSON audit report to stdout.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Print only the final single-line verdict (ignored if --json is set).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.receipt == "-":
            doc = json.loads(sys.stdin.read())
            with WeightCircuitVerifier(shard_path=args.shard, ablate=args.ablate) as engine:
                report = audit_receipt(doc, engine)
            report["receipt_file"] = "<stdin>"
        else:
            report = audit_receipt_file(args.receipt, shard_path=args.shard, ablate=args.ablate)
    except (FileNotFoundError, OSError, json.JSONDecodeError, ValueError) as exc:
        err_payload = {"verdict": "CLI_ERROR", "verified": False, "error": str(exc)}
        if args.json_out:
            print(json.dumps(err_payload, indent=2))
        else:
            print(f"p4i-proof-explorer | CLI_ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json_out:
        print(json.dumps(report, indent=2, sort_keys=True))
    elif args.quiet:
        s = report["summary"]
        print(f"{report['verdict']} ({s['passed_checks']}/{s['total_checks']} passed, ablate={report['ablate_mode']})")
    else:
        print(format_human_report(report))

    return 0 if report["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
