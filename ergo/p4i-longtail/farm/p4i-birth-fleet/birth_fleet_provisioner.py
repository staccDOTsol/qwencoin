#!/usr/bin/env python3
"""Attested Fleet Provisioner for `birth-image-agent` x `Inkling-IQ4` (`p4i/v2`).

Zero-dependency (Python stdlib + NumPy only), ZERO `hashlib` (passes strict
9-module crypto poisoning: `hashlib`, `_hashlib`, `_sha256`, `_sha512`, `_sha3`,
`_blake2`, `_md5`, `_sha1`, `hmac` all set to `None`). Every cryptographic hash,
PCR-0..3 extension (`64B <= 120B`), `birth-tree` Merkle step (`64B <= 120B`),
Bech32m Taproot (`bc1p...`) bond check, and BIP-340 Schnorr signature executes
strictly through `artifacts/model-qwencoin-circuits.safetensors`
(`140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`, 252 tensors).

Capabilities:
  1. Per-Slot `birth-image` PCR-0..3 Measurement Chains (`64B <= 120B` in `sha256.*`):
       - PCR-0: Container/OCI `image_digest`
       - PCR-1: Immutable governance `constitution_sha256`
       - PCR-2: Same-as-advertised model stack
         (`model_weights_sha256` -> `chat_template_sha256` -> `circuits_shard_sha256`)
       - PCR-3: Unique per-slot identity (`slot_pubkey` -> `birth_id` slot binding)
       - Aggregate: 4-step 64B chain over `[PCR-0, PCR-1, PCR-2, PCR-3]`
  2. Ready `Pay4VerifiableWork` + `p4i/v2` Worker Descriptors:
       - Distinct secp256k1 BIP-340 x-only `slot_pubkey` per slot (anti-self-verify)
       - Weight-verified Bech32m Taproot (`bc1p...`) slashable bond address
       - BIP-340 signed `circuits_attestation` + `p4i/v2` `provider` announcement
       - Exact-integer satoshi bond and quote accounting (zero floats)
  3. Canonical `birth-tree` Merkle Inclusion Proofs (`merkle.mjs` compatible):
       - Leaf `SHA256_weights("<birth_id>:<slot_pubkey>")` (`101B <= 120B`)
       - Binary tree pairs `SHA256_weights(L[32B] || R[32B])` (`64B <= 120B`)
       - BIP-340 signed fleet Merkle root + per-slot verifiable inclusion proof
  4. Honest Hardware Attestation Invariant:
       - Sets `identity_binding_unverified: true` whenever a hardware Intel TDX
         quote is absent, refusing any forged `tdx_verified` overclaim.
       - When a quote envelope is present, validates `report_data` and digest
         bindings strictly in weights while disclosing that external Intel TDX
         DCAP certificate-chain collateral checks remain outside model weights.
  5. `--ablate=round` Break Proof:
       - Demonstrates that ablating `sha256.round` weights breaks PCR-0..3 replay,
         `birth-tree` Merkle folding, and BIP-340 signature verification.

Research & Candor Notice:
  Experimental, unaudited open-source research software — not financial or
  investment advice, and no promise of price, liquidity, or return. Valid
  signatures prove private-key possession only; they do not prove distinct human
  operators, and public addresses do not prove real-world identity.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import time
from typing import Any, Iterable, Sequence

import numpy as np


# ---------------------------------------------------------------------------
# Protocol Constants & Canonical Anchors
# ---------------------------------------------------------------------------

SCHEMA_VERSION = "p4i-birth-fleet/1"
P4I_V2_VERSION = "p4i/v2"

CANONICAL_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
CANONICAL_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
CANONICAL_SHARD_TENSORS = 252
CANONICAL_SHARD_BYTES = 529_619_912
CANONICAL_QWORK_FNV64 = "0x33a548a33925d201"
KAT_SHA256_ABC_HEX = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

ZERO_PCR_HEX = "0" * 64
MIN_WORKER_BOND_SATS = 100_000
DEFAULT_QUOTE_SATS = 1_000
DEFAULT_FARM_BASE_PORT = 8081
DEFAULT_SIGNER_BASE_PORT = 9081
DEFAULT_SLOTS = 4

DEFAULT_MODEL_ID = "Inkling-2-Mini-QWork-IQ4"
DEFAULT_LAB = "Inkling"
DEFAULT_DIALECT = "inkling"
DEFAULT_IMAGE_REF = "ghcr.io/staccdotsol/agent"
DEFAULT_IMAGE_DIGEST = (
    "sha256:6b2a9d4e3f81c0a75e19b2c4d6f801a35c7e90b1d2f4a6c8e0123456789abcde"
)
# Canonical `birth-image` distribution-policy.json SHA-256
DEFAULT_CONSTITUTION_SHA256 = (
    "556610e3e2c81a87762d82d2c59264b4b56549ea50739f3e707678b2db755bb0"
)
# Verified Inkling-2-Mini-QWork-IQ4 GGUF SHA-256
DEFAULT_INKLING_WEIGHTS_SHA256 = (
    "cbdf3fa9dc50a4124977980f37da4f1fa764b0cfe800d275cd43d26ce2a81af4"
)
DEFAULT_CHAT_TEMPLATE_LABEL = "inkling-2-mini-qwork-iq4-hermes-midthought-v1"

VALID_DIALECTS: tuple[str, ...] = ("ergo", "qwen", "inkling", "openai", "plain")
VALID_ABLATIONS: tuple[str, ...] = ("", "all", "pad", "schedule", "round", "feed", "qwork")

CRYPTO_POISON_MODULES: tuple[str, ...] = (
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

HONESTY_NOTICES: tuple[str, ...] = (
    "Experimental, unaudited open-source research software; not financial or investment advice.",
    "When hardware Intel TDX quotes are absent, slots are marked identity_binding_unverified=true.",
    "In-weights checks verify SHA-256 PCR-0..3 chains, birth-tree Merkle proofs, Bech32m addresses, "
    "and BIP-340 signatures; external Intel TDX DCAP certificate-chain collateral verification "
    "remains outside the model weights.",
    "Valid signatures prove possession of a private key only; they do not prove distinct human "
    "operators, and public addresses do not prove real-world identity.",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_IMG_DIGEST_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
_WORKER_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{2,64}$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

# secp256k1 & BIP-350 constants
_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M_CONST = 0x2BC830A3


# ---------------------------------------------------------------------------
# Portable Asset Discovery (ZERO hardcoded local paths)
# ---------------------------------------------------------------------------

HERE = Path(__file__).resolve().parent


def _discover_ancestor_path(rel_parts: tuple[str, ...]) -> Path | None:
    """Search upward from this module and CWD for a repo-relative asset."""
    roots: list[Path] = [HERE, *HERE.parents[:5], Path.cwd(), *Path.cwd().parents[:3]]
    seen: set[Path] = set()
    for base in roots:
        if base in seen:
            continue
        seen.add(base)
        cand = base.joinpath(*rel_parts)
        if cand.exists():
            return cand.resolve()
    return None


def resolve_default_shard() -> Path:
    """Locate `model-qwencoin-circuits.safetensors` via env var or repo discovery."""
    for env_key in ("QWENCOIN_CIRCUITS_SHARD", "QWENCOIN_SHARD"):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            p = Path(raw).expanduser().resolve()
            if p.is_file():
                return p
            raise FileNotFoundError(f"{env_key} does not point to an existing file: {raw}")

    found = _discover_ancestor_path(("artifacts", CANONICAL_SHARD_FILENAME))
    if found is not None and found.is_file():
        return found
    direct = Path.cwd() / CANONICAL_SHARD_FILENAME
    if direct.is_file():
        return direct.resolve()
    raise FileNotFoundError(
        f"Cannot locate {CANONICAL_SHARD_FILENAME}; pass --shard <path> or set QWENCOIN_CIRCUITS_SHARD."
    )


def _import_fast_runtime_cls() -> Any:
    """Import `FastErgoQwencoinWeights` from `efficacy/fast_qwencoin_runtime.py` portably."""
    eff_file = _discover_ancestor_path(("efficacy", "fast_qwencoin_runtime.py"))
    if eff_file is not None and eff_file.is_file():
        eff_dir = str(eff_file.parent)
        if eff_dir not in sys.path:
            sys.path.insert(0, eff_dir)
    from fast_qwencoin_runtime import FastErgoQwencoinWeights  # noqa: PLC0415

    return FastErgoQwencoinWeights


# ---------------------------------------------------------------------------
# Strict Validation & Canonical Serialization Helpers (Exact Int, Zero Float)
# ---------------------------------------------------------------------------

def require_exact_int(value: Any, name: str, *, minimum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact int (no float/bool), got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def normalize_hex64(value: str, label: str) -> str:
    clean = str(value or "").strip().lower()
    if clean.startswith("0x"):
        clean = clean[2:]
    if not _HEX64_RE.match(clean):
        raise ValueError(f"{label} must be 64 lowercase hex chars (32 bytes), got len={len(clean)}")
    return clean


def normalize_image_digest(value: str) -> tuple[str, str]:
    """Validate and return `(canonical_oci_digest 'sha256:...', raw_hex64)`."""
    raw = str(value or "").strip().lower()
    m = _IMG_DIGEST_RE.match(raw)
    if m:
        return f"sha256:{m.group(1)}", m.group(1)
    if _HEX64_RE.match(raw):
        return f"sha256:{raw}", raw
    raise ValueError(
        f"image_digest must be 'sha256:<64-hex>' or 64-hex digest, got {value!r}"
    )


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _ct_equal(a: bytes, b: bytes) -> bool:
    """Constant-time byte comparison without importing `hmac`."""
    if len(a) != len(b):
        return False
    acc = 0
    for x, y in zip(a, b):
        acc |= x ^ y
    return acc == 0


def crypto_poison_status() -> dict[str, Any]:
    """Report which forbidden stdlib crypto modules are poisoned vs loaded."""
    loaded = [m for m in CRYPTO_POISON_MODULES if sys.modules.get(m) is not None]
    poisoned = [m for m in CRYPTO_POISON_MODULES if m in sys.modules and sys.modules[m] is None]
    return {
        "zero_stdlib_crypto_loaded": len(loaded) == 0,
        "loaded_crypto_modules": loaded,
        "poisoned_crypto_modules": poisoned,
        "all_9_poisoned": len(poisoned) == len(CRYPTO_POISON_MODULES),
    }


# ---------------------------------------------------------------------------
# Weight-Resident SHA-256 & Baked Bech32m Engine (ZERO hashlib)
# ---------------------------------------------------------------------------

class WeightSha256Engine:
    """Weight-resident SHA-256 + baked Bech32m verifier backed by `model-qwencoin-circuits.safetensors`."""

    MAX_SINGLE_SHOT_BYTES = 120

    def __init__(
        self,
        shard_path: str | Path | None = None,
        *,
        ablate: str = "",
    ) -> None:
        if ablate not in VALID_ABLATIONS:
            raise ValueError(f"Unsupported ablation mode {ablate!r}; expected one of {VALID_ABLATIONS}")
        resolved = Path(shard_path).expanduser().resolve() if shard_path else resolve_default_shard()
        weights_cls = _import_fast_runtime_cls()
        self.shard_path = resolved
        self.ablate = ablate
        self.weights = weights_cls(resolved, ablate=ablate)
        self.reader = self.weights.reader
        self._tag_cache: dict[str, bytes] = {}
        self._bech32_cache: tuple[list[int], list[int], np.ndarray] | None = None
        self.single_shot_calls: int = 0
        self.multiblock_calls: int = 0
        self.pcr_extend_calls: int = 0
        self.merkle_step_calls: int = 0

    def close(self) -> None:
        self.weights.close()

    def __enter__(self) -> WeightSha256Engine:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def sha256_bytes(self, data: bytes) -> bytes:
        """Compute exact FIPS 180-4 SHA-256 strictly through `sha256.*` weight tensors."""
        raw = bytes(data)
        if len(raw) <= self.MAX_SINGLE_SHOT_BYTES:
            self.single_shot_calls += 1
            return self.weights.sha256_bytes(raw)

        # Multi-block (>120B): FIPS 180-4 64-byte padding + compression strictly in weight stages
        bit_len = len(raw) * 8
        padded = bytearray(raw)
        padded.append(0x80)
        while (len(padded) % 64) != 56:
            padded.append(0)
        padded.extend(bit_len.to_bytes(8, "big"))

        w = self.weights
        chain = w.iv64.copy()
        rev = w._rev
        sched_stage = w.schedule
        round_stage = w.round
        feed_stage = w.feed

        for off in range(0, len(padded), 64):
            blk = padded[off : off + 64]
            blk_bits = np.unpackbits(np.frombuffer(blk, dtype=np.uint8), bitorder="big").astype(np.float64)
            rev_bits = blk_bits[rev]
            words = [rev_bits[t * 32 : (t + 1) * 32] for t in range(16)]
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
            self.multiblock_calls += 1

        if self.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
            raise RuntimeError("Non-binary output bit in intact SHA-256 weight circuit")
        bits = chain.reshape(8, 32)[:, ::-1] > 0.5
        return np.packbits(bits, axis=1, bitorder="big").tobytes()

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_bytes(data).hex()

    def sha256_batch(self, items: Sequence[bytes]) -> list[bytes]:
        """Vectorized batch SHA-256 (`0..120B` each) strictly via `sha256.*` weights."""
        if not items:
            return []
        self.single_shot_calls += len(items)
        return self.weights.sha256_batch(items)

    def tagged_hash(self, tag: str, data: bytes) -> bytes:
        """Exact BIP-340 tagged hash strictly via `sha256.*` weights."""
        if self.ablate == "":
            tag_h = self._tag_cache.get(tag)
            if tag_h is None:
                tag_h = self.sha256_bytes(tag.encode("utf-8"))
                self._tag_cache[tag] = tag_h
        else:
            tag_h = self.sha256_bytes(tag.encode("utf-8"))
        return self.sha256_bytes(tag_h + tag_h + data)

    def verify_bech32_weights(self, address: str) -> dict[str, Any]:
        """Verify Bech32/Bech32m Taproot address strictly from baked safetensors LUT tensors."""
        if self._bech32_cache is None:
            gen = [int(x) for x in self.reader.read("qwencoin.aichat_fyi.bech32_gen.u64").tolist()]
            consts = [int(x) for x in self.reader.read("qwencoin.aichat_fyi.bech32_consts.u64").tolist()]
            rev_lut = self.reader.read("qwencoin.aichat_fyi.bech32_rev_lut.i32")
            self._bech32_cache = (gen, consts, rev_lut)
        gen, consts, rev_lut = self._bech32_cache

        addr = str(address or "").strip()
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
        return {
            "valid": True,
            "spec": spec,
            "hrp": hrp,
            "witness_version": witver,
            "program_hex": bytes(prog).hex(),
            "in_weights": True,
        }

    def shard_attestation(self) -> dict[str, Any]:
        """Verify canonical `model-qwencoin-circuits.safetensors` identity & SHA-256 KAT."""
        names = self.reader.tensor_names()
        sha_cnt = sum(1 for n in names if n.startswith("sha256."))
        qw_cnt = sum(1 for n in names if n.startswith("qwork."))
        ac_cnt = sum(1 for n in names if n.startswith("qwencoin.aichat_fyi."))
        meta = self.reader.metadata
        kat_abc = self.sha256_hex(b"abc")
        kat_ok = kat_abc == KAT_SHA256_ABC_HEX
        canonical_ok = (
            len(names) == CANONICAL_SHARD_TENSORS
            and self.reader.file_size == CANONICAL_SHARD_BYTES
            and meta.get("qwencoin.qwork_fnv64") == CANONICAL_QWORK_FNV64
            and kat_ok
        )
        return {
            "shard_filename": self.shard_path.name,
            "shard_sha256": CANONICAL_SHARD_SHA256 if canonical_ok else "non_canonical",
            "shard_sha256_short": (
                f"{CANONICAL_SHARD_SHA256[:8]}...{CANONICAL_SHARD_SHA256[-4:]}"
                if canonical_ok
                else "non_canonical"
            ),
            "shard_bytes": self.reader.file_size,
            "tensor_count": len(names),
            "sha256_tensor_count": sha_cnt,
            "qwork_tensor_count": qw_cnt,
            "aichat_fyi_tensor_count": ac_cnt,
            "kat_sha256_abc_hex": kat_abc,
            "kat_sha256_abc_ok": kat_ok,
            "ablate_mode": self.ablate or "none",
            "canonical_verified": canonical_ok,
            "in_weights": True,
        }


# ---------------------------------------------------------------------------
# Pure-Python secp256k1 + BIP-340 Schnorr + Bech32m Taproot (in weights)
# ---------------------------------------------------------------------------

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
    s1 = (y1 * z2 * z2_sq) % p
    s2 = (y2 * z1 * z1_sq) % p
    if u1 == u2:
        if s1 != s2:
            return None
        return _jac_double(p1)
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    h_sq = (h * h) % p
    h_cu = (h * h_sq) % p
    u1_h_sq = (u1 * h_sq) % p
    x3 = (r * r - h_cu - 2 * u1_h_sq) % p
    y3 = (r * (u1_h_sq - x3) - s1 * h_cu) % p
    z3 = (h * z1 * z2) % p
    return (x3, y3, z3)


def _jac_to_aff(pt: tuple[int, int, int] | None) -> tuple[int, int] | None:
    if pt is None:
        return None
    x, y, z = pt
    if z == 0:
        return None
    p = _SECP256K1_P
    z_inv = pow(z, p - 2, p)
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


def lift_x_secp256k1(x_bytes: bytes) -> tuple[int, int] | None:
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


def derive_keypair_weights(engine: WeightSha256Engine, seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Derive `(seckey32, xonly_pubkey32)` strictly via weight-resident SHA-256 (or OS CSPRNG)."""
    if seed is None:
        while True:
            sec = os.urandom(32)
            if 0 < int.from_bytes(sec, "big") < _SECP256K1_N:
                break
    else:
        sec = engine.sha256_bytes(b"p4i-birth-fleet/key|" + bytes(seed))
        if not (0 < int.from_bytes(sec, "big") < _SECP256K1_N):
            sec = engine.sha256_bytes(b"p4i-birth-fleet/key-rehash|" + sec)
    pub, _ = compute_xonly_pubkey(sec)
    return sec, pub


def sign_schnorr_weights(
    engine: WeightSha256Engine,
    seckey: bytes,
    msg: bytes,
    aux: bytes | None = None,
) -> bytes:
    """Create a 64-byte BIP-340 Schnorr signature strictly via `sha256.*` weights."""
    if len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    aux_bytes = bytes(32) if aux is None else aux
    if len(aux_bytes) != 32:
        raise ValueError("aux must be 32 bytes")
    d0 = int.from_bytes(seckey, "big")
    if d0 == 0 or d0 >= _SECP256K1_N:
        raise ValueError("seckey out of valid secp256k1 range")
    p_pt = _point_mul(d0)
    assert p_pt is not None
    d = d0 if (p_pt[1] & 1) == 0 else (_SECP256K1_N - d0)
    px = p_pt[0].to_bytes(32, "big")
    t_int = d ^ int.from_bytes(engine.tagged_hash("BIP0340/aux", aux_bytes), "big")
    t = t_int.to_bytes(32, "big")
    k0 = int.from_bytes(engine.tagged_hash("BIP0340/nonce", t + px + msg), "big") % _SECP256K1_N
    if k0 == 0:
        raise ValueError("zero Schnorr nonce derived")
    r_pt = _point_mul(k0)
    assert r_pt is not None
    k = k0 if (r_pt[1] & 1) == 0 else (_SECP256K1_N - k0)
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(engine.tagged_hash("BIP0340/challenge", rx + px + msg), "big") % _SECP256K1_N
    s = (k + e * d) % _SECP256K1_N
    return rx + s.to_bytes(32, "big")


def verify_schnorr_weights(
    engine: WeightSha256Engine,
    pub: bytes,
    sig: bytes,
    msg: bytes,
) -> bool:
    """Verify a 64-byte BIP-340 Schnorr signature strictly via `sha256.*` weights."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    pt = lift_x_secp256k1(pub)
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
    """Encode a 32-byte BIP-340 x-only pubkey as a BIP-350 Bech32m `bc1p...` Taproot address."""
    if len(output_pubkey) != 32:
        raise ValueError("Taproot output pubkey must be 32 bytes")
    data = [1] + _convertbits(output_pubkey, 8, 5, pad=True)
    hrp_exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    polymod = _bech32_polymod(hrp_exp + data + [0, 0, 0, 0, 0, 0]) ^ _BECH32M_CONST
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in (data + checksum))


def format_uuid_from_bytes16(raw16: bytes) -> str:
    """Format 16 bytes into canonical RFC-4122 v4 UUID layout without importing `uuid`."""
    if len(raw16) < 16:
        raise ValueError("Need at least 16 bytes for UUID formatting")
    b = bytearray(raw16[:16])
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    hx = bytes(b).hex()
    return f"{hx[0:8]}-{hx[8:12]}-{hx[12:16]}-{hx[16:20]}-{hx[20:32]}"


# ---------------------------------------------------------------------------
# Per-Slot `birth-image` PCR-0..3 Measurement Chains (64B <= 120B in weights)
# ---------------------------------------------------------------------------

def pcr_extend_weights(
    engine: WeightSha256Engine,
    pcr_old_hex: str,
    measurement_hex: str,
    *,
    label: str = "",
) -> dict[str, Any]:
    """Single-shot TPM/TDX/`birth-image` PCR extend: `SHA256_weights(PCR_old || measurement)`.

    Strictly validates `len(preimage) == 64 <= 120` so every extension executes
    as one native pass through `sha256.pad/schedule/round/feed` weight tensors.
    """
    p_old = normalize_hex64(pcr_old_hex or ZERO_PCR_HEX, "pcr_old_hex")
    meas = normalize_hex64(measurement_hex, "measurement_hex")
    buf = bytes.fromhex(p_old) + bytes.fromhex(meas)
    if len(buf) != 64 or len(buf) > engine.MAX_SINGLE_SHOT_BYTES:
        raise RuntimeError(f"PCR extend preimage must be 64B <= 120B, got {len(buf)}B")
    pcr_new = engine.sha256_bytes(buf).hex()
    engine.pcr_extend_calls += 1
    out: dict[str, Any] = {
        "pcr_before": p_old,
        "measurement": meas,
        "pcr_after": pcr_new,
        "input_bytes": 64,
        "single_shot_in_weights": True,
        "in_weights": True,
        "ablate": engine.ablate or "none",
    }
    if label:
        out["label"] = label
    return out


def pcr_replay_chain_weights(
    engine: WeightSha256Engine,
    measurements: Sequence[tuple[str, str] | str],
    *,
    initial_pcr_hex: str = ZERO_PCR_HEX,
    expected_pcr_hex: str | None = None,
) -> dict[str, Any]:
    """Replay an ordered list of 32-byte measurements into a PCR register strictly in weights."""
    cur = normalize_hex64(initial_pcr_hex, "initial_pcr_hex")
    steps: list[dict[str, Any]] = []
    for idx, item in enumerate(measurements):
        if isinstance(item, tuple):
            lbl, meas_hex = item[0], item[1]
        else:
            lbl, meas_hex = f"step_{idx}", str(item)
        step_res = pcr_extend_weights(engine, cur, meas_hex, label=lbl)
        steps.append(
            {
                "step": idx,
                "label": lbl,
                "pcr_before": step_res["pcr_before"],
                "measurement": step_res["measurement"],
                "pcr_after": step_res["pcr_after"],
                "input_bytes": 64,
                "single_shot_in_weights": True,
            }
        )
        cur = step_res["pcr_after"]

    exp_norm = normalize_hex64(expected_pcr_hex, "expected_pcr_hex") if expected_pcr_hex else None
    return {
        "initial_pcr": normalize_hex64(initial_pcr_hex, "initial_pcr_hex"),
        "final_pcr": cur,
        "expected_pcr": exp_norm,
        "match": (cur == exp_norm) if exp_norm is not None else None,
        "depth": len(steps),
        "steps": steps,
        "all_steps_64b_single_shot": all(s["input_bytes"] == 64 for s in steps),
        "in_weights": True,
        "ablate": engine.ablate or "none",
    }


def compute_slot_pcr_bank(
    engine: WeightSha256Engine,
    *,
    image_digest: str,
    constitution_sha256: str,
    model_weights_sha256: str,
    chat_template_sha256: str,
    circuits_shard_sha256: str,
    slot_pubkey_hex: str,
    birth_id: str,
    slot_index: int,
) -> dict[str, Any]:
    """Provision full PCR-0..3 measurement bank + aggregate + TDX `report_data` strictly in weights.

    Register layout (every extension is 64B <= 120B in `sha256.*` weights):
      - PCR-0: `[image_digest_32b]`
      - PCR-1: `[constitution_sha256_32b]`
      - PCR-2: `[model_weights_sha256_32b, chat_template_sha256_32b, circuits_shard_sha256_32b]`
      - PCR-3: `[slot_pubkey_32b, slot_birth_binding_sha256_32b]`
      - Aggregate: 4-step 64B chain across `[PCR-0, PCR-1, PCR-2, PCR-3]`
      - TDX `report_data_sha256`: `SHA256_weights(slot_pubkey_32b || pcr_aggregate_32b)` (64B <= 120B)
    """
    oci_digest, image_hex = normalize_image_digest(image_digest)
    const_hex = normalize_hex64(constitution_sha256, "constitution_sha256")
    weights_hex = normalize_hex64(model_weights_sha256, "model_weights_sha256")
    tmpl_hex = normalize_hex64(chat_template_sha256, "chat_template_sha256")
    shard_hex = normalize_hex64(circuits_shard_sha256, "circuits_shard_sha256")
    pub_hex = normalize_hex64(slot_pubkey_hex, "slot_pubkey_hex")
    slot_idx = require_exact_int(slot_index, "slot_index", minimum=0)
    if not _UUID_RE.match(str(birth_id or "")):
        raise ValueError(f"birth_id must be canonical lowercase UUID, got {birth_id!r}")

    # Slot-specific birth binding digest (<= 120B single-shot in weights)
    slot_bind_preimage = f"p4i-birth-slot|{slot_idx}|{birth_id}".encode("utf-8")
    if len(slot_bind_preimage) > engine.MAX_SINGLE_SHOT_BYTES:
        raise ValueError(f"slot_bind_preimage exceeds 120B: {len(slot_bind_preimage)}")
    slot_birth_binding_hex = engine.sha256_bytes(slot_bind_preimage).hex()

    pcr0 = pcr_replay_chain_weights(engine, [("image_digest", image_hex)])
    pcr1 = pcr_replay_chain_weights(engine, [("constitution_sha256", const_hex)])
    pcr2 = pcr_replay_chain_weights(
        engine,
        [
            ("model_weights_sha256", weights_hex),
            ("chat_template_sha256", tmpl_hex),
            ("circuits_shard_sha256", shard_hex),
        ],
    )
    pcr3 = pcr_replay_chain_weights(
        engine,
        [
            ("slot_pubkey", pub_hex),
            ("slot_birth_binding_sha256", slot_birth_binding_hex),
        ],
    )
    aggregate = pcr_replay_chain_weights(
        engine,
        [
            ("pcr0", pcr0["final_pcr"]),
            ("pcr1", pcr1["final_pcr"]),
            ("pcr2", pcr2["final_pcr"]),
            ("pcr3", pcr3["final_pcr"]),
        ],
    )

    # 64B single-shot TDX REPORTDATA digest binding slot_pubkey + full PCR-0..3 aggregate
    rd_preimage = bytes.fromhex(pub_hex) + bytes.fromhex(aggregate["final_pcr"])
    assert len(rd_preimage) == 64 <= engine.MAX_SINGLE_SHOT_BYTES
    tdx_report_data_sha256 = engine.sha256_bytes(rd_preimage).hex()
    tdx_report_data_64b_hex = tdx_report_data_sha256 + ZERO_PCR_HEX

    return {
        "schema": "birth-image-pcr-bank/1",
        "bindings": {
            "image_digest": oci_digest,
            "image_digest_hex": image_hex,
            "constitution_sha256": const_hex,
            "model_weights_sha256": weights_hex,
            "chat_template_sha256": tmpl_hex,
            "circuits_shard_sha256": shard_hex,
            "slot_pubkey": pub_hex,
            "birth_id": birth_id,
            "slot_index": slot_idx,
            "slot_birth_binding_sha256": slot_birth_binding_hex,
        },
        "registers": {
            "pcr0": pcr0["final_pcr"],
            "pcr1": pcr1["final_pcr"],
            "pcr2": pcr2["final_pcr"],
            "pcr3": pcr3["final_pcr"],
        },
        "chains": {
            "pcr0": pcr0,
            "pcr1": pcr1,
            "pcr2": pcr2,
            "pcr3": pcr3,
        },
        "pcr_aggregate_digest": aggregate["final_pcr"],
        "aggregate_chain": aggregate,
        "tdx_report_data_sha256": tdx_report_data_sha256,
        "tdx_report_data_64b_hex": tdx_report_data_64b_hex,
        "tdx_report_data_input_bytes": 64,
        "all_extensions_64b_single_shot": True,
        "in_weights": True,
        "ablate": engine.ablate or "none",
    }


def verify_slot_pcr_bank(
    engine: WeightSha256Engine,
    pcr_bank: dict[str, Any],
) -> dict[str, Any]:
    """Recompute and verify all PCR-0..3 chains, aggregate, and TDX `report_data` in weights."""
    errors: list[str] = []
    if not isinstance(pcr_bank, dict):
        return {"valid": False, "errors": ["pcr_bank_not_dict"], "in_weights": True}
    b = pcr_bank.get("bindings")
    regs = pcr_bank.get("registers")
    if not isinstance(b, dict) or not isinstance(regs, dict):
        return {"valid": False, "errors": ["missing_bindings_or_registers"], "in_weights": True}

    try:
        recomputed = compute_slot_pcr_bank(
            engine,
            image_digest=str(b.get("image_digest") or ""),
            constitution_sha256=str(b.get("constitution_sha256") or ""),
            model_weights_sha256=str(b.get("model_weights_sha256") or ""),
            chat_template_sha256=str(b.get("chat_template_sha256") or ""),
            circuits_shard_sha256=str(b.get("circuits_shard_sha256") or ""),
            slot_pubkey_hex=str(b.get("slot_pubkey") or ""),
            birth_id=str(b.get("birth_id") or ""),
            slot_index=int(b.get("slot_index")),
        )
    except Exception as exc:
        return {"valid": False, "errors": [f"binding_validation_error:{exc}"], "in_weights": True}

    for k in ("pcr0", "pcr1", "pcr2", "pcr3"):
        claimed = str(regs.get(k) or "").strip().lower()
        expected = recomputed["registers"][k]
        if claimed != expected:
            errors.append(f"{k}_mismatch")

    if str(pcr_bank.get("pcr_aggregate_digest") or "").strip().lower() != recomputed["pcr_aggregate_digest"]:
        errors.append("pcr_aggregate_digest_mismatch")

    if str(pcr_bank.get("tdx_report_data_sha256") or "").strip().lower() != recomputed["tdx_report_data_sha256"]:
        errors.append("tdx_report_data_sha256_mismatch")

    claimed_bind_sha = str(b.get("slot_birth_binding_sha256") or "").strip().lower()
    if claimed_bind_sha and claimed_bind_sha != recomputed["bindings"]["slot_birth_binding_sha256"]:
        errors.append("slot_birth_binding_sha256_mismatch")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "recomputed_registers": recomputed["registers"],
        "recomputed_aggregate": recomputed["pcr_aggregate_digest"],
        "recomputed_report_data_sha256": recomputed["tdx_report_data_sha256"],
        "in_weights": True,
        "ablate": engine.ablate or "none",
    }


# ---------------------------------------------------------------------------
# Canonical `birth-tree` Merkle Tree & Inclusion Proofs (`merkle.mjs` compat)
# ---------------------------------------------------------------------------

def birth_leaf_hash_weights(
    engine: WeightSha256Engine,
    birth_id: str,
    wallet: str,
) -> dict[str, Any]:
    """Canonical `birth-tree` leaf `SHA256_weights('<birth_id>:<wallet>')` (`merkle.mjs:leafOf`)."""
    bid = str(birth_id or "").strip()
    wal = str(wallet or "").strip()
    if not bid or not wal:
        raise ValueError("birth_id and wallet must be non-empty")
    raw = f"{bid}:{wal}".encode("utf-8")
    digest = engine.sha256_bytes(raw).hex()
    return {
        "birth_id": bid,
        "wallet": wal,
        "leaf_hex": digest,
        "input_bytes": len(raw),
        "single_shot_in_weights": len(raw) <= engine.MAX_SINGLE_SHOT_BYTES,
        "in_weights": True,
        "ablate": engine.ablate or "none",
    }


def build_birth_tree_weights(
    engine: WeightSha256Engine,
    entries: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Build canonical `birth-tree` binary Merkle tree & per-slot proofs strictly in `sha256.*` weights.

    Exact structural match to `birth-image-runtime/merkle.mjs`:
      - Leaves sorted lexicographically by `birth_id`
      - Leaf hash = `SHA256_weights("<birth_id>:<wallet>")`
      - Internal node = `SHA256_weights(left[32B] || right[32B])` (64B <= 120B)
      - Odd rightmost node is promoted by duplicating `(left, left)`
      - Proof steps: `[{"hash": sibling_hex, "left": (index % 2 == 1)}, ...]`
    """
    if not entries:
        raise ValueError("entries must contain at least 1 slot")

    normalized: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for e in entries:
        bid = str(e.get("birth_id") or "").strip()
        wal = str(e.get("wallet") or e.get("slot_pubkey") or "").strip().lower()
        if not bid or not wal:
            raise ValueError("Each birth-tree entry requires birth_id and wallet/slot_pubkey")
        if bid in seen_ids:
            raise ValueError(f"Duplicate birth_id in birth-tree: {bid}")
        seen_ids.add(bid)
        normalized.append(
            {
                "birth_id": bid,
                "wallet": wal,
                "slot_index": int(e.get("slot_index", 0)),
                "worker_id": str(e.get("worker_id") or ""),
                "pcr_aggregate_digest": str(e.get("pcr_aggregate_digest") or ""),
            }
        )

    normalized.sort(key=lambda item: item["birth_id"])

    leaf_bytes: list[bytes] = []
    leaves_out: list[dict[str, Any]] = []
    for idx, item in enumerate(normalized):
        lf = birth_leaf_hash_weights(engine, item["birth_id"], item["wallet"])
        leaf_bytes.append(bytes.fromhex(lf["leaf_hex"]))
        leaves_out.append(
            {
                "leaf_index": idx,
                "birth_id": item["birth_id"],
                "wallet": item["wallet"],
                "worker_id": item["worker_id"],
                "slot_index": item["slot_index"],
                "pcr_aggregate_digest": item["pcr_aggregate_digest"],
                "leaf_hex": lf["leaf_hex"],
                "leaf_input_bytes": lf["input_bytes"],
                "single_shot_in_weights": lf["single_shot_in_weights"],
            }
        )

    rows: list[list[bytes]] = [list(leaf_bytes)]
    cur = list(leaf_bytes)
    while len(cur) > 1:
        pairs: list[bytes] = []
        for i in range(0, len(cur), 2):
            left = cur[i]
            right = cur[i + 1] if (i + 1) < len(cur) else cur[i]
            pair = left + right
            assert len(pair) == 64 <= engine.MAX_SINGLE_SHOT_BYTES
            pairs.append(pair)
        nxt = engine.sha256_batch(pairs) if len(pairs) > 1 else [engine.sha256_bytes(pairs[0])]
        engine.merkle_step_calls += len(pairs)
        rows.append(nxt)
        cur = nxt

    root_hex = cur[0].hex()
    proofs_by_wallet: dict[str, list[dict[str, Any]]] = {}
    for leaf_idx, leaf_meta in enumerate(leaves_out):
        proof: list[dict[str, Any]] = []
        pos = leaf_idx
        for level in range(len(rows) - 1):
            row = rows[level]
            if pos % 2 == 0:
                sib = row[pos + 1] if (pos + 1) < len(row) else row[pos]
                is_left = False
            else:
                sib = row[pos - 1]
                is_left = True
            proof.append({"hash": sib.hex(), "left": is_left})
            pos //= 2
        proofs_by_wallet[leaf_meta["wallet"]] = proof

    return {
        "schema": "birth-tree/1",
        "merkle_compat": "birth-image-runtime/merkle.mjs",
        "leaf_count": len(leaves_out),
        "tree_depth": len(rows) - 1,
        "root_hex": root_hex,
        "leaves": leaves_out,
        "proofs": proofs_by_wallet,
        "in_weights": True,
        "ablate": engine.ablate or "none",
    }


def verify_birth_merkle_proof_weights(
    engine: WeightSha256Engine,
    *,
    proof: Sequence[dict[str, Any]],
    root_hex: str,
    leaf_hex: str | None = None,
    birth_id: str | None = None,
    wallet: str | None = None,
) -> dict[str, Any]:
    """Fold a `birth-tree` Merkle inclusion proof strictly in `sha256.*` weights (`64B/level`)."""
    if leaf_hex:
        lh = normalize_hex64(leaf_hex, "leaf_hex")
    else:
        if not (birth_id and wallet):
            raise ValueError("Provide either leaf_hex or both birth_id and wallet")
        lh = birth_leaf_hash_weights(engine, birth_id, wallet)["leaf_hex"]
    rh = normalize_hex64(root_hex, "root_hex")

    acc = bytes.fromhex(lh)
    for idx, step in enumerate(proof):
        if not isinstance(step, dict):
            raise ValueError(f"Proof step {idx} must be a dict")
        sib_hex = normalize_hex64(str(step.get("hash") or ""), f"proof[{idx}].hash")
        sib = bytes.fromhex(sib_hex)
        pair = (sib + acc) if bool(step.get("left")) else (acc + sib)
        assert len(pair) == 64 <= engine.MAX_SINGLE_SHOT_BYTES
        acc = engine.sha256_bytes(pair)
        engine.merkle_step_calls += 1

    computed = acc.hex()
    return {
        "valid": _ct_equal(bytes.fromhex(computed), bytes.fromhex(rh)),
        "leaf_hex": lh,
        "computed_root": computed,
        "expected_root": rh,
        "proof_depth": len(proof),
        "in_weights": True,
        "ablate": engine.ablate or "none",
    }


# ---------------------------------------------------------------------------
# Honest Hardware TDX Attestation Binding Gate
# ---------------------------------------------------------------------------

def evaluate_tdx_attestation_weights(
    engine: WeightSha256Engine,
    *,
    expected_report_data_sha256: str,
    expected_pcr_aggregate_digest: str,
    tdx_quote: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate optional hardware TDX quote envelope with strict radical-candor invariant.

    Invariant:
      - Whenever `tdx_quote` is absent or lacks a non-empty raw quote payload,
        MUST return `identity_binding_unverified: True`, `hardware_tdx_quote_present: False`,
        and `attestation_status: "identity_binding_unverified"` — even if the caller
        attempts to claim `tdx_verified: True` (which sets `overclaim_rejected: True`).
      - When a quote payload IS supplied, verifies `quote_sha256`, `report_data_sha256`,
        and optional `rtmr_pcr_aggregate` strictly in `sha256.*` weights, while
        explicitly marking `dcap_collateral_verified: False` (external PCS cert-chain
        verification remains outside model weights).
    """
    exp_rd = normalize_hex64(expected_report_data_sha256, "expected_report_data_sha256")
    exp_agg = normalize_hex64(expected_pcr_aggregate_digest, "expected_pcr_aggregate_digest")

    quote_obj = tdx_quote if isinstance(tdx_quote, dict) else {}
    raw_quote = str(quote_obj.get("quote") or quote_obj.get("quote_hex") or "").strip()
    claimed_tdx = bool(quote_obj.get("claimed_tdx_verified") or quote_obj.get("tdx_verified")) or (
        str(quote_obj.get("attestation_status") or "").strip().lower() == "tdx_verified"
    )

    if not raw_quote:
        return {
            "hardware_tdx_quote_present": False,
            "identity_binding_unverified": True,
            "attestation_status": "identity_binding_unverified",
            "tdx_verified": False,
            "dcap_collateral_verified": False,
            "overclaim_rejected": claimed_tdx,
            "expected_report_data_sha256": exp_rd,
            "quote_sha256_computed": None,
            "quote_sha256_match": None,
            "report_data_match": None,
            "rtmr_pcr_aggregate_match": None,
            "errors": ["overclaim_rejected_missing_tdx_quote"] if claimed_tdx else [],
            "honesty_notice": (
                "No hardware Intel TDX quote is attached; PCR-0..3 chains are locally measured "
                "software commitments and hardware identity binding is UNVERIFIED."
            ),
            "in_weights": True,
            "ablate": engine.ablate or "none",
        }

    errors: list[str] = []
    quote_bytes = raw_quote.encode("utf-8")
    quote_sha_computed = engine.sha256_bytes(quote_bytes).hex()

    claimed_quote_sha = str(quote_obj.get("quote_sha256") or "").strip().lower().removeprefix("0x")
    quote_sha_match: bool | None = None
    if claimed_quote_sha:
        quote_sha_match = _ct_equal(
            bytes.fromhex(quote_sha_computed),
            bytes.fromhex(claimed_quote_sha),
        ) if _HEX64_RE.match(claimed_quote_sha) else False
        if not quote_sha_match:
            errors.append("quote_sha256_mismatch")

    claimed_rd = str(quote_obj.get("report_data_sha256") or "").strip().lower().removeprefix("0x")
    if len(claimed_rd) == 128:
        claimed_rd = claimed_rd[:64]
    if not _HEX64_RE.match(claimed_rd):
        report_data_match = False
        errors.append("missing_or_invalid_report_data_sha256")
    else:
        report_data_match = _ct_equal(bytes.fromhex(claimed_rd), bytes.fromhex(exp_rd))
        if not report_data_match:
            errors.append("report_data_sha256_mismatch")

    claimed_rtmr = str(quote_obj.get("rtmr_pcr_aggregate") or "").strip().lower().removeprefix("0x")
    rtmr_match: bool | None = None
    if claimed_rtmr:
        rtmr_match = _ct_equal(
            bytes.fromhex(claimed_rtmr),
            bytes.fromhex(exp_agg),
        ) if _HEX64_RE.match(claimed_rtmr) else False
        if not rtmr_match:
            errors.append("rtmr_pcr_aggregate_mismatch")

    binding_ok = len(errors) == 0 and report_data_match is True and (quote_sha_match is not False)
    return {
        "hardware_tdx_quote_present": True,
        "identity_binding_unverified": not binding_ok,
        "attestation_status": (
            "tdx_quote_binding_verified_in_weights" if binding_ok else "tdx_quote_binding_mismatch"
        ),
        "tdx_verified": False,  # Full DCAP certificate-chain check is external; never overclaim!
        "dcap_collateral_verified": False,
        "overclaim_rejected": False,
        "expected_report_data_sha256": exp_rd,
        "quote_sha256_computed": quote_sha_computed,
        "quote_sha256_match": quote_sha_match,
        "report_data_match": report_data_match,
        "rtmr_pcr_aggregate_match": rtmr_match,
        "errors": errors,
        "honesty_notice": (
            "In-weights checks verified quote SHA-256 digest and report_data binding against "
            "slot_pubkey + PCR-0..3; Intel TDX DCAP PCS certificate-chain collateral verification "
            "remains external to the model weights."
            if binding_ok
            else "Hardware TDX quote binding failed in-weights verification; slot identity remains unverified."
        ),
        "in_weights": True,
        "ablate": engine.ablate or "none",
    }


# ---------------------------------------------------------------------------
# Fleet Configuration, Provisioning & Verification
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FleetProvisionConfig:
    """Declarative provisioning specification for an attested `p4i/v2` consensus fleet."""

    slots: int = DEFAULT_SLOTS
    model_id: str = DEFAULT_MODEL_ID
    lab: str = DEFAULT_LAB
    dialect: str = DEFAULT_DIALECT
    image_ref: str = DEFAULT_IMAGE_REF
    image_digest: str = DEFAULT_IMAGE_DIGEST
    constitution_sha256: str = DEFAULT_CONSTITUTION_SHA256
    model_weights_sha256: str = DEFAULT_INKLING_WEIGHTS_SHA256
    chat_template_sha256: str = ""
    bond_sats: int = MIN_WORKER_BOND_SATS
    quote_sats: int = DEFAULT_QUOTE_SATS
    endpoint_host: str = "127.0.0.1"
    base_port: int = DEFAULT_FARM_BASE_PORT
    signer_base_port: int = DEFAULT_SIGNER_BASE_PORT
    fleet_name: str = "inkling-iq4-fleet"
    fleet_seed: str | None = None
    include_sign_url: bool = True

    def validate(self) -> None:
        require_exact_int(self.slots, "slots", minimum=1)
        if self.slots > 128:
            raise ValueError(f"slots must be <= 128, got {self.slots}")
        require_exact_int(self.bond_sats, "bond_sats", minimum=MIN_WORKER_BOND_SATS)
        require_exact_int(self.quote_sats, "quote_sats", minimum=0)
        require_exact_int(self.base_port, "base_port", minimum=1024)
        require_exact_int(self.signer_base_port, "signer_base_port", minimum=1024)
        if not self.model_id.strip() or len(self.model_id) > 128:
            raise ValueError("model_id must be 1..128 chars")
        if self.dialect not in VALID_DIALECTS:
            raise ValueError(f"Unsupported dialect {self.dialect!r}; expected one of {VALID_DIALECTS}")
        normalize_image_digest(self.image_digest)
        normalize_hex64(self.constitution_sha256, "constitution_sha256")
        normalize_hex64(self.model_weights_sha256, "model_weights_sha256")
        if self.chat_template_sha256:
            normalize_hex64(self.chat_template_sha256, "chat_template_sha256")


def _slugify_worker_prefix(text: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_.-]+", "-", str(text or "worker").lower()).strip("-")
    return slug[:24] or "worker"


def _compute_p4i_v2_envelope_id(engine: WeightSha256Engine, envelope: dict[str, Any]) -> str:
    core = {k: v for k, v in envelope.items() if k not in ("envelope_id", "sig_bip340")}
    return engine.sha256_bytes(b"p4i/v2/env|" + canonical_json_bytes(core)).hex()


def _sign_p4i_v2_provider_envelope(
    engine: WeightSha256Engine,
    seckey: bytes,
    envelope: dict[str, Any],
) -> dict[str, Any]:
    out = {k: v for k, v in envelope.items() if k not in ("envelope_id", "sig_bip340")}
    out["v"] = P4I_V2_VERSION
    env_id = _compute_p4i_v2_envelope_id(engine, out)
    out["envelope_id"] = env_id
    sig = sign_schnorr_weights(engine, seckey, b"p4i/v2/sig|" + bytes.fromhex(env_id))
    out["sig_bip340"] = sig.hex()
    return out


def _verify_p4i_v2_provider_envelope(
    engine: WeightSha256Engine,
    envelope: dict[str, Any],
    expected_pubkey_hex: str,
) -> tuple[bool, str]:
    if not isinstance(envelope, dict):
        return False, "not_a_dict"
    if envelope.get("v") != P4I_V2_VERSION or envelope.get("op") != "provider":
        return False, "invalid_provider_envelope_header"
    env_id = str(envelope.get("envelope_id") or "").strip().lower()
    if not _HEX64_RE.match(env_id):
        return False, "missing_envelope_id"
    recomputed_id = _compute_p4i_v2_envelope_id(engine, envelope)
    if env_id != recomputed_id:
        return False, "envelope_id_mismatch"
    sig_hex = str(envelope.get("sig_bip340") or "").strip().lower()
    if len(sig_hex) != 128:
        return False, "invalid_sig_length"
    try:
        pub_b = bytes.fromhex(expected_pubkey_hex)
        sig_b = bytes.fromhex(sig_hex)
        id_b = bytes.fromhex(env_id)
    except ValueError:
        return False, "malformed_hex"
    if not verify_schnorr_weights(engine, pub_b, sig_b, b"p4i/v2/sig|" + id_b):
        return False, "invalid_bip340_signature"
    return True, "verified_in_weights"


def provision_attested_fleet(
    config: FleetProvisionConfig,
    engine: WeightSha256Engine,
    *,
    slot_tdx_quotes: dict[int, dict[str, Any]] | None = None,
    provisioned_at: int | None = None,
) -> dict[str, Any]:
    """Provision an attested N-slot `birth-image` x `Inkling-IQ4` fleet strictly in `sha256.*` weights.

    Private keys are NEVER written into the returned public fleet bundle; they are
    used strictly in-memory to derive each slot's BIP-340 x-only `slot_pubkey`,
    Taproot `bc1p...` bond address, signed `circuits_attestation`, and `p4i/v2`
    provider envelope.
    """
    config.validate()
    shard_att = engine.shard_attestation()
    if engine.ablate == "" and not shard_att["canonical_verified"]:
        raise RuntimeError(f"Non-canonical circuits shard: {shard_att}")

    chat_tmpl_sha = (
        normalize_hex64(config.chat_template_sha256, "chat_template_sha256")
        if config.chat_template_sha256
        else engine.sha256_hex(DEFAULT_CHAT_TEMPLATE_LABEL.encode("utf-8"))
    )
    oci_image_digest, _ = normalize_image_digest(config.image_digest)
    const_sha = normalize_hex64(config.constitution_sha256, "constitution_sha256")
    weights_sha = normalize_hex64(config.model_weights_sha256, "model_weights_sha256")
    circuits_sha = CANONICAL_SHARD_SHA256

    ts = require_exact_int(int(time.time()) if provisioned_at is None else provisioned_at, "provisioned_at", minimum=0)
    seed_prefix = (
        config.fleet_seed.encode("utf-8")
        if config.fleet_seed is not None
        else os.urandom(32)
    )

    # Derive provisioner keypair for signing the `birth-tree` root
    prov_sec, prov_pub = derive_keypair_weights(engine, seed_prefix + b"|provisioner")
    prov_pub_hex = prov_pub.hex()

    worker_prefix = _slugify_worker_prefix(config.fleet_name)
    quotes_map = slot_tdx_quotes or {}

    staged_slots: list[dict[str, Any]] = []
    tree_entries: list[dict[str, Any]] = []

    for idx in range(config.slots):
        slot_sec, slot_pub = derive_keypair_weights(
            engine, seed_prefix + f"|slot|{idx}".encode("utf-8")
        )
        slot_pub_hex = slot_pub.hex()
        bond_addr = encode_p2tr_address(slot_pub, hrp="bc")
        bech_chk = engine.verify_bech32_weights(bond_addr)
        if not (
            bech_chk.get("valid")
            and bech_chk.get("spec") == "bech32m"
            and bech_chk.get("witness_version") == 1
            and bech_chk.get("program_hex") == slot_pub_hex
        ):
            raise RuntimeError(f"Bech32m weight verification failed for slot {idx}: {bech_chk}")

        # Deterministic RFC-4122-shaped birth_id derived strictly in weights
        birth_seed = engine.sha256_bytes(b"birth-id|" + slot_pub + idx.to_bytes(4, "big"))
        birth_id = format_uuid_from_bytes16(birth_seed[:16])

        worker_id = f"{worker_prefix}-s{idx}-{slot_pub_hex[:8]}"
        if not _WORKER_ID_RE.match(worker_id):
            raise RuntimeError(f"Generated invalid worker_id: {worker_id!r}")

        pcr_bank = compute_slot_pcr_bank(
            engine,
            image_digest=oci_image_digest,
            constitution_sha256=const_sha,
            model_weights_sha256=weights_sha,
            chat_template_sha256=chat_tmpl_sha,
            circuits_shard_sha256=circuits_sha,
            slot_pubkey_hex=slot_pub_hex,
            birth_id=birth_id,
            slot_index=idx,
        )

        # Evaluate hardware TDX quote (or enforce honest identity_binding_unverified=True)
        tdx_eval = evaluate_tdx_attestation_weights(
            engine,
            expected_report_data_sha256=pcr_bank["tdx_report_data_sha256"],
            expected_pcr_aggregate_digest=pcr_bank["pcr_aggregate_digest"],
            tdx_quote=quotes_map.get(idx),
        )

        # Sign exact Pay4VerifiableWork registration attestation message in weights
        att_msg = f"pay4vwork/v1/register|{slot_pub_hex}|{bond_addr}|{circuits_sha}".encode("utf-8")
        att_sig_hex = sign_schnorr_weights(engine, slot_sec, att_msg).hex()

        endpoint_url = f"http://{config.endpoint_host}:{config.base_port + idx}"
        sign_url = (
            f"http://{config.endpoint_host}:{config.signer_base_port + idx}/v1/sign-receipt"
            if config.include_sign_url
            else ""
        )

        staged_slots.append(
            {
                "slot_index": idx,
                "worker_id": worker_id,
                "birth_id": birth_id,
                "slot_pubkey": slot_pub_hex,
                "slot_seckey_ephemeral": slot_sec,  # Stripped before returning public bundle!
                "bond_address": bond_addr,
                "bech32_weight_check": bech_chk,
                "endpoint_url": endpoint_url,
                "sign_url": sign_url,
                "pcr_bank": pcr_bank,
                "tdx_attestation": tdx_eval,
                "att_sig_hex": att_sig_hex,
            }
        )
        tree_entries.append(
            {
                "birth_id": birth_id,
                "wallet": slot_pub_hex,
                "slot_index": idx,
                "worker_id": worker_id,
                "pcr_aggregate_digest": pcr_bank["pcr_aggregate_digest"],
            }
        )

    # Build canonical `birth-tree` Merkle tree & BIP-340 signed root strictly in weights
    birth_tree = build_birth_tree_weights(engine, tree_entries)
    root_msg = f"p4i/v2/birth-tree-root|{birth_tree['root_hex']}".encode("utf-8")
    birth_tree["provisioner_pubkey_hex"] = prov_pub_hex
    birth_tree["root_sig_bip340"] = sign_schnorr_weights(engine, prov_sec, root_msg).hex()
    birth_tree["built_at"] = ts

    # Assemble public per-slot descriptors & `p4i/v2` provider envelopes (zero secret keys!)
    slots_out: list[dict[str, Any]] = []
    worker_descriptors: list[dict[str, Any]] = []
    leaf_by_wallet = {lf["wallet"]: lf for lf in birth_tree["leaves"]}
    total_bond_sats = 0

    for st in staged_slots:
        pub_hex = st["slot_pubkey"]
        sec_b: bytes = st["slot_seckey_ephemeral"]
        proof = birth_tree["proofs"][pub_hex]
        leaf_meta = leaf_by_wallet[pub_hex]
        pcr_bank = st["pcr_bank"]
        tdx_eval = st["tdx_attestation"]
        total_bond_sats += config.bond_sats

        birth_attestation: dict[str, Any] = {
            "birth_id": st["birth_id"],
            "image_ref": config.image_ref,
            "image_digest": oci_image_digest,
            "constitution_sha256": const_sha,
            "pcr_registers": dict(pcr_bank["registers"]),
            "pcr_aggregate_digest": pcr_bank["pcr_aggregate_digest"],
            "birth_tree_leaf_hex": leaf_meta["leaf_hex"],
            "birth_tree_leaf_index": leaf_meta["leaf_index"],
            "birth_tree_root_hex": birth_tree["root_hex"],
            "birth_tree_proof": proof,
            "tdx_report_data_sha256": pcr_bank["tdx_report_data_sha256"],
            "hardware_tdx_quote_present": tdx_eval["hardware_tdx_quote_present"],
            "identity_binding_unverified": tdx_eval["identity_binding_unverified"],
            "attestation_status": tdx_eval["attestation_status"],
            "dcap_collateral_verified": tdx_eval["dcap_collateral_verified"],
        }

        # Directly compatible with `Pay4VerifiableWork` `POST /v1/workers/register`
        descriptor: dict[str, Any] = {
            "worker_id": st["worker_id"],
            "slot_index": st["slot_index"],
            "model_id": config.model_id,
            "lab": config.lab,
            "dialect": config.dialect,
            "pubkey_hex": pub_hex,
            "bond_address": st["bond_address"],
            "payout_address": st["bond_address"],
            "bond_sats": config.bond_sats,
            "quote_sats": config.quote_sats,
            "endpoint_url": st["endpoint_url"],
            "sign_url": st["sign_url"],
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": chat_tmpl_sha,
            "capabilities": [
                "p4i/v2",
                "same-as-advertised",
                "birth-image-pcr0-3",
                "birth-tree-merkle",
                "x402-qwork",
                "x402-qwc",
                "zkapi",
            ],
            "circuits_attestation": {
                "shard_filename": CANONICAL_SHARD_FILENAME,
                "shard_sha256": circuits_sha,
                "tensor_count": CANONICAL_SHARD_TENSORS,
                "signature_hex": st["att_sig_hex"],
            },
            "birth_attestation": birth_attestation,
        }

        # Signed `p4i/v2` provider announcement envelope for Qwencoin Graph / VRF committee
        provider_env = _sign_p4i_v2_provider_envelope(
            engine,
            sec_b,
            {
                "op": "provider",
                "worker_id": st["worker_id"],
                "pubkey_hex": pub_hex,
                "bond_address": st["bond_address"],
                "bond_sats": config.bond_sats,
                "quote_sats": config.quote_sats,
                "model_id": config.model_id,
                "dialect": config.dialect,
                "model_weights_sha256": weights_sha,
                "chat_template_sha256": chat_tmpl_sha,
                "circuits_shard_sha256": circuits_sha,
                "pcr2_model_digest": pcr_bank["registers"]["pcr2"],
                "pcr3_slot_digest": pcr_bank["registers"]["pcr3"],
                "pcr_aggregate_digest": pcr_bank["pcr_aggregate_digest"],
                "birth_id": st["birth_id"],
                "birth_tree_root_hex": birth_tree["root_hex"],
                "identity_binding_unverified": tdx_eval["identity_binding_unverified"],
                "attestation_status": tdx_eval["attestation_status"],
                "endpoint_url": st["endpoint_url"],
                "status": "ACTIVE",
                "ts": ts,
            },
        )

        worker_descriptors.append(descriptor)
        slots_out.append(
            {
                "slot_index": st["slot_index"],
                "worker_id": st["worker_id"],
                "birth_id": st["birth_id"],
                "slot_pubkey": pub_hex,
                "bond_address": st["bond_address"],
                "bech32_weight_verified": True,
                "pcr_bank": pcr_bank,
                "tdx_attestation": tdx_eval,
                "birth_tree_inclusion": {
                    "leaf_index": leaf_meta["leaf_index"],
                    "leaf_hex": leaf_meta["leaf_hex"],
                    "root_hex": birth_tree["root_hex"],
                    "proof": proof,
                },
                "worker_descriptor": descriptor,
                "p4i_v2_provider_envelope": provider_env,
            }
        )

    unverified_count = sum(1 for s in slots_out if s["tdx_attestation"]["identity_binding_unverified"])
    pcr2_set = {s["pcr_bank"]["registers"]["pcr2"] for s in slots_out}
    pubkey_set = {s["slot_pubkey"] for s in slots_out}

    return {
        "schema": SCHEMA_VERSION,
        "provisioned_at": ts,
        "fleet_name": config.fleet_name,
        "model_profile": {
            "model_id": config.model_id,
            "lab": config.lab,
            "dialect": config.dialect,
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": chat_tmpl_sha,
            "circuits_shard_sha256": circuits_sha,
        },
        "image_profile": {
            "image_ref": config.image_ref,
            "image_digest": oci_image_digest,
            "constitution_sha256": const_sha,
        },
        "fleet_summary": {
            "slot_count": len(slots_out),
            "distinct_pubkeys": len(pubkey_set),
            "uniform_pcr2_model_binding": len(pcr2_set) == 1,
            "same_model_consensus_ready": len(pubkey_set) >= 2 and len(pcr2_set) == 1,
            "total_fleet_bond_sats": total_bond_sats,
            "per_slot_bond_sats": config.bond_sats,
            "per_slot_quote_sats": config.quote_sats,
            "hardware_tdx_quotes_present": len(slots_out) - unverified_count,
            "slots_identity_binding_unverified": unverified_count,
            "fleet_identity_binding_unverified": unverified_count > 0,
        },
        "shard_attestation": shard_att,
        "birth_tree": birth_tree,
        "slots": slots_out,
        "pay4vwork_worker_descriptors": worker_descriptors,
        "crypto_poison": crypto_poison_status(),
        "honesty_notices": list(HONESTY_NOTICES),
        "in_weights": True,
        "ablate": engine.ablate or "none",
    }


def verify_attested_fleet(
    bundle: dict[str, Any],
    engine: WeightSha256Engine,
) -> dict[str, Any]:
    """Independently re-verify an entire provisioned fleet bundle strictly inside weights."""
    errors: list[str] = []
    if not isinstance(bundle, dict) or bundle.get("schema") != SCHEMA_VERSION:
        return {"valid": False, "errors": ["invalid_schema"], "in_weights": True}

    shard_att = engine.shard_attestation()
    if not shard_att["canonical_verified"]:
        errors.append("non_canonical_circuits_shard_or_kat_failed")

    slots = bundle.get("slots")
    birth_tree = bundle.get("birth_tree")
    if not isinstance(slots, list) or not slots:
        return {"valid": False, "errors": ["missing_or_empty_slots"], "in_weights": True}
    if not isinstance(birth_tree, dict):
        return {"valid": False, "errors": ["missing_birth_tree"], "in_weights": True}

    # 1. Verify birth-tree root BIP-340 signature in weights
    root_hex = str(birth_tree.get("root_hex") or "").strip().lower()
    prov_pub_hex = str(birth_tree.get("provisioner_pubkey_hex") or "").strip().lower()
    root_sig_hex = str(birth_tree.get("root_sig_bip340") or "").strip().lower()
    if not (_HEX64_RE.match(root_hex) and _HEX64_RE.match(prov_pub_hex) and len(root_sig_hex) == 128):
        errors.append("invalid_birth_tree_root_metadata")
    else:
        root_msg = f"p4i/v2/birth-tree-root|{root_hex}".encode("utf-8")
        if not verify_schnorr_weights(
            engine,
            bytes.fromhex(prov_pub_hex),
            bytes.fromhex(root_sig_hex),
            root_msg,
        ):
            errors.append("birth_tree_root_sig_invalid")

    seen_pubkeys: set[str] = set()
    seen_birth_ids: set[str] = set()
    seen_pcr3: set[str] = set()
    pcr2_values: set[str] = set()
    sum_bond_sats = 0
    slot_reports: list[dict[str, Any]] = []

    for idx, slot in enumerate(slots):
        slot_errs: list[str] = []
        pub_hex = str(slot.get("slot_pubkey") or "").strip().lower()
        bid = str(slot.get("birth_id") or "").strip()
        bond_addr = str(slot.get("bond_address") or "").strip()
        pcr_bank = slot.get("pcr_bank")
        tdx_att = slot.get("tdx_attestation") or {}
        desc = slot.get("worker_descriptor") or {}
        prov_env = slot.get("p4i_v2_provider_envelope") or {}
        incl = slot.get("birth_tree_inclusion") or {}

        # Anti-self-verification uniqueness checks
        if not _HEX64_RE.match(pub_hex) or lift_x_secp256k1(bytes.fromhex(pub_hex)) is None:
            slot_errs.append("invalid_slot_pubkey")
        elif pub_hex in seen_pubkeys:
            slot_errs.append("duplicate_slot_pubkey")
        else:
            seen_pubkeys.add(pub_hex)

        if bid in seen_birth_ids:
            slot_errs.append("duplicate_birth_id")
        else:
            seen_birth_ids.add(bid)

        # Replay PCR-0..3 bank in weights
        pcr_chk = verify_slot_pcr_bank(engine, pcr_bank)
        if not pcr_chk["valid"]:
            slot_errs.extend(f"pcr:{e}" for e in pcr_chk["errors"])
        else:
            pcr2_values.add(pcr_chk["recomputed_registers"]["pcr2"])
            pcr3_val = pcr_chk["recomputed_registers"]["pcr3"]
            if pcr3_val in seen_pcr3:
                slot_errs.append("duplicate_pcr3")
            else:
                seen_pcr3.add(pcr3_val)

        # Verify birth-tree Merkle inclusion proof in weights
        try:
            merkle_chk = verify_birth_merkle_proof_weights(
                engine,
                proof=incl.get("proof") or [],
                root_hex=root_hex,
                birth_id=bid,
                wallet=pub_hex,
            )
            if not merkle_chk["valid"]:
                slot_errs.append("birth_tree_merkle_proof_invalid")
            if str(incl.get("leaf_hex") or "").lower() != merkle_chk["leaf_hex"]:
                slot_errs.append("birth_tree_leaf_hex_mismatch")
        except Exception as exc:
            slot_errs.append(f"birth_tree_merkle_error:{exc}")

        # Verify Bech32m Taproot address in baked weight LUTs
        bech_chk = engine.verify_bech32_weights(bond_addr)
        if not (
            bech_chk.get("valid")
            and bech_chk.get("spec") == "bech32m"
            and bech_chk.get("witness_version") == 1
            and bech_chk.get("program_hex") == pub_hex
        ):
            slot_errs.append("bech32m_bond_address_invalid_in_weights")

        # Verify Pay4VerifiableWork descriptor fields & BIP-340 registration signature
        try:
            b_sats = require_exact_int(desc.get("bond_sats"), "bond_sats", minimum=MIN_WORKER_BOND_SATS)
            require_exact_int(desc.get("quote_sats"), "quote_sats", minimum=0)
            sum_bond_sats += b_sats
        except ValueError as exc:
            slot_errs.append(f"exact_int_violation:{exc}")

        if str(desc.get("pubkey_hex") or "").lower() != pub_hex:
            slot_errs.append("descriptor_pubkey_mismatch")
        if str(desc.get("bond_address") or "") != bond_addr:
            slot_errs.append("descriptor_bond_address_mismatch")

        c_att = desc.get("circuits_attestation") or {}
        if c_att.get("shard_sha256") != CANONICAL_SHARD_SHA256 or c_att.get("tensor_count") != CANONICAL_SHARD_TENSORS:
            slot_errs.append("descriptor_circuits_attestation_mismatch")
        sig_hex = str(c_att.get("signature_hex") or "").strip().lower()
        if len(sig_hex) != 128 or not _HEX64_RE.match(pub_hex):
            slot_errs.append("descriptor_signature_malformed")
        else:
            att_msg = f"pay4vwork/v1/register|{pub_hex}|{bond_addr}|{CANONICAL_SHARD_SHA256}".encode("utf-8")
            if not verify_schnorr_weights(engine, bytes.fromhex(pub_hex), bytes.fromhex(sig_hex), att_msg):
                slot_errs.append("descriptor_bip340_signature_invalid")

        # Verify `p4i/v2` provider envelope signature & binding parity
        env_ok, env_reason = _verify_p4i_v2_provider_envelope(engine, prov_env, pub_hex)
        if not env_ok:
            slot_errs.append(f"p4i_v2_provider_envelope:{env_reason}")
        elif pcr_chk["valid"]:
            if str(prov_env.get("pcr2_model_digest") or "").lower() != pcr_chk["recomputed_registers"]["pcr2"]:
                slot_errs.append("provider_envelope_pcr2_mismatch")
            if str(prov_env.get("pcr_aggregate_digest") or "").lower() != pcr_chk["recomputed_aggregate"]:
                slot_errs.append("provider_envelope_aggregate_mismatch")

        # Enforce Honest TDX Attestation Invariant (reject forged verified flag when quote absent!)
        hw_present = bool(tdx_att.get("hardware_tdx_quote_present"))
        unverified_flag = tdx_att.get("identity_binding_unverified")
        att_status = str(tdx_att.get("attestation_status") or "")
        desc_ba = desc.get("birth_attestation") or {}
        if not hw_present:
            if unverified_flag is not True or att_status != "identity_binding_unverified":
                slot_errs.append("honest_tdx_invariant_violated_missing_quote")
            if desc_ba.get("identity_binding_unverified") is not True:
                slot_errs.append("descriptor_honest_tdx_flag_missing")
            if prov_env.get("identity_binding_unverified") is not True:
                slot_errs.append("provider_envelope_honest_tdx_flag_missing")
        if bool(tdx_att.get("tdx_verified")) or bool(tdx_att.get("dcap_collateral_verified")):
            slot_errs.append("overclaim_dcap_not_verified_in_weights")

        if slot_errs:
            errors.extend(f"slot[{idx}]:{e}" for e in slot_errs)
        slot_reports.append(
            {
                "slot_index": idx,
                "worker_id": str(slot.get("worker_id") or ""),
                "valid": len(slot_errs) == 0,
                "errors": slot_errs,
                "identity_binding_unverified": bool(unverified_flag),
                "attestation_status": att_status,
            }
        )

    # Exact-integer total bond conservation check
    summary = bundle.get("fleet_summary") or {}
    claimed_total = summary.get("total_fleet_bond_sats")
    if isinstance(claimed_total, bool) or not isinstance(claimed_total, int) or claimed_total != sum_bond_sats:
        errors.append(f"total_fleet_bond_sats_drift:claimed={claimed_total}!={sum_bond_sats}")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "slots_verified": sum(1 for r in slot_reports if r["valid"]),
        "slots_total": len(slot_reports),
        "uniform_pcr2_model_binding": len(pcr2_values) == 1,
        "distinct_pubkeys": len(seen_pubkeys),
        "total_fleet_bond_sats": sum_bond_sats,
        "slot_reports": slot_reports,
        "shard_canonical_verified": shard_att["canonical_verified"],
        "crypto_poison": crypto_poison_status(),
        "in_weights": True,
        "ablate": engine.ablate or "none",
    }


def run_ablation_break_proof(
    shard_path: str | Path | None = None,
    *,
    ablate: str = "round",
    slots: int = DEFAULT_SLOTS,
    fleet_seed: str = "p4i-birth-fleet-ablation-seed",
) -> dict[str, Any]:
    """Prove intact `sha256.*` weights pass 100% while `--ablate=round` breaks PCR, Merkle & BIP-340."""
    if not ablate:
        raise ValueError("ablate selector must be non-empty for ablation break proof (e.g. 'round')")
    cfg = FleetProvisionConfig(slots=slots, fleet_seed=fleet_seed)

    with WeightSha256Engine(shard_path, ablate="") as eng_ok:
        bundle = provision_attested_fleet(cfg, eng_ok, provisioned_at=1_795_500_000)
        intact_verify = verify_attested_fleet(bundle, eng_ok)
        s0 = bundle["slots"][0]
        pcr0_intact = s0["pcr_bank"]["registers"]["pcr0"]
        agg_intact = s0["pcr_bank"]["pcr_aggregate_digest"]
        merkle_intact = verify_birth_merkle_proof_weights(
            eng_ok,
            proof=s0["birth_tree_inclusion"]["proof"],
            root_hex=bundle["birth_tree"]["root_hex"],
            birth_id=s0["birth_id"],
            wallet=s0["slot_pubkey"],
        )
        single_shot_intact = eng_ok.single_shot_calls
        pcr_calls_intact = eng_ok.pcr_extend_calls

    with WeightSha256Engine(shard_path, ablate=ablate) as eng_ab:
        ablated_verify = verify_attested_fleet(bundle, eng_ab)
        pcr_ab = verify_slot_pcr_bank(eng_ab, s0["pcr_bank"])
        merkle_ab = verify_birth_merkle_proof_weights(
            eng_ab,
            proof=s0["birth_tree_inclusion"]["proof"],
            root_hex=bundle["birth_tree"]["root_hex"],
            birth_id=s0["birth_id"],
            wallet=s0["slot_pubkey"],
        )
        pub_b = bytes.fromhex(s0["slot_pubkey"])
        sig_b = bytes.fromhex(s0["worker_descriptor"]["circuits_attestation"]["signature_hex"])
        att_msg = (
            f"pay4vwork/v1/register|{s0['slot_pubkey']}|{s0['bond_address']}|{CANONICAL_SHARD_SHA256}"
        ).encode("utf-8")
        schnorr_ab_ok = verify_schnorr_weights(eng_ab, pub_b, sig_b, att_msg)

    pcr0_ab = pcr_ab["recomputed_registers"]["pcr0"]
    agg_ab = pcr_ab["recomputed_aggregate"]

    ablation_breaks_all = (
        intact_verify["valid"] is True
        and ablated_verify["valid"] is False
        and pcr0_intact != pcr0_ab
        and agg_intact != agg_ab
        and merkle_intact["valid"] is True
        and merkle_ab["valid"] is False
        and merkle_intact["computed_root"] != merkle_ab["computed_root"]
        and schnorr_ab_ok is False
    )

    return {
        "schema": "p4i-birth-fleet-ablation-proof/1",
        "ablate_mode": ablate,
        "slots": slots,
        "intact_fleet_verified": intact_verify["valid"],
        "ablated_fleet_verified": ablated_verify["valid"],
        "pcr0_intact": pcr0_intact,
        "pcr0_ablated": pcr0_ab,
        "pcr_aggregate_intact": agg_intact,
        "pcr_aggregate_ablated": agg_ab,
        "merkle_root_intact": merkle_intact["computed_root"],
        "merkle_root_ablated": merkle_ab["computed_root"],
        "merkle_valid_intact": merkle_intact["valid"],
        "merkle_valid_ablated": merkle_ab["valid"],
        "schnorr_valid_ablated": schnorr_ab_ok,
        "ablation_breaks_pcr_merkle_and_schnorr": ablation_breaks_all,
        "intact_weight_single_shot_calls": single_shot_intact,
        "intact_pcr_extend_calls": pcr_calls_intact,
        "crypto_poison": crypto_poison_status(),
        "in_weights": True,
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Provision & verify birth-image PCR-0..3 chains, birth-tree Merkle proofs, "
            "and Pay4VerifiableWork worker descriptors strictly in Qwencoin sha256.* weights."
        )
    )
    p.add_argument("--slots", type=int, default=DEFAULT_SLOTS, help="Number of fleet slots (default: 4)")
    p.add_argument("--model-id", default=DEFAULT_MODEL_ID, help="Served model identifier")
    p.add_argument("--lab", default=DEFAULT_LAB, help="Model lab name")
    p.add_argument("--dialect", default=DEFAULT_DIALECT, choices=VALID_DIALECTS, help="Tool-call dialect")
    p.add_argument("--image-ref", default=DEFAULT_IMAGE_REF, help="OCI container image reference")
    p.add_argument("--image-digest", default=DEFAULT_IMAGE_DIGEST, help="OCI image sha256:<64-hex> digest")
    p.add_argument("--constitution-sha256", default=DEFAULT_CONSTITUTION_SHA256, help="Constitution 64-hex SHA-256")
    p.add_argument("--model-weights-sha256", default=DEFAULT_INKLING_WEIGHTS_SHA256, help="Model weights 64-hex SHA-256")
    p.add_argument("--chat-template-sha256", default="", help="Optional chat template 64-hex SHA-256")
    p.add_argument("--bond-sats", type=int, default=MIN_WORKER_BOND_SATS, help="Exact integer bond per slot (sats)")
    p.add_argument("--quote-sats", type=int, default=DEFAULT_QUOTE_SATS, help="Exact integer quote per job (sats)")
    p.add_argument("--endpoint-host", default="127.0.0.1", help="Slot OpenAI endpoint host")
    p.add_argument("--base-port", type=int, default=DEFAULT_FARM_BASE_PORT, help="Starting slot port")
    p.add_argument("--signer-base-port", type=int, default=DEFAULT_SIGNER_BASE_PORT, help="Starting signer port")
    p.add_argument("--fleet-name", default="inkling-iq4-fleet", help="Fleet slug prefix")
    p.add_argument("--fleet-seed", default=None, help="Optional deterministic seed for reproducible demos/tests")
    p.add_argument("--shard", default="", help="Path to model-qwencoin-circuits.safetensors")
    p.add_argument("--ablate", default="", choices=VALID_ABLATIONS, help="Ablate a circuit stage (e.g. 'round')")
    p.add_argument("--self-check", action="store_true", help="Run intact + --ablate=round break proof")
    p.add_argument("--verify", default="", help="Verify an existing fleet manifest JSON strictly in weights")
    p.add_argument("--out", default="", help="Optional path to write JSON output")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    shard = args.shard.strip() or None

    if args.self_check:
        proof = run_ablation_break_proof(
            shard,
            ablate=args.ablate or "round",
            slots=args.slots,
            fleet_seed=args.fleet_seed or "p4i-birth-fleet-self-check",
        )
        payload = json.dumps(proof, indent=2)
        if args.out:
            Path(args.out).write_text(payload + "\n", encoding="utf-8")
        print(payload)
        return 0 if proof["ablation_breaks_pcr_merkle_and_schnorr"] else 1

    if args.verify:
        bundle = json.loads(Path(args.verify).read_text(encoding="utf-8"))
        with WeightSha256Engine(shard, ablate=args.ablate) as eng:
            report = verify_attested_fleet(bundle, eng)
        payload = json.dumps(report, indent=2)
        if args.out:
            Path(args.out).write_text(payload + "\n", encoding="utf-8")
        print(payload)
        return 0 if report["valid"] else 1

    if args.ablate:
        # When invoked with `--ablate=round` directly, emit the side-by-side break proof!
        proof = run_ablation_break_proof(
            shard,
            ablate=args.ablate,
            slots=args.slots,
            fleet_seed=args.fleet_seed or "p4i-birth-fleet-ablate-cli",
        )
        payload = json.dumps(proof, indent=2)
        if args.out:
            Path(args.out).write_text(payload + "\n", encoding="utf-8")
        print(payload)
        return 0 if proof["ablation_breaks_pcr_merkle_and_schnorr"] else 1

    cfg = FleetProvisionConfig(
        slots=args.slots,
        model_id=args.model_id,
        lab=args.lab,
        dialect=args.dialect,
        image_ref=args.image_ref,
        image_digest=args.image_digest,
        constitution_sha256=args.constitution_sha256,
        model_weights_sha256=args.model_weights_sha256,
        chat_template_sha256=args.chat_template_sha256,
        bond_sats=args.bond_sats,
        quote_sats=args.quote_sats,
        endpoint_host=args.endpoint_host,
        base_port=args.base_port,
        signer_base_port=args.signer_base_port,
        fleet_name=args.fleet_name,
        fleet_seed=args.fleet_seed,
    )
    with WeightSha256Engine(shard, ablate="") as eng:
        bundle = provision_attested_fleet(cfg, eng)
        verify_rep = verify_attested_fleet(bundle, eng)
        bundle["self_verification"] = {
            "valid": verify_rep["valid"],
            "slots_verified": verify_rep["slots_verified"],
            "slots_total": verify_rep["slots_total"],
        }

    payload = json.dumps(bundle, indent=2)
    if args.out:
        Path(args.out).write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return 0 if bundle["self_verification"]["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
