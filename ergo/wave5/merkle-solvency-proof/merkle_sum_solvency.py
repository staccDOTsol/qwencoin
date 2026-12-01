#!/usr/bin/env python3
"""Weight-Resident Maxwell-Style Merkle-Sum Tree Proof of Solvency.

Computes EVERY cryptographic hash (leaves, padding leaves, internal nodes, and
solvency attestation commitments; every preimage strictly <= 120 bytes) via
`ErgoQwencoinWeights.sha256_bytes()` on `model-qwencoin-circuits.safetensors`
with ZERO `hashlib` or external cryptographic libraries.

All reserve-backed Net Asset Value (NAV) solvency invariants are evaluated with
exact integer and rational arithmetic (`int` and `fractions.Fraction`, ZERO
floating-point math):
  (a) Supply conservation: `root_sum == reported_total_supply` (`supply_drift == 0`).
  (b) Reserve backing:     `backing_reserves >= Fraction(root_sum) * nav_floor`.
  (c) Offline holder inclusion: `verify_inclusion(account_id, balance, proof,
      root_hash, root_sum)` succeeds strictly inside the model's weight circuit.
  (d) Adversarial rejection: negative balances, negative sibling sums, uint64
      wrap-around, split-tree sibling equivocation, hidden liabilities, float
      inputs, and 1-satoshi inflation or reserve shortfalls fail verification.
  (e) Causal weight dependence: `--ablate=feed` disables the `sha256.feed`
      sparse weight stage and proves solvency verification breaks completely.
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any, Sequence

# ---------------------------------------------------------------------------
# Dynamic relative discovery of repo runtime & circuits shard (zero local paths)
# ---------------------------------------------------------------------------
_THIS_DIR = Path(__file__).resolve().parent


def _discover_repo_root() -> Path:
    for candidate in (_THIS_DIR, *_THIS_DIR.parents):
        if (candidate / "qwencoin_ergo_runtime.py").is_file():
            return candidate
    return _THIS_DIR.parents[1] if len(_THIS_DIR.parents) >= 2 else _THIS_DIR


_REPO_ROOT = _discover_repo_root()
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402

# ---------------------------------------------------------------------------
# Protocol Constants & Domain Separation Tags (every preimage <= 120 bytes)
# ---------------------------------------------------------------------------
MAX_UINT64: int = (1 << 64) - 1
SHA256_MAX_BYTES: int = 120
LEAF_NONCE_BYTES: int = 16
INLINE_ACCOUNT_ID_MAX_BYTES: int = 72

LEAF_DOMAIN: bytes = b"QWC_MST_LEAF_V1:"   # 16 B
NODE_DOMAIN: bytes = b"QWC_MST_NODE_V1:"   # 16 B
PAD_DOMAIN: bytes = b"QWC_MST_PAD0_V1:"    # 16 B
ACCT_DOMAIN: bytes = b"QWC_MST_ACCT_V1:"   # 16 B
EMPTY_DOMAIN: bytes = b"QWC_MST_ZERO_V1:"  # 16 B
STMT_DOMAIN: bytes = b"QWC_MST_STMT_V1:"   # 16 B
RSRV_DOMAIN: bytes = b"QWC_MST_RSRV_V1:"   # 16 B
NONCE_DOMAIN: bytes = b"QWC_MST_SALT_V1:"  # 16 B

# Embedded NIST FIPS 180-4 SHA-256 sanity vectors (hex literals, zero external crypto)
NIST_EMPTY_SHA256: str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
NIST_ABC_SHA256: str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

VALID_ABLATIONS: tuple[str, ...] = ("", "feed", "pad", "schedule", "round", "all")

_DEFAULT_WEIGHTS_CACHE: dict[tuple[str, str], ErgoQwencoinWeights] = {}


def default_shard_path() -> Path:
    """Locate `model-qwencoin-circuits.safetensors` relative to repo or env override."""
    env_override = os.environ.get("ERGO_QWENCOIN_SHARD", "").strip()
    if env_override:
        p = Path(env_override)
        if p.is_file():
            return p.resolve()
    candidates = [
        _REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors",
        _REPO_ROOT / "model-qwencoin-circuits.safetensors",
        _THIS_DIR / "model-qwencoin-circuits.safetensors",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand.resolve()
    return candidates[0]


def load_weights(
    shard_path: Path | str | None = None,
    *,
    ablate: str = "",
    use_cache: bool = True,
) -> ErgoQwencoinWeights:
    """Load `ErgoQwencoinWeights` from the unified circuits safetensors shard."""
    if ablate not in VALID_ABLATIONS:
        raise ValueError(f"Unsupported ablation selector {ablate!r}; expected one of {VALID_ABLATIONS}")
    resolved = Path(shard_path).resolve(strict=True) if shard_path is not None else default_shard_path().resolve(strict=True)
    key = (str(resolved), ablate)
    if use_cache and key in _DEFAULT_WEIGHTS_CACHE:
        return _DEFAULT_WEIGHTS_CACHE[key]
    eng = ErgoQwencoinWeights(resolved, ablate=ablate)
    if use_cache:
        _DEFAULT_WEIGHTS_CACHE[key] = eng
    return eng


# ---------------------------------------------------------------------------
# Strict Exact Integer & Rational Helpers (ZERO float)
# ---------------------------------------------------------------------------
def _ct_bytes_equal(a: bytes, b: bytes) -> bool:
    """Constant-time byte equality without external crypto libraries."""
    if len(a) != len(b):
        return False
    acc = 0
    for x, y in zip(a, b):
        acc |= x ^ y
    return acc == 0


def require_exact_uint64(value: Any, name: str) -> int:
    """Validate an exact non-negative 64-bit integer; reject bool, float, negatives, overflow."""
    if isinstance(value, bool) or isinstance(value, float) or not isinstance(value, int):
        raise TypeError(f"{name} must be an exact int (bool and float forbidden), got {type(value).__name__}")
    if value < 0:
        raise ValueError(f"{name} must be non-negative (negative value rejected): {value}")
    if value > MAX_UINT64:
        raise ValueError(f"{name} exceeds uint64 ceiling ({MAX_UINT64}): {value}")
    return value


def require_exact_fraction(value: Any, name: str, *, allow_zero: bool = True) -> Fraction:
    """Validate an exact non-negative rational (`int`, `Fraction`, or rational `str`); reject float/bool."""
    if isinstance(value, bool) or isinstance(value, float):
        raise TypeError(f"{name} must be exact int/Fraction/str (float and bool forbidden), got {type(value).__name__}")
    if isinstance(value, Fraction):
        frac = value
    elif isinstance(value, int):
        frac = Fraction(value, 1)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError(f"{name} string must be non-empty")
        try:
            frac = Fraction(text)
        except (ValueError, ZeroDivisionError) as exc:
            raise ValueError(f"Invalid rational string for {name}: {value!r}") from exc
    elif isinstance(value, dict) and "num" in value and "den" in value:
        num = value["num"]
        den = value["den"]
        if (
            isinstance(num, bool)
            or isinstance(den, bool)
            or not isinstance(num, int)
            or not isinstance(den, int)
        ):
            raise TypeError(f"{name} rational dict requires exact integer num/den")
        if den <= 0:
            raise ValueError(f"{name} rational denominator must be positive")
        frac = Fraction(num, den)
    else:
        raise TypeError(f"{name} must be int, Fraction, or exact rational string, got {type(value).__name__}")

    if frac < 0 or (not allow_zero and frac == 0):
        cmp_label = "strictly positive" if not allow_zero else "non-negative"
        raise ValueError(f"{name} must be {cmp_label}, got {frac}")
    return frac


def fraction_to_exact_dict(value: Fraction) -> dict[str, Any]:
    """Serialize a `Fraction` losslessly with exact integer numerator/denominator (zero float)."""
    return {
        "num": value.numerator,
        "den": value.denominator,
        "exact": f"{value.numerator}/{value.denominator}",
    }


def fraction_to_fixed_decimal(value: Fraction, places: int = 8) -> str:
    """Format a `Fraction` to truncated fixed-point decimal strictly via exact integer division."""
    if isinstance(places, bool) or not isinstance(places, int) or places < 0:
        raise ValueError("places must be a non-negative integer")
    sign = "-" if value < 0 else ""
    abs_val = -value if value < 0 else value
    scale = 10 ** places
    scaled_int = (abs_val.numerator * scale) // abs_val.denominator
    whole, frac_part = divmod(scaled_int, scale)
    if places == 0:
        return f"{sign}{whole}"
    return f"{sign}{whole}.{frac_part:0{places}d}"


# ---------------------------------------------------------------------------
# Weight-Resident Cryptographic Primitives (ALL preimages <= 120 bytes)
# ---------------------------------------------------------------------------
def _weight_sha256_bounded(weights: ErgoQwencoinWeights, data: bytes) -> bytes:
    """Invoke `ErgoQwencoinWeights.sha256_bytes()` with strict `<= 120 B` guard."""
    if len(data) > SHA256_MAX_BYTES:
        raise ValueError(f"Weight-resident SHA-256 preimage exceeds {SHA256_MAX_BYTES} B: got {len(data)} B")
    return weights.sha256_bytes(data)


def hash_arbitrary_in_weights(weights: ErgoQwencoinWeights, domain16: bytes, payload: bytes) -> bytes:
    """Domain-separated weight-resident SHA-256 over arbitrary-length bytes in <= 120 B blocks."""
    if len(domain16) != 16:
        raise ValueError(f"Expected 16-byte domain tag, got {len(domain16)}")
    if len(payload) <= 92:
        # 16 B domain + 1 B mode + 8 B uint64 len + <= 92 B payload = <= 117 B <= 120 B
        preimage = domain16 + b"\x00" + struct.pack(">Q", len(payload)) + payload
        return _weight_sha256_bounded(weights, preimage)
    # Chunked Merkle-Damgard chaining strictly inside <= 115 B preimages
    acc = _weight_sha256_bounded(weights, domain16 + b"\x01" + struct.pack(">Q", len(payload)))
    for offset in range(0, len(payload), 64):
        chunk = payload[offset : offset + 64]
        # 16 B domain + 1 B mode + 32 B acc + 2 B chunk_len + <= 64 B chunk = <= 115 B <= 120 B
        preimage = domain16 + b"\x02" + acc + struct.pack(">H", len(chunk)) + chunk
        acc = _weight_sha256_bounded(weights, preimage)
    return acc


def derive_leaf_nonce_in_weights(
    weights: ErgoQwencoinWeights,
    tree_salt: bytes,
    leaf_index: int,
    account_id: str,
) -> bytes:
    """Derive a deterministic 16-byte per-leaf blinding nonce strictly in weights."""
    if not tree_salt:
        return b"\x00" * LEAF_NONCE_BYTES
    salt_digest = hash_arbitrary_in_weights(weights, NONCE_DOMAIN, tree_salt)
    acct_digest = hash_arbitrary_in_weights(weights, ACCT_DOMAIN, account_id.encode("utf-8"))
    # 16 B domain + 32 B salt_digest + 32 B acct_digest + 4 B index = 84 B <= 120 B
    preimage = NONCE_DOMAIN + salt_digest + acct_digest + struct.pack(">I", leaf_index)
    return _weight_sha256_bounded(weights, preimage)[:LEAF_NONCE_BYTES]


def build_leaf_preimage(
    weights: ErgoQwencoinWeights,
    account_id: str,
    balance: int,
    leaf_nonce: bytes = b"\x00" * LEAF_NONCE_BYTES,
) -> bytes:
    """Build canonical <= 120 B leaf preimage binding (domain, account_id, nonce, uint64 balance)."""
    if not isinstance(account_id, str) or not account_id:
        raise ValueError("account_id must be a non-empty string")
    bal = require_exact_uint64(balance, "balance")
    if not isinstance(leaf_nonce, (bytes, bytearray)) or len(leaf_nonce) != LEAF_NONCE_BYTES:
        raise ValueError(f"leaf_nonce must be exactly {LEAF_NONCE_BYTES} bytes")
    nonce_b = bytes(leaf_nonce)
    id_bytes = account_id.encode("utf-8")
    if len(id_bytes) <= INLINE_ACCOUNT_ID_MAX_BYTES:
        # 16 B domain + 1 B mode(0) + 2 B len + <=72 B id + 16 B nonce + 8 B uint64 = <= 115 B <= 120 B
        preimage = (
            LEAF_DOMAIN
            + b"\x00"
            + struct.pack(">H", len(id_bytes))
            + id_bytes
            + nonce_b
            + struct.pack(">Q", bal)
        )
    else:
        # 16 B domain + 1 B mode(1) + 32 B hashed_id + 16 B nonce + 8 B uint64 = 73 B <= 120 B
        id_digest = hash_arbitrary_in_weights(weights, ACCT_DOMAIN, id_bytes)
        preimage = LEAF_DOMAIN + b"\x01" + id_digest + nonce_b + struct.pack(">Q", bal)
    return preimage


def hash_leaf_in_weights(
    weights: ErgoQwencoinWeights,
    account_id: str,
    balance: int,
    leaf_nonce: bytes = b"\x00" * LEAF_NONCE_BYTES,
) -> bytes:
    """Compute weight-resident SHA-256 leaf commitment (`<= 115 B` preimage)."""
    preimage = build_leaf_preimage(weights, account_id, balance, leaf_nonce)
    return _weight_sha256_bounded(weights, preimage)


def hash_pad_leaf_in_weights(weights: ErgoQwencoinWeights, leaf_index: int) -> bytes:
    """Compute weight-resident SHA-256 zero-balance padding leaf commitment (`28 B` preimage)."""
    if isinstance(leaf_index, bool) or not isinstance(leaf_index, int) or leaf_index < 0 or leaf_index >= (1 << 32):
        raise ValueError(f"Invalid pad leaf_index: {leaf_index!r}")
    # 16 B domain + 4 B index + 8 B zero balance = 28 B <= 120 B
    preimage = PAD_DOMAIN + struct.pack(">IQ", leaf_index, 0)
    return _weight_sha256_bounded(weights, preimage)


def build_internal_node_preimage(
    left_hash: bytes,
    left_sum: int,
    right_hash: bytes,
    right_sum: int,
) -> tuple[bytes, int]:
    """Build canonical 104 B internal node preimage:
    `NODE_DOMAIN (16B) || left_hash (32B) || right_hash (32B) || uint64(total) || uint64(left) || uint64(right)`.

    Explicitly binding `total_sum`, `left_sum`, and `right_sum` inside the 104 B
    (`<= 120 B`) preimage prevents leaf/internal confusion, negative-sum
    cancellation, uint64 wrap-around, and Maxwell split-tree equivocation.
    """
    if not isinstance(left_hash, (bytes, bytearray)) or len(left_hash) != 32:
        raise ValueError("left_hash must be exactly 32 bytes")
    if not isinstance(right_hash, (bytes, bytearray)) or len(right_hash) != 32:
        raise ValueError("right_hash must be exactly 32 bytes")
    ls = require_exact_uint64(left_sum, "left_sum")
    rs = require_exact_uint64(right_sum, "right_sum")
    total_sum = ls + rs
    if total_sum > MAX_UINT64:
        raise ValueError(f"Internal node sum overflow (> uint64): {ls} + {rs} = {total_sum}")
    # 16 + 32 + 32 + 8 + 8 + 8 = 104 B <= 120 B
    preimage = NODE_DOMAIN + bytes(left_hash) + bytes(right_hash) + struct.pack(">QQQ", total_sum, ls, rs)
    return preimage, total_sum


def hash_internal_node_in_weights(
    weights: ErgoQwencoinWeights,
    left_hash: bytes,
    left_sum: int,
    right_hash: bytes,
    right_sum: int,
) -> tuple[bytes, int]:
    """Compute weight-resident SHA-256 internal node `(node_hash, total_sum)`."""
    preimage, total_sum = build_internal_node_preimage(left_hash, left_sum, right_hash, right_sum)
    return _weight_sha256_bounded(weights, preimage), total_sum


def hash_solvency_statement_in_weights(
    weights: ErgoQwencoinWeights,
    root_hash: bytes,
    root_sum: int,
    reported_total_supply: int,
    backing_reserves: Fraction,
    nav_floor: Fraction,
) -> bytes:
    """Compute a weight-resident SHA-256 attestation digest over the full solvency claim."""
    if not isinstance(root_hash, (bytes, bytearray)) or len(root_hash) != 32:
        raise ValueError("root_hash must be exactly 32 bytes")
    rs = require_exact_uint64(root_sum, "root_sum")
    sup = require_exact_uint64(reported_total_supply, "reported_total_supply")
    res = require_exact_fraction(backing_reserves, "backing_reserves", allow_zero=True)
    floor = require_exact_fraction(nav_floor, "nav_floor", allow_zero=False)
    reserve_spec = f"{res.numerator}/{res.denominator}|{floor.numerator}/{floor.denominator}".encode("ascii")
    reserve_digest = hash_arbitrary_in_weights(weights, RSRV_DOMAIN, reserve_spec)
    # 16 B domain + 32 B root_hash + 32 B reserve_digest + 8 B root_sum + 8 B reported_supply = 96 B <= 120 B
    preimage = STMT_DOMAIN + bytes(root_hash) + reserve_digest + struct.pack(">QQ", rs, sup)
    return _weight_sha256_bounded(weights, preimage)


def check_weight_circuit_self_test(weights: ErgoQwencoinWeights) -> dict[str, Any]:
    """Verify the weight-resident SHA-256 circuit against embedded NIST vectors (zero external crypto)."""
    got_empty = weights.sha256_hex(b"")
    got_abc = weights.sha256_hex(b"abc")
    ok_empty = got_empty == NIST_EMPTY_SHA256
    ok_abc = got_abc == NIST_ABC_SHA256
    return {
        "passed": ok_empty and ok_abc,
        "empty_match": ok_empty,
        "abc_match": ok_abc,
        "got_empty": got_empty,
        "got_abc": got_abc,
        "ablate_mode": weights.ablate,
        "in_weights": True,
    }


# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class HolderEntry:
    account_id: str
    balance: int
    leaf_nonce: bytes = b"\x00" * LEAF_NONCE_BYTES

    def __post_init__(self) -> None:
        if not isinstance(self.account_id, str) or not self.account_id:
            raise ValueError("HolderEntry.account_id must be a non-empty string")
        require_exact_uint64(self.balance, f"balance[{self.account_id}]")
        if not isinstance(self.leaf_nonce, bytes) or len(self.leaf_nonce) != LEAF_NONCE_BYTES:
            raise ValueError(f"HolderEntry.leaf_nonce must be {LEAF_NONCE_BYTES} bytes")


@dataclass(frozen=True)
class ProofStep:
    sibling_hash: bytes
    sibling_sum: int
    side: str  # "L" if sibling is left child; "R" if sibling is right child

    def to_dict(self) -> dict[str, Any]:
        return {
            "sibling_hash": self.sibling_hash.hex(),
            "sibling_sum": self.sibling_sum,
            "side": self.side,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProofStep:
        if not isinstance(data, dict):
            raise TypeError("ProofStep dict expected")
        raw_hash = data.get("sibling_hash")
        if isinstance(raw_hash, str):
            sh = bytes.fromhex(raw_hash)
        elif isinstance(raw_hash, (bytes, bytearray)):
            sh = bytes(raw_hash)
        else:
            raise TypeError("sibling_hash must be hex str or bytes")
        side = str(data.get("side", ""))
        ss = data.get("sibling_sum")
        return cls(sibling_hash=sh, sibling_sum=ss, side=side)  # validated at verify time


@dataclass(frozen=True)
class InclusionProof:
    account_id: str
    balance: int
    leaf_index: int
    leaf_hash: bytes
    leaf_nonce: bytes
    steps: tuple[ProofStep, ...]
    root_hash: bytes
    root_sum: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "account_id": self.account_id,
            "balance": self.balance,
            "leaf_index": self.leaf_index,
            "leaf_hash": self.leaf_hash.hex(),
            "leaf_nonce": self.leaf_nonce.hex(),
            "steps": [s.to_dict() for s in self.steps],
            "root_hash": self.root_hash.hex(),
            "root_sum": self.root_sum,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> InclusionProof:
        if not isinstance(data, dict):
            raise TypeError("InclusionProof dict expected")
        leaf_hash = bytes.fromhex(data["leaf_hash"]) if isinstance(data["leaf_hash"], str) else bytes(data["leaf_hash"])
        nonce_raw = data.get("leaf_nonce", "00" * LEAF_NONCE_BYTES)
        leaf_nonce = bytes.fromhex(nonce_raw) if isinstance(nonce_raw, str) else bytes(nonce_raw)
        root_hash = bytes.fromhex(data["root_hash"]) if isinstance(data["root_hash"], str) else bytes(data["root_hash"])
        steps = tuple(ProofStep.from_dict(s) for s in data["steps"])
        return cls(
            account_id=str(data["account_id"]),
            balance=data["balance"],
            leaf_index=int(data["leaf_index"]),
            leaf_hash=leaf_hash,
            leaf_nonce=leaf_nonce,
            steps=steps,
            root_hash=root_hash,
            root_sum=data["root_sum"],
        )


@dataclass(frozen=True)
class InclusionVerificationResult:
    valid: bool
    account_id: str
    balance: Any
    computed_root_hash: str
    expected_root_hash: str
    computed_root_sum: int
    expected_root_sum: Any
    steps_verified: int
    in_weights: bool
    ablate_mode: str
    error: str | None = None

    def __bool__(self) -> bool:
        return self.valid

    def __getitem__(self, key: str) -> Any:
        return self.to_dict()[key]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "account_id": self.account_id,
            "balance": self.balance,
            "computed_root_hash": self.computed_root_hash,
            "expected_root_hash": self.expected_root_hash,
            "computed_root_sum": self.computed_root_sum,
            "expected_root_sum": self.expected_root_sum,
            "steps_verified": self.steps_verified,
            "in_weights": self.in_weights,
            "ablate_mode": self.ablate_mode,
            "error": self.error,
        }


@dataclass(frozen=True)
class SolvencyReport:
    solvent: bool
    supply_conserved: bool
    reserve_backed: bool
    statement_valid: bool
    holder_count: int
    padded_leaf_count: int
    tree_depth: int
    root_hash: str
    root_sum: int
    reported_total_supply: int
    supply_drift: int
    backing_reserves: Fraction
    nav_floor: Fraction
    required_reserves: Fraction
    reserve_surplus: Fraction
    nav_actual: Fraction | None
    collateral_ratio: Fraction | None
    statement_hash: str
    in_weights: bool
    ablate_mode: str
    errors: tuple[str, ...]

    def __bool__(self) -> bool:
        return self.solvent

    def to_dict(self) -> dict[str, Any]:
        return {
            "solvent": self.solvent,
            "supply_conserved": self.supply_conserved,
            "reserve_backed": self.reserve_backed,
            "statement_valid": self.statement_valid,
            "holder_count": self.holder_count,
            "padded_leaf_count": self.padded_leaf_count,
            "tree_depth": self.tree_depth,
            "root_hash": self.root_hash,
            "root_sum": self.root_sum,
            "reported_total_supply": self.reported_total_supply,
            "supply_drift": self.supply_drift,
            "backing_reserves": fraction_to_exact_dict(self.backing_reserves),
            "nav_floor": fraction_to_exact_dict(self.nav_floor),
            "required_reserves": fraction_to_exact_dict(self.required_reserves),
            "reserve_surplus": fraction_to_exact_dict(self.reserve_surplus),
            "nav_actual": fraction_to_exact_dict(self.nav_actual) if self.nav_actual is not None else None,
            "nav_actual_decimal": (
                fraction_to_fixed_decimal(self.nav_actual, 8) if self.nav_actual is not None else None
            ),
            "collateral_ratio": (
                fraction_to_exact_dict(self.collateral_ratio) if self.collateral_ratio is not None else None
            ),
            "collateral_ratio_decimal": (
                fraction_to_fixed_decimal(self.collateral_ratio, 8) if self.collateral_ratio is not None else None
            ),
            "statement_hash": self.statement_hash,
            "in_weights": self.in_weights,
            "ablate_mode": self.ablate_mode,
            "errors": list(self.errors),
        }


# ---------------------------------------------------------------------------
# Weight-Resident Maxwell-Style Merkle-Sum Tree
# ---------------------------------------------------------------------------
class MerkleSumTree:
    """Binary Maxwell-style Merkle-Sum Tree computed strictly via `ErgoQwencoinWeights.sha256_bytes()`."""

    def __init__(
        self,
        holders: Sequence[HolderEntry],
        levels: list[list[tuple[bytes, int]]],
        index_by_account: dict[str, int],
        weights: ErgoQwencoinWeights,
        hash_calls: int,
    ) -> None:
        self._holders: tuple[HolderEntry, ...] = tuple(holders)
        self._levels: list[list[tuple[bytes, int]]] = levels
        self._index_by_account: dict[str, int] = index_by_account
        self._weights: ErgoQwencoinWeights = weights
        self.hash_calls: int = hash_calls

    @classmethod
    def build(
        cls,
        holders: Sequence[HolderEntry | tuple[str, int] | dict[str, Any]],
        weights: ErgoQwencoinWeights,
        *,
        tree_salt: bytes = b"",
    ) -> MerkleSumTree:
        """Build a weight-resident Merkle-Sum Tree from holder liabilities.

        Rejects negative balances, float/bool balances, uint64 overflow, and
        duplicate `account_id` entries.
        """
        if not isinstance(weights, ErgoQwencoinWeights):
            raise TypeError("weights must be an ErgoQwencoinWeights instance")
        if not isinstance(tree_salt, (bytes, bytearray)):
            raise TypeError("tree_salt must be bytes")
        salt_b = bytes(tree_salt)

        normalized: list[HolderEntry] = []
        seen_accounts: set[str] = set()
        running_sum = 0
        hash_calls = 0

        for idx, raw in enumerate(holders):
            if isinstance(raw, HolderEntry):
                acct = raw.account_id
                bal = require_exact_uint64(raw.balance, f"balance[{acct}]")
                nonce = raw.leaf_nonce
            elif isinstance(raw, tuple) and len(raw) in (2, 3):
                acct = raw[0]
                bal = require_exact_uint64(raw[1], f"balance[{acct}]")
                nonce = raw[2] if len(raw) == 3 else (
                    derive_leaf_nonce_in_weights(weights, salt_b, idx, acct) if salt_b else b"\x00" * LEAF_NONCE_BYTES
                )
                if len(raw) == 2 and salt_b:
                    hash_calls += 3
            elif isinstance(raw, dict):
                acct = raw.get("account_id")
                bal = require_exact_uint64(raw.get("balance"), f"balance[{acct}]")
                if "leaf_nonce" in raw and raw["leaf_nonce"] is not None:
                    raw_n = raw["leaf_nonce"]
                    nonce = bytes.fromhex(raw_n) if isinstance(raw_n, str) else bytes(raw_n)
                elif salt_b:
                    nonce = derive_leaf_nonce_in_weights(weights, salt_b, idx, str(acct))
                    hash_calls += 3
                else:
                    nonce = b"\x00" * LEAF_NONCE_BYTES
            else:
                raise TypeError(f"Unsupported holder entry at index {idx}: {type(raw).__name__}")

            if not isinstance(acct, str) or not acct:
                raise ValueError(f"Invalid empty/non-string account_id at index {idx}")
            if acct in seen_accounts:
                raise ValueError(f"Duplicate account_id rejected: {acct!r}")
            seen_accounts.add(acct)
            running_sum += bal
            if running_sum > MAX_UINT64:
                raise ValueError(f"Cumulative liability sum exceeds uint64 ceiling at {acct!r}")
            normalized.append(HolderEntry(account_id=acct, balance=bal, leaf_nonce=nonce))

        if not normalized:
            empty_root = _weight_sha256_bounded(weights, EMPTY_DOMAIN + struct.pack(">Q", 0))
            return cls(
                holders=[],
                levels=[[(empty_root, 0)]],
                index_by_account={},
                weights=weights,
                hash_calls=hash_calls + 1,
            )

        # Pad to power of two using domain-separated zero-balance pad leaves
        padded_len = 1
        while padded_len < len(normalized):
            padded_len <<= 1

        leaf_level: list[tuple[bytes, int]] = []
        index_by_account: dict[str, int] = {}
        for idx, entry in enumerate(normalized):
            leaf_h = hash_leaf_in_weights(weights, entry.account_id, entry.balance, entry.leaf_nonce)
            hash_calls += 1
            leaf_level.append((leaf_h, entry.balance))
            index_by_account[entry.account_id] = idx

        for pad_idx in range(len(normalized), padded_len):
            pad_h = hash_pad_leaf_in_weights(weights, pad_idx)
            hash_calls += 1
            leaf_level.append((pad_h, 0))

        levels: list[list[tuple[bytes, int]]] = [leaf_level]
        curr = leaf_level
        while len(curr) > 1:
            nxt: list[tuple[bytes, int]] = []
            for i in range(0, len(curr), 2):
                lh, ls = curr[i]
                rh, rs = curr[i + 1]
                parent_h, parent_s = hash_internal_node_in_weights(weights, lh, ls, rh, rs)
                hash_calls += 1
                nxt.append((parent_h, parent_s))
            levels.append(nxt)
            curr = nxt

        return cls(
            holders=normalized,
            levels=levels,
            index_by_account=index_by_account,
            weights=weights,
            hash_calls=hash_calls,
        )

    @property
    def holders(self) -> tuple[HolderEntry, ...]:
        return self._holders

    @property
    def holder_count(self) -> int:
        return len(self._holders)

    @property
    def padded_leaf_count(self) -> int:
        return len(self._levels[0])

    @property
    def depth(self) -> int:
        return len(self._levels) - 1

    @property
    def root_hash(self) -> bytes:
        return self._levels[-1][0][0]

    @property
    def root_hash_hex(self) -> str:
        return self.root_hash.hex()

    @property
    def root_sum(self) -> int:
        return self._levels[-1][0][1]

    def get_proof(self, account_id: str) -> InclusionProof:
        """Extract an offline Merkle-Sum inclusion proof for `account_id`."""
        if account_id not in self._index_by_account:
            raise KeyError(f"Unknown account_id: {account_id!r}")
        leaf_idx = self._index_by_account[account_id]
        entry = self._holders[leaf_idx]
        steps: list[ProofStep] = []
        idx = leaf_idx
        for level in self._levels[:-1]:
            if idx % 2 == 0:
                sib_h, sib_s = level[idx + 1]
                steps.append(ProofStep(sibling_hash=sib_h, sibling_sum=sib_s, side="R"))
            else:
                sib_h, sib_s = level[idx - 1]
                steps.append(ProofStep(sibling_hash=sib_h, sibling_sum=sib_s, side="L"))
            idx >>= 1
        return InclusionProof(
            account_id=entry.account_id,
            balance=entry.balance,
            leaf_index=leaf_idx,
            leaf_hash=self._levels[0][leaf_idx][0],
            leaf_nonce=entry.leaf_nonce,
            steps=tuple(steps),
            root_hash=self.root_hash,
            root_sum=self.root_sum,
        )

    def all_proofs(self) -> list[InclusionProof]:
        """Extract inclusion proofs for every holder in canonical ledger order."""
        return [self.get_proof(h.account_id) for h in self._holders]

    def audit_solvency(
        self,
        reported_total_supply: int,
        backing_reserves: int | Fraction | str,
        nav_floor: int | Fraction | str = Fraction(1, 1),
    ) -> SolvencyReport:
        """Evaluate exact integer/rational reserve-backed NAV solvency invariants (ZERO float)."""
        sup = require_exact_uint64(reported_total_supply, "reported_total_supply")
        reserves = require_exact_fraction(backing_reserves, "backing_reserves", allow_zero=True)
        floor = require_exact_fraction(nav_floor, "nav_floor", allow_zero=False)

        supply_drift = self.root_sum - sup
        supply_conserved = supply_drift == 0

        required_reserves = Fraction(self.root_sum, 1) * floor
        reserve_surplus = reserves - required_reserves
        reserve_backed = reserves >= required_reserves

        nav_actual = (reserves / Fraction(self.root_sum, 1)) if self.root_sum > 0 else None
        collateral_ratio = (reserves / required_reserves) if required_reserves > 0 else None

        statement_hash = hash_solvency_statement_in_weights(
            self._weights,
            self.root_hash,
            self.root_sum,
            sup,
            reserves,
            floor,
        )

        errors: list[str] = []
        if not supply_conserved:
            errors.append(
                f"supply_drift_nonzero: root_sum({self.root_sum}) - reported_total_supply({sup}) = {supply_drift}"
            )
        if not reserve_backed:
            errors.append(
                f"under_collateralized: backing_reserves({reserves}) < required_reserves({required_reserves})"
            )

        solvent = supply_conserved and reserve_backed
        return SolvencyReport(
            solvent=solvent,
            supply_conserved=supply_conserved,
            reserve_backed=reserve_backed,
            statement_valid=True,
            holder_count=self.holder_count,
            padded_leaf_count=self.padded_leaf_count,
            tree_depth=self.depth,
            root_hash=self.root_hash_hex,
            root_sum=self.root_sum,
            reported_total_supply=sup,
            supply_drift=supply_drift,
            backing_reserves=reserves,
            nav_floor=floor,
            required_reserves=required_reserves,
            reserve_surplus=reserve_surplus,
            nav_actual=nav_actual,
            collateral_ratio=collateral_ratio,
            statement_hash=statement_hash.hex(),
            in_weights=True,
            ablate_mode=self._weights.ablate,
            errors=tuple(errors),
        )

    def export_attestation(self, report: SolvencyReport) -> dict[str, Any]:
        """Export a self-contained JSON-serializable solvency attestation."""
        return {
            "protocol": "ergo-qwencoin-merkle-sum-solvency-v1",
            "holder_count": report.holder_count,
            "padded_leaf_count": report.padded_leaf_count,
            "tree_depth": report.tree_depth,
            "root_hash": report.root_hash,
            "root_sum": report.root_sum,
            "reported_total_supply": report.reported_total_supply,
            "backing_reserves": fraction_to_exact_dict(report.backing_reserves),
            "nav_floor": fraction_to_exact_dict(report.nav_floor),
            "statement_hash": report.statement_hash,
        }


# ---------------------------------------------------------------------------
# Offline Weight-Resident Verification Functions
# ---------------------------------------------------------------------------
def _parse_root_hash(root_hash: bytes | str) -> bytes:
    if isinstance(root_hash, str):
        raw = bytes.fromhex(root_hash.strip())
    elif isinstance(root_hash, (bytes, bytearray)):
        raw = bytes(root_hash)
    else:
        raise TypeError("root_hash must be 32-byte bytes or 64-char hex str")
    if len(raw) != 32:
        raise ValueError(f"root_hash must be exactly 32 bytes, got {len(raw)}")
    return raw


def verify_inclusion(
    account_id: str,
    balance: int,
    proof: InclusionProof | dict[str, Any],
    root_hash: bytes | str,
    root_sum: int,
    *,
    weights: ErgoQwencoinWeights | None = None,
    shard_path: Path | str | None = None,
    ablate: str = "",
) -> InclusionVerificationResult:
    """Verify a holder's Merkle-Sum inclusion proof offline strictly in model weights.

    Checks:
      1. Exact non-negative uint64 `balance` and `root_sum` (rejects negatives, floats, bools).
      2. Recomputes leaf hash strictly via `ErgoQwencoinWeights.sha256_bytes()`.
      3. Walks every proof step, rejecting negative/overflowing `sibling_sum` and invalid sides,
         and recomputing each 104 B internal node hash strictly in weights.
      4. Requires BOTH `computed_root_sum == root_sum` AND `computed_root_hash == root_hash`.
    """
    eng = weights if weights is not None else load_weights(shard_path, ablate=ablate)
    ab_mode = eng.ablate

    def _fail(err: str, comp_hash: str = "", comp_sum: int = 0, steps_done: int = 0, exp_hash: str = "") -> InclusionVerificationResult:
        return InclusionVerificationResult(
            valid=False,
            account_id=str(account_id),
            balance=balance,
            computed_root_hash=comp_hash,
            expected_root_hash=exp_hash,
            computed_root_sum=comp_sum,
            expected_root_sum=root_sum,
            steps_verified=steps_done,
            in_weights=True,
            ablate_mode=ab_mode,
            error=err,
        )

    if not isinstance(account_id, str) or not account_id:
        return _fail("invalid_account_id")

    try:
        expected_hash = _parse_root_hash(root_hash)
    except (TypeError, ValueError) as exc:
        return _fail(f"invalid_root_hash:{exc}")
    exp_hash_hex = expected_hash.hex()

    # Validate exact non-negative uint64 balance (explicitly classify negative vs type/overflow)
    if isinstance(balance, bool) or isinstance(balance, float) or not isinstance(balance, int):
        return _fail("non_integer_balance", exp_hash=exp_hash_hex)
    if balance < 0:
        return _fail("negative_balance", exp_hash=exp_hash_hex)
    if balance > MAX_UINT64:
        return _fail("balance_uint64_overflow", exp_hash=exp_hash_hex)

    if isinstance(root_sum, bool) or isinstance(root_sum, float) or not isinstance(root_sum, int):
        return _fail("non_integer_root_sum", exp_hash=exp_hash_hex)
    if root_sum < 0:
        return _fail("negative_root_sum", exp_hash=exp_hash_hex)
    if root_sum > MAX_UINT64:
        return _fail("root_sum_uint64_overflow", exp_hash=exp_hash_hex)

    # Parse proof structure
    try:
        parsed = InclusionProof.from_dict(proof) if isinstance(proof, dict) else proof
    except (KeyError, TypeError, ValueError) as exc:
        return _fail(f"malformed_proof:{exc}", exp_hash=exp_hash_hex)
    if not isinstance(parsed, InclusionProof):
        return _fail("invalid_proof_type", exp_hash=exp_hash_hex)
    if not isinstance(parsed.leaf_nonce, bytes) or len(parsed.leaf_nonce) != LEAF_NONCE_BYTES:
        return _fail("invalid_leaf_nonce", exp_hash=exp_hash_hex)

    # Recompute leaf commitment strictly in weights
    curr_hash = hash_leaf_in_weights(eng, account_id, balance, parsed.leaf_nonce)
    curr_sum = balance

    # Walk Merkle-Sum authentication path bottom-up
    steps_done = 0
    for step in parsed.steps:
        if not isinstance(step, ProofStep):
            return _fail("malformed_proof_step", curr_hash.hex(), curr_sum, steps_done, exp_hash_hex)
        if step.side not in ("L", "R"):
            return _fail(f"invalid_proof_side:{step.side!r}", curr_hash.hex(), curr_sum, steps_done, exp_hash_hex)
        if not isinstance(step.sibling_hash, bytes) or len(step.sibling_hash) != 32:
            return _fail("invalid_sibling_hash_length", curr_hash.hex(), curr_sum, steps_done, exp_hash_hex)
        sib_sum = step.sibling_sum
        if isinstance(sib_sum, bool) or isinstance(sib_sum, float) or not isinstance(sib_sum, int):
            return _fail("non_integer_sibling_sum", curr_hash.hex(), curr_sum, steps_done, exp_hash_hex)
        if sib_sum < 0:
            return _fail("negative_sibling_sum", curr_hash.hex(), curr_sum, steps_done, exp_hash_hex)
        if sib_sum > MAX_UINT64 or (curr_sum + sib_sum) > MAX_UINT64:
            return _fail("uint64_sum_overflow", curr_hash.hex(), curr_sum, steps_done, exp_hash_hex)

        if step.side == "L":
            left_h, left_s = step.sibling_hash, sib_sum
            right_h, right_s = curr_hash, curr_sum
        else:
            left_h, left_s = curr_hash, curr_sum
            right_h, right_s = step.sibling_hash, sib_sum

        curr_hash, curr_sum = hash_internal_node_in_weights(eng, left_h, left_s, right_h, right_s)
        steps_done += 1

    comp_hex = curr_hash.hex()
    sum_ok = curr_sum == root_sum
    hash_ok = _ct_bytes_equal(curr_hash, expected_hash)

    if not sum_ok and not hash_ok:
        return _fail("root_sum_and_hash_mismatch", comp_hex, curr_sum, steps_done, exp_hash_hex)
    if not sum_ok:
        return _fail("root_sum_mismatch", comp_hex, curr_sum, steps_done, exp_hash_hex)
    if not hash_ok:
        return _fail("root_hash_mismatch", comp_hex, curr_sum, steps_done, exp_hash_hex)

    return InclusionVerificationResult(
        valid=True,
        account_id=account_id,
        balance=balance,
        computed_root_hash=comp_hex,
        expected_root_hash=exp_hash_hex,
        computed_root_sum=curr_sum,
        expected_root_sum=root_sum,
        steps_verified=steps_done,
        in_weights=True,
        ablate_mode=ab_mode,
        error=None,
    )


def verify_solvency_attestation(
    attestation: dict[str, Any],
    *,
    weights: ErgoQwencoinWeights | None = None,
    shard_path: Path | str | None = None,
    ablate: str = "",
) -> SolvencyReport:
    """Independently re-verify an exported JSON solvency attestation strictly in weights + Fraction math."""
    eng = weights if weights is not None else load_weights(shard_path, ablate=ablate)
    root_hash = _parse_root_hash(attestation["root_hash"])
    root_sum = require_exact_uint64(attestation["root_sum"], "root_sum")
    reported_supply = require_exact_uint64(attestation["reported_total_supply"], "reported_total_supply")
    reserves = require_exact_fraction(attestation["backing_reserves"], "backing_reserves", allow_zero=True)
    floor = require_exact_fraction(attestation["nav_floor"], "nav_floor", allow_zero=False)
    claimed_stmt = _parse_root_hash(attestation["statement_hash"])

    recomputed_stmt = hash_solvency_statement_in_weights(
        eng, root_hash, root_sum, reported_supply, reserves, floor
    )
    stmt_ok = _ct_bytes_equal(recomputed_stmt, claimed_stmt)

    supply_drift = root_sum - reported_supply
    supply_conserved = supply_drift == 0
    required_reserves = Fraction(root_sum, 1) * floor
    reserve_surplus = reserves - required_reserves
    reserve_backed = reserves >= required_reserves
    nav_actual = (reserves / Fraction(root_sum, 1)) if root_sum > 0 else None
    collateral_ratio = (reserves / required_reserves) if required_reserves > 0 else None

    errors: list[str] = []
    if not supply_conserved:
        errors.append(
            f"supply_drift_nonzero: root_sum({root_sum}) - reported_total_supply({reported_supply}) = {supply_drift}"
        )
    if not reserve_backed:
        errors.append(
            f"under_collateralized: backing_reserves({reserves}) < required_reserves({required_reserves})"
        )
    if not stmt_ok:
        errors.append("statement_hash_mismatch")

    return SolvencyReport(
        solvent=supply_conserved and reserve_backed and stmt_ok,
        supply_conserved=supply_conserved,
        reserve_backed=reserve_backed,
        statement_valid=stmt_ok,
        holder_count=int(attestation.get("holder_count", 0)),
        padded_leaf_count=int(attestation.get("padded_leaf_count", 0)),
        tree_depth=int(attestation.get("tree_depth", 0)),
        root_hash=root_hash.hex(),
        root_sum=root_sum,
        reported_total_supply=reported_supply,
        supply_drift=supply_drift,
        backing_reserves=reserves,
        nav_floor=floor,
        required_reserves=required_reserves,
        reserve_surplus=reserve_surplus,
        nav_actual=nav_actual,
        collateral_ratio=collateral_ratio,
        statement_hash=recomputed_stmt.hex(),
        in_weights=True,
        ablate_mode=eng.ablate,
        errors=tuple(errors),
    )


# ---------------------------------------------------------------------------
# Canonical Deterministic Ledger & Causal Ablation Proof
# ---------------------------------------------------------------------------
def generate_canonical_holders(count: int = 64) -> list[HolderEntry]:
    """Generate a deterministic, non-uniform exact-satoshi holder ledger for testing/demos."""
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise ValueError("count must be a positive integer")
    holders: list[HolderEntry] = []
    for i in range(count):
        # Deterministic integer balance schedule spanning retail to custody magnitudes (in satoshis)
        tier_mult = 1 + (i % 7) * 3
        balance = (100_000 * tier_mult) + (i * 13_337) + ((i * i) * 97) + 1
        holders.append(HolderEntry(account_id=f"acct-{i:03d}", balance=balance))
    return holders


def run_ablation_proof(
    shard_path: Path | str | None = None,
    *,
    ablate: str = "feed",
    holder_count: int = 8,
    nav_floor: int | Fraction | str = Fraction(1, 1),
) -> dict[str, Any]:
    """Prove causally that ablating `sha256.<stage>` (default `feed`) breaks solvency verification."""
    if not ablate or ablate not in VALID_ABLATIONS:
        raise ValueError(f"Expected non-empty ablation stage from {VALID_ABLATIONS[1:]}, got {ablate!r}")

    intact_weights = load_weights(shard_path, ablate="")
    ablated_weights = load_weights(shard_path, ablate=ablate)

    holders = generate_canonical_holders(holder_count)
    tree = MerkleSumTree.build(holders, intact_weights)
    floor = require_exact_fraction(nav_floor, "nav_floor", allow_zero=False)
    reserves = Fraction(tree.root_sum, 1) * floor

    intact_report = tree.audit_solvency(
        reported_total_supply=tree.root_sum,
        backing_reserves=reserves,
        nav_floor=floor,
    )
    attestation = tree.export_attestation(intact_report)
    proofs = tree.all_proofs()

    intact_results = [
        verify_inclusion(p.account_id, p.balance, p, tree.root_hash, tree.root_sum, weights=intact_weights)
        for p in proofs
    ]
    ablated_results = [
        verify_inclusion(p.account_id, p.balance, p, tree.root_hash, tree.root_sum, weights=ablated_weights)
        for p in proofs
    ]

    intact_att_check = verify_solvency_attestation(attestation, weights=intact_weights)
    ablated_att_check = verify_solvency_attestation(attestation, weights=ablated_weights)

    self_intact = check_weight_circuit_self_test(intact_weights)
    self_ablated = check_weight_circuit_self_test(ablated_weights)

    # Also prove that under `ablate=feed`, two distinct leaf balances collapse/diverge from intact hash
    h_bal_0 = ablated_weights.sha256_hex(build_leaf_preimage(intact_weights, holders[0].account_id, holders[0].balance))
    h_bal_1 = ablated_weights.sha256_hex(
        build_leaf_preimage(intact_weights, holders[0].account_id, holders[0].balance + 1)
    )
    intact_h_bal_0 = intact_weights.sha256_hex(
        build_leaf_preimage(intact_weights, holders[0].account_id, holders[0].balance)
    )

    intact_passed = sum(1 for r in intact_results if r.valid)
    ablated_passed = sum(1 for r in ablated_results if r.valid)
    ablated_errors = sorted({r.error or "none" for r in ablated_results})

    proof_passed = bool(
        self_intact["passed"]
        and not self_ablated["passed"]
        and intact_report.solvent
        and intact_att_check.solvent
        and intact_att_check.statement_valid
        and not ablated_att_check.statement_valid
        and not ablated_att_check.solvent
        and intact_passed == holder_count
        and ablated_passed == 0
        and h_bal_0 != intact_h_bal_0
    )

    return {
        "mode": "ablation_proof",
        "ablate": ablate,
        "holder_count": holder_count,
        "intact_root_hash": tree.root_hash_hex,
        "intact_root_sum": tree.root_sum,
        "intact_inclusion_passed": intact_passed,
        "ablated_inclusion_passed": ablated_passed,
        "ablated_inclusion_errors": ablated_errors,
        "statement_intact_valid": intact_att_check.statement_valid,
        "statement_ablated_valid": ablated_att_check.statement_valid,
        "nist_self_test_intact": self_intact["passed"],
        "nist_self_test_ablated": self_ablated["passed"],
        "ablated_leaf_digest_diverged": h_bal_0 != intact_h_bal_0,
        "ablated_1sat_collision": h_bal_0 == h_bal_1,
        "ablation_broke_verification": (ablated_passed == 0) and (not ablated_att_check.statement_valid),
        "proof_passed": proof_passed,
        "in_weights": True,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="merkle_sum_solvency",
        description="Weight-Resident Maxwell-Style Merkle-Sum Proof of Solvency (ZERO hashlib, exact Fraction NAV).",
    )
    parser.add_argument("--shard", default=None, help="Path to model-qwencoin-circuits.safetensors")
    parser.add_argument(
        "--ablate",
        default="",
        choices=list(VALID_ABLATIONS),
        help="Ablate a sha256 weight stage (e.g. 'feed') to prove solvency verification breaks",
    )
    parser.add_argument("--holders", type=int, default=None, help="Number of canonical holders (default: 64 intact, 8 ablate)")
    parser.add_argument("--nav-floor", default="1/1", help="Exact rational NAV floor per unit (default: '1/1')")
    parser.add_argument("--reserves", default=None, help="Exact rational backing reserves (default: exact root_sum * nav_floor)")
    parser.add_argument("--tree-salt-hex", default="", help="Optional hex tree salt for deterministic leaf nonces")

    sub = parser.add_subparsers(dest="command", required=False)

    p_verify = sub.add_parser("verify-inclusion", help="Verify a single offline JSON inclusion proof in weights")
    p_verify.add_argument("--proof", required=True, help="Path to inclusion proof JSON file or inline JSON")
    p_verify.add_argument("--root-hash", default=None, help="Expected 64-hex root hash (defaults to proof.root_hash)")
    p_verify.add_argument("--root-sum", type=int, default=None, help="Expected integer root sum (defaults to proof.root_sum)")
    p_verify.add_argument("--account-id", default=None, help="Claimed account_id (defaults to proof.account_id)")
    p_verify.add_argument("--balance", type=int, default=None, help="Claimed integer balance (defaults to proof.balance)")
    p_verify.add_argument("--shard", default=None, help="Path to model-qwencoin-circuits.safetensors")
    p_verify.add_argument("--ablate", default="", choices=list(VALID_ABLATIONS), help="Optional ablation stage")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_cli()
    args = parser.parse_args(argv)

    if args.command == "verify-inclusion":
        raw_arg = args.proof
        p = Path(raw_arg)
        proof_obj = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else json.loads(raw_arg)
        acct = args.account_id if args.account_id is not None else proof_obj["account_id"]
        bal = args.balance if args.balance is not None else proof_obj["balance"]
        r_hash = args.root_hash if args.root_hash is not None else proof_obj["root_hash"]
        r_sum = args.root_sum if args.root_sum is not None else proof_obj["root_sum"]
        res = verify_inclusion(
            acct,
            bal,
            proof_obj,
            r_hash,
            r_sum,
            shard_path=args.shard,
            ablate=args.ablate,
        )
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.valid else 1

    if args.ablate:
        holder_n = args.holders if args.holders is not None else 8
        report = run_ablation_proof(
            args.shard,
            ablate=args.ablate,
            holder_count=holder_n,
            nav_floor=args.nav_floor,
        )
        print(json.dumps(report, indent=2))
        return 0 if report["proof_passed"] else 1

    holder_n = args.holders if args.holders is not None else 64
    weights = load_weights(args.shard, ablate="")
    self_test = check_weight_circuit_self_test(weights)
    salt = bytes.fromhex(args.tree_salt_hex) if args.tree_salt_hex else b""
    holders = generate_canonical_holders(holder_n)
    tree = MerkleSumTree.build(holders, weights, tree_salt=salt)

    floor = require_exact_fraction(args.nav_floor, "nav_floor", allow_zero=False)
    reserves = (
        require_exact_fraction(args.reserves, "reserves", allow_zero=True)
        if args.reserves is not None
        else Fraction(tree.root_sum, 1) * floor
    )

    solvency = tree.audit_solvency(
        reported_total_supply=tree.root_sum,
        backing_reserves=reserves,
        nav_floor=floor,
    )
    attestation = tree.export_attestation(solvency)
    att_verified = verify_solvency_attestation(attestation, weights=weights)

    proofs = tree.all_proofs()
    inclusion_passed = sum(
        1
        for pr in proofs
        if verify_inclusion(pr.account_id, pr.balance, pr, tree.root_hash, tree.root_sum, weights=weights).valid
    )

    all_ok = bool(
        self_test["passed"]
        and solvency.solvent
        and att_verified.solvent
        and att_verified.statement_valid
        and inclusion_passed == holder_n
    )
    summary = {
        "mode": "solvency_proof",
        "circuit_self_test": self_test,
        "tree_hash_calls": tree.hash_calls,
        "inclusion_verified": inclusion_passed,
        "inclusion_total": holder_n,
        "solvency": solvency.to_dict(),
        "attestation_reverified": att_verified.solvent and att_verified.statement_valid,
        "all_passed": all_ok,
    }
    print(json.dumps(summary, indent=2))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
