#!/usr/bin/env python3
"""Weight-Resident Hash-Chained Anonymous API Credit Ledger (ZERO `hashlib`).

Implements zero-account prepaid API micropayment vouchers where EVERY hash-chain step,
blinding commitment, Merkle inclusion commitment, spend nullifier, and settlement receipt
is computed strictly via `ErgoQwencoinWeights.sha256_bytes()` on
`artifacts/model-qwencoin-circuits.safetensors` with every single preimage strictly
bounded to `<= 120` bytes:

  1. PayWord-style hash-chain micro-credit generation (`h_0 = H^N(seed)`), computed
     strictly in safetensors sparse predicate-step weights.
  2. Stateless O(1)-per-credit incremental redemption (`k` credits verified by applying
     weight-resident `sha256_bytes()` exactly `k` times against the voucher's current
     chain anchor, never re-hashing from `h_0` or storing accounts).
  3. Blinded voucher issuance & nullifier tracking: clients submit only a blinded
     `secret_commit` at mint time (hiding `seed`, `h_0`, `blinding_secret`, and
     `voucher_nullifier`), receive a weight-resident Merkle inclusion proof, and redeem
     under a deterministic blinded `voucher_nullifier` + per-step `step_nullifier` +
     `token_nullifier` preventing double-spend and replay with zero user accounts,
     zero emails, and zero PII.
  4. Live weight-circuit ablation proof (`--ablate=round`) proving that ablating the
     model's `sha256.round` weight tensors immediately breaks voucher Merkle inclusion,
     PayWord chain verification, and ledger redemption.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import struct
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402

WEIGHT_SHA256_MAX_BYTES = ErgoQwencoinWeights.MAX_BYTES  # 120 bytes hard circuit bound

# Strict 14-byte / 15-byte domain separation prefixes (every preimage <= 102 B <= 120 B)
DOMAIN_BLIND = b"zkapi/v1/blnd\x00"       # 14 B + 32 B blinding_secret + 32 B h0 = 78 B
DOMAIN_LEAF = b"zkapi/v1/leaf\x00"        # 14 B + 32 B secret_commit + 20 B meta = 66 B
DOMAIN_NODE = b"zkapi/v1/node\x00"        # 14 B + 32 B left + 32 B right = 78 B
DOMAIN_EMPTY_TREE = b"zkapi/v1/empty\x00" # 15 B
DOMAIN_NULLIFIER = b"zkapi/v1/null\x00"   # 14 B + 32 B blinding_secret + 32 B leaf + 4 B epoch = 82 B
DOMAIN_STEP_NULL = b"zkapi/v1/step\x00"   # 14 B + 32 B vnull + 32 B token + 16 B (prev,new) = 94 B
DOMAIN_TOKEN_NULL = b"zkapi/v1/tokn\x00"  # 14 B + 32 B vnull + 32 B token = 78 B
DOMAIN_RECEIPT = b"zkapi/v1/rcpt\x00"     # 14 B + 32 B step_null + 32 B root + 24 B counters = 102 B

VALID_ABLATE_SELECTORS = ("", "all", "pad", "schedule", "round", "feed")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class LedgerError(Exception):
    """Base error raised by the anonymous weight-resident API credit ledger."""

    def __init__(self, message: str, *, code: str = "LEDGER_ERROR") -> None:
        super().__init__(message)
        self.code = code


class VoucherVerificationError(LedgerError):
    """Raised when Merkle proof, commitment, nullifier binding, or hash chain fails."""

    def __init__(self, message: str, *, code: str = "VOUCHER_VERIFICATION_FAILED") -> None:
        super().__init__(message, code=code)


class DoubleSpendError(LedgerError):
    """Raised when a voucher, step nullifier, or chain token is replayed or exhausted."""

    def __init__(self, message: str, *, code: str = "DOUBLE_SPEND_REPLAY") -> None:
        super().__init__(message, code=code)


class InsufficientCreditsError(LedgerError):
    """Raised when requested steps are invalid or exceed remaining prepaid credits."""

    def __init__(self, message: str, *, code: str = "INSUFFICIENT_CREDITS") -> None:
        super().__init__(message, code=code)


# ---------------------------------------------------------------------------
# Pure-Stdlib Constant-Time & Hex Helpers (Zero hashlib / Zero hmac)
# ---------------------------------------------------------------------------

def _ct_equal(a: bytes, b: bytes) -> bool:
    """Constant-time byte equality without importing `hmac` or `hashlib`."""
    if len(a) != len(b):
        return False
    acc = 0
    for x, y in zip(a, b):
        acc |= x ^ y
    return acc == 0


def _decode_bytes32(hex_str: str, label: str) -> bytes:
    """Decode and validate a strict 32-byte (64-hex) value."""
    if not isinstance(hex_str, str) or len(hex_str) != 64:
        raise VoucherVerificationError(
            f"Malformed 32-byte hex for {label}: expected 64 hex chars",
            code="MALFORMED_HEX",
        )
    try:
        raw = bytes.fromhex(hex_str)
    except ValueError as exc:
        raise VoucherVerificationError(
            f"Invalid hex characters for {label}: {exc}",
            code="MALFORMED_HEX",
        ) from exc
    if len(raw) != 32:
        raise VoucherVerificationError(
            f"Decoded length mismatch for {label}: {len(raw)} != 32",
            code="MALFORMED_HEX",
        )
    return raw


def _require_positive_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise InsufficientCreditsError(
            f"{label} must be a positive integer, got {value!r}",
            code="INVALID_STEP_COUNT",
        )
    return value


def _require_nonneg_int(value: Any, label: str, max_bits: int = 64) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value >= (1 << max_bits):
        raise VoucherVerificationError(
            f"{label} must be an unsigned {max_bits}-bit integer, got {value!r}",
            code="INVALID_PARAMETER",
        )
    return value


def default_shard_path() -> Path:
    """Resolve `artifacts/model-qwencoin-circuits.safetensors` with env override."""
    env_path = os.environ.get("QWENCOIN_CIRCUITS_SHARD", "").strip()
    if env_path:
        return Path(env_path)
    return REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors"


def load_weights(shard_path: Path | str | None = None, *, ablate: str = "") -> ErgoQwencoinWeights:
    """Load `ErgoQwencoinWeights` from the unified circuits safetensors shard."""
    if ablate not in VALID_ABLATE_SELECTORS:
        raise ValueError(f"Invalid ablation selector: {ablate!r} (expected one of {VALID_ABLATE_SELECTORS})")
    path = Path(shard_path) if shard_path is not None else default_shard_path()
    return ErgoQwencoinWeights(path, ablate=ablate)


# ---------------------------------------------------------------------------
# Weight-Resident SHA-256 Engine (<= 120 B Enforced on Every Call)
# ---------------------------------------------------------------------------

class WeightHashEngine:
    """Metered cryptographic primitive engine backed strictly by safetensors SHA-256 weights.

    Every call routes directly through `ErgoQwencoinWeights.sha256_bytes()` and enforces
    the 120-byte sparse circuit input bound.
    """

    def __init__(self, weights: ErgoQwencoinWeights) -> None:
        self.weights = weights
        self.call_count: int = 0
        self.max_input_bytes: int = 0

    @property
    def ablate(self) -> str:
        return self.weights.ablate

    def reset_metrics(self) -> None:
        self.call_count = 0
        self.max_input_bytes = 0

    def sha256_bytes(self, data: bytes) -> bytes:
        """Compute SHA-256(data) strictly in safetensors weights (`len(data) <= 120`)."""
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError(f"Expected bytes input, got {type(data).__name__}")
        raw = bytes(data)
        n = len(raw)
        if n > WEIGHT_SHA256_MAX_BYTES:
            raise ValueError(
                f"Weight SHA-256 input exceeds {WEIGHT_SHA256_MAX_BYTES}-byte circuit limit: {n} B"
            )
        if n > self.max_input_bytes:
            self.max_input_bytes = n
        self.call_count += 1
        return self.weights.sha256_bytes(raw)

    def hash_chain_step(self, node32: bytes) -> bytes:
        """Apply one PayWord hash-chain step: `H(node32)` (32 B -> 32 B) in weights."""
        if len(node32) != 32:
            raise VoucherVerificationError(
                f"Expected 32-byte hash-chain node, got {len(node32)} B",
                code="MALFORMED_CHAIN_NODE",
            )
        return self.sha256_bytes(node32)

    def hash_chain_advance(self, node32: bytes, steps: int) -> bytes:
        """Apply weight-resident `sha256_bytes()` exactly `steps` times: `H^steps(node32)`."""
        _require_positive_int(steps, "steps")
        cur = node32
        if len(cur) != 32:
            raise VoucherVerificationError(
                f"Expected 32-byte hash-chain node, got {len(cur)} B",
                code="MALFORMED_CHAIN_NODE",
            )
        for _ in range(steps):
            cur = self.sha256_bytes(cur)
        return cur

    def compute_secret_commit(self, blinding_secret: bytes, h0: bytes) -> bytes:
        """Blinded mint commitment: `H(DOMAIN_BLIND || blinding_secret || h0)` (78 B)."""
        if len(blinding_secret) != 32 or len(h0) != 32:
            raise VoucherVerificationError(
                "blinding_secret and h0 must each be 32 bytes",
                code="MALFORMED_COMMIT_INPUT",
            )
        return self.sha256_bytes(DOMAIN_BLIND + blinding_secret + h0)

    def compute_voucher_leaf(
        self,
        secret_commit: bytes,
        deposit: int,
        unit_cost_sats: int,
        epoch: int,
    ) -> bytes:
        """Issuance Merkle leaf: `H(DOMAIN_LEAF || secret_commit || u64(deposit) || u64(unit_cost) || u32(epoch))` (66 B)."""
        if len(secret_commit) != 32:
            raise VoucherVerificationError(
                f"secret_commit must be 32 bytes, got {len(secret_commit)} B",
                code="MALFORMED_COMMIT_INPUT",
            )
        _require_positive_int(deposit, "deposit")
        _require_nonneg_int(deposit, "deposit", max_bits=64)
        _require_nonneg_int(unit_cost_sats, "unit_cost_sats", max_bits=64)
        _require_nonneg_int(epoch, "epoch", max_bits=32)
        meta = struct.pack(">QQI", deposit, unit_cost_sats, epoch)
        return self.sha256_bytes(DOMAIN_LEAF + secret_commit + meta)

    def compute_merkle_node(self, left32: bytes, right32: bytes) -> bytes:
        """Internal Merkle node: `H(DOMAIN_NODE || left32 || right32)` (78 B)."""
        if len(left32) != 32 or len(right32) != 32:
            raise VoucherVerificationError(
                f"Merkle children must be 32 bytes each, got {len(left32)} and {len(right32)}",
                code="MALFORMED_MERKLE_NODE",
            )
        return self.sha256_bytes(DOMAIN_NODE + left32 + right32)

    def compute_voucher_nullifier(
        self,
        blinding_secret: bytes,
        leaf_hash: bytes,
        epoch: int,
    ) -> bytes:
        """Blinded voucher nullifier: `H(DOMAIN_NULLIFIER || blinding_secret || leaf_hash || u32(epoch))` (82 B)."""
        if len(blinding_secret) != 32 or len(leaf_hash) != 32:
            raise VoucherVerificationError(
                "blinding_secret and leaf_hash must each be 32 bytes",
                code="MALFORMED_NULLIFIER_INPUT",
            )
        _require_nonneg_int(epoch, "epoch", max_bits=32)
        return self.sha256_bytes(DOMAIN_NULLIFIER + blinding_secret + leaf_hash + struct.pack(">I", epoch))

    def compute_step_nullifier(
        self,
        voucher_nullifier: bytes,
        token: bytes,
        prev_spent: int,
        new_spent: int,
    ) -> bytes:
        """Per-step spend nullifier: `H(DOMAIN_STEP_NULL || vnull || token || u64(prev) || u64(new))` (94 B)."""
        if len(voucher_nullifier) != 32 or len(token) != 32:
            raise VoucherVerificationError(
                "voucher_nullifier and token must each be 32 bytes",
                code="MALFORMED_NULLIFIER_INPUT",
            )
        _require_nonneg_int(prev_spent, "prev_spent", max_bits=64)
        _require_nonneg_int(new_spent, "new_spent", max_bits=64)
        return self.sha256_bytes(
            DOMAIN_STEP_NULL + voucher_nullifier + token + struct.pack(">QQ", prev_spent, new_spent)
        )

    def compute_token_nullifier(self, voucher_nullifier: bytes, token: bytes) -> bytes:
        """Token replay guard nullifier: `H(DOMAIN_TOKEN_NULL || vnull || token)` (78 B)."""
        if len(voucher_nullifier) != 32 or len(token) != 32:
            raise VoucherVerificationError(
                "voucher_nullifier and token must each be 32 bytes",
                code="MALFORMED_NULLIFIER_INPUT",
            )
        return self.sha256_bytes(DOMAIN_TOKEN_NULL + voucher_nullifier + token)

    def compute_receipt_hash(
        self,
        step_nullifier: bytes,
        merkle_root: bytes,
        steps_redeemed: int,
        total_spent: int,
        remaining: int,
    ) -> bytes:
        """Settlement receipt commitment: `H(DOMAIN_RECEIPT || step_null || root || u64(k) || u64(spent) || u64(rem))` (102 B)."""
        if len(step_nullifier) != 32 or len(merkle_root) != 32:
            raise VoucherVerificationError(
                "step_nullifier and merkle_root must each be 32 bytes",
                code="MALFORMED_RECEIPT_INPUT",
            )
        _require_positive_int(steps_redeemed, "steps_redeemed")
        _require_nonneg_int(total_spent, "total_spent", max_bits=64)
        _require_nonneg_int(remaining, "remaining", max_bits=64)
        counters = struct.pack(">QQQ", steps_redeemed, total_spent, remaining)
        return self.sha256_bytes(DOMAIN_RECEIPT + step_nullifier + merkle_root + counters)


# ---------------------------------------------------------------------------
# Data Models (Zero Accounts, Zero Emails, Zero PII)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MerkleProofStep:
    side: str  # "left" | "right" (sibling position relative to running hash)
    sibling_hex: str

    def to_dict(self) -> dict[str, str]:
        return {"side": self.side, "sibling_hex": self.sibling_hex}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MerkleProofStep:
        return cls(side=str(data["side"]), sibling_hex=str(data["sibling_hex"]))


@dataclass(frozen=True)
class MerkleInclusionProof:
    leaf_index: int
    leaf_count: int
    leaf_hash_hex: str
    merkle_root_hex: str
    steps: tuple[MerkleProofStep, ...]
    in_weights: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "leaf_index": self.leaf_index,
            "leaf_count": self.leaf_count,
            "leaf_hash_hex": self.leaf_hash_hex,
            "merkle_root_hex": self.merkle_root_hex,
            "steps": [s.to_dict() for s in self.steps],
            "in_weights": self.in_weights,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MerkleInclusionProof:
        return cls(
            leaf_index=int(data["leaf_index"]),
            leaf_count=int(data["leaf_count"]),
            leaf_hash_hex=str(data["leaf_hash_hex"]),
            merkle_root_hex=str(data["merkle_root_hex"]),
            steps=tuple(MerkleProofStep.from_dict(s) for s in data["steps"]),
            in_weights=bool(data.get("in_weights", True)),
        )


@dataclass(frozen=True)
class VoucherMintRequest:
    """Blinded issuance request sent by client to mint a prepaid credit voucher.

    Notice what is ABSENT: no seed, no PayWord anchor `h_0`, no `blinding_secret`,
    no `voucher_nullifier`, no user account, no email, no PII.
    """

    secret_commit_hex: str
    deposit: int
    unit_cost_sats: int = 100
    epoch: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "secret_commit_hex": self.secret_commit_hex,
            "deposit": self.deposit,
            "unit_cost_sats": self.unit_cost_sats,
            "epoch": self.epoch,
        }


@dataclass(frozen=True)
class VoucherOpening:
    """Self-contained anonymous activation proof presented on a voucher's first spend."""

    h0_hex: str
    blinding_secret_hex: str
    deposit: int
    unit_cost_sats: int
    epoch: int
    merkle_root_hex: str
    merkle_proof: MerkleInclusionProof

    def to_dict(self) -> dict[str, Any]:
        return {
            "h0_hex": self.h0_hex,
            "blinding_secret_hex": self.blinding_secret_hex,
            "deposit": self.deposit,
            "unit_cost_sats": self.unit_cost_sats,
            "epoch": self.epoch,
            "merkle_root_hex": self.merkle_root_hex,
            "merkle_proof": self.merkle_proof.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VoucherOpening:
        return cls(
            h0_hex=str(data["h0_hex"]),
            blinding_secret_hex=str(data["blinding_secret_hex"]),
            deposit=int(data["deposit"]),
            unit_cost_sats=int(data["unit_cost_sats"]),
            epoch=int(data["epoch"]),
            merkle_root_hex=str(data["merkle_root_hex"]),
            merkle_proof=MerkleInclusionProof.from_dict(data["merkle_proof"]),
        )


@dataclass(frozen=True)
class RedemptionRequest:
    """Incremental PayWord micropayment request for `steps` API credits."""

    voucher_nullifier_hex: str
    token_hex: str
    steps: int = 1
    opening: VoucherOpening | None = None
    api_action: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "voucher_nullifier_hex": self.voucher_nullifier_hex,
            "token_hex": self.token_hex,
            "steps": self.steps,
            "opening": self.opening.to_dict() if self.opening is not None else None,
            "api_action": self.api_action,
        }


@dataclass(frozen=True)
class RedemptionReceipt:
    """Deterministic weight-resident settlement receipt for one incremental redemption."""

    voucher_nullifier_hex: str
    step_nullifier_hex: str
    token_nullifier_hex: str
    merkle_root_hex: str
    steps_redeemed: int
    prev_spent: int
    total_spent: int
    remaining: int
    deposit: int
    unit_cost_sats: int
    sats_settled: int
    new_anchor_hex: str
    receipt_hash_hex: str
    api_action: str = ""
    weight_sha256_calls: int = 0
    in_weights: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "voucher_nullifier_hex": self.voucher_nullifier_hex,
            "step_nullifier_hex": self.step_nullifier_hex,
            "token_nullifier_hex": self.token_nullifier_hex,
            "merkle_root_hex": self.merkle_root_hex,
            "steps_redeemed": self.steps_redeemed,
            "prev_spent": self.prev_spent,
            "total_spent": self.total_spent,
            "remaining": self.remaining,
            "deposit": self.deposit,
            "unit_cost_sats": self.unit_cost_sats,
            "sats_settled": self.sats_settled,
            "new_anchor_hex": self.new_anchor_hex,
            "receipt_hash_hex": self.receipt_hash_hex,
            "api_action": self.api_action,
            "weight_sha256_calls": self.weight_sha256_calls,
            "in_weights": self.in_weights,
        }


@dataclass
class VoucherLedgerState:
    """Minimal anonymous state tracked per active blinded voucher nullifier.

    Deliberately NEVER stores `blinding_secret`, unspent seeds, user accounts, or emails.
    """

    voucher_nullifier_hex: str
    current_anchor_hex: str
    total_spent: int
    deposit: int
    unit_cost_sats: int
    epoch: int
    merkle_root_hex: str
    exhausted: bool = False

    @property
    def remaining(self) -> int:
        return self.deposit - self.total_spent

    def to_dict(self) -> dict[str, Any]:
        return {
            "voucher_nullifier_hex": self.voucher_nullifier_hex,
            "current_anchor_hex": self.current_anchor_hex,
            "total_spent": self.total_spent,
            "remaining": self.remaining,
            "deposit": self.deposit,
            "unit_cost_sats": self.unit_cost_sats,
            "epoch": self.epoch,
            "merkle_root_hex": self.merkle_root_hex,
            "exhausted": self.exhausted,
        }


@dataclass(frozen=True)
class PoolRecord:
    """Issuer-committed Merkle batch pool metadata."""

    merkle_root_hex: str
    leaf_count: int
    total_deposit: int
    total_sats: int


@dataclass(frozen=True)
class IssuancePool:
    """Result of minting a batch of blinded credit vouchers into a Merkle commitment."""

    merkle_root_hex: str
    leaf_hashes_hex: tuple[str, ...]
    proofs: tuple[MerkleInclusionProof, ...]
    total_deposit: int
    total_sats: int


# ---------------------------------------------------------------------------
# Weight-Resident Merkle Tree Helpers
# ---------------------------------------------------------------------------

def build_merkle_tree(
    engine: WeightHashEngine,
    leaves: list[bytes],
) -> tuple[bytes, list[MerkleInclusionProof]]:
    """Build a domain-separated binary Merkle tree strictly via weight SHA-256."""
    n = len(leaves)
    if n == 0:
        empty_root = engine.sha256_bytes(DOMAIN_EMPTY_TREE)
        return empty_root, []

    for i, leaf in enumerate(leaves):
        if len(leaf) != 32:
            raise VoucherVerificationError(
                f"Leaf {i} must be 32 bytes, got {len(leaf)} B",
                code="MALFORMED_MERKLE_LEAF",
            )

    levels: list[list[bytes]] = [list(leaves)]
    cur = list(leaves)
    while len(cur) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(cur), 2):
            left = cur[i]
            right = cur[i + 1] if (i + 1) < len(cur) else cur[i]
            nxt.append(engine.compute_merkle_node(left, right))
        levels.append(nxt)
        cur = nxt

    root = cur[0]
    root_hex = root.hex()
    proofs: list[MerkleInclusionProof] = []
    for leaf_index in range(n):
        steps: list[MerkleProofStep] = []
        idx = leaf_index
        for level in levels[:-1]:
            if idx % 2 == 0:
                sib_idx = idx + 1 if (idx + 1) < len(level) else idx
                steps.append(MerkleProofStep(side="right", sibling_hex=level[sib_idx].hex()))
            else:
                steps.append(MerkleProofStep(side="left", sibling_hex=level[idx - 1].hex()))
            idx //= 2
        proofs.append(
            MerkleInclusionProof(
                leaf_index=leaf_index,
                leaf_count=n,
                leaf_hash_hex=leaves[leaf_index].hex(),
                merkle_root_hex=root_hex,
                steps=tuple(steps),
                in_weights=True,
            )
        )
    return root, proofs


def verify_merkle_inclusion_proof(
    engine: WeightHashEngine,
    proof: MerkleInclusionProof,
    expected_root_hex: str | None = None,
) -> bool:
    """Verify a Merkle inclusion proof strictly via weight-resident SHA-256."""
    if proof.leaf_count <= 0 or not (0 <= proof.leaf_index < proof.leaf_count):
        return False
    expected_depth = 0 if proof.leaf_count == 1 else (proof.leaf_count - 1).bit_length()
    if len(proof.steps) != expected_depth:
        return False

    try:
        cur = _decode_bytes32(proof.leaf_hash_hex, "leaf_hash")
        expected_root = _decode_bytes32(expected_root_hex or proof.merkle_root_hex, "merkle_root")
    except VoucherVerificationError:
        return False

    idx = proof.leaf_index
    for step in proof.steps:
        try:
            sib = _decode_bytes32(step.sibling_hex, "merkle_sibling")
        except VoucherVerificationError:
            return False
        if step.side == "right":
            if idx % 2 != 0:
                return False
            cur = engine.compute_merkle_node(cur, sib)
        elif step.side == "left":
            if idx % 2 != 1:
                return False
            cur = engine.compute_merkle_node(sib, cur)
        else:
            return False
        idx //= 2

    return _ct_equal(cur, expected_root)


# ---------------------------------------------------------------------------
# Client-Side Anonymous PayWord Voucher Wallet
# ---------------------------------------------------------------------------

@dataclass
class PayWordVoucherWallet:
    """Client-side prepaid PayWord hash-chain wallet (`h_0 = H^N(seed)`).

    Holds `chain[0..N]` where `chain[N] = seed` and `chain[i-1] = H(chain[i])` computed
    strictly via `ErgoQwencoinWeights.sha256_bytes()`.
    """

    deposit: int
    unit_cost_sats: int
    epoch: int
    seed: bytes
    blinding_secret: bytes
    chain: list[bytes]  # length == deposit + 1: chain[0] = h_0, chain[deposit] = seed
    secret_commit: bytes
    leaf_hash: bytes
    voucher_nullifier: bytes
    opening: VoucherOpening | None = None
    local_spent: int = 0
    _opened_on_ledger: bool = field(default=False, repr=False)

    @property
    def h0(self) -> bytes:
        return self.chain[0]

    @property
    def h0_hex(self) -> str:
        return self.chain[0].hex()

    @property
    def voucher_nullifier_hex(self) -> str:
        return self.voucher_nullifier.hex()

    @property
    def remaining(self) -> int:
        return self.deposit - self.local_spent

    @classmethod
    def generate(
        cls,
        engine: WeightHashEngine,
        deposit: int,
        *,
        unit_cost_sats: int = 100,
        epoch: int = 1,
        seed: bytes | None = None,
        blinding_secret: bytes | None = None,
    ) -> PayWordVoucherWallet:
        """Generate a fresh PayWord hash-chain voucher strictly in safetensors weights."""
        _require_positive_int(deposit, "deposit")
        _require_nonneg_int(deposit, "deposit", max_bits=64)
        _require_nonneg_int(unit_cost_sats, "unit_cost_sats", max_bits=64)
        _require_nonneg_int(epoch, "epoch", max_bits=32)

        raw_seed = os.urandom(32) if seed is None else bytes(seed)
        raw_blind = os.urandom(32) if blinding_secret is None else bytes(blinding_secret)
        if len(raw_seed) != 32:
            raise VoucherVerificationError(f"seed must be 32 bytes, got {len(raw_seed)} B", code="MALFORMED_SEED")
        if len(raw_blind) != 32:
            raise VoucherVerificationError(
                f"blinding_secret must be 32 bytes, got {len(raw_blind)} B",
                code="MALFORMED_BLINDING_SECRET",
            )

        # PayWord hash chain: chain[N] = seed, chain[i-1] = H(chain[i]), so h_0 = H^N(seed)
        chain: list[bytes] = [b""] * (deposit + 1)
        chain[deposit] = raw_seed
        cur = raw_seed
        for i in range(deposit - 1, -1, -1):
            cur = engine.hash_chain_step(cur)
            chain[i] = cur

        h0 = chain[0]
        secret_commit = engine.compute_secret_commit(raw_blind, h0)
        leaf_hash = engine.compute_voucher_leaf(secret_commit, deposit, unit_cost_sats, epoch)
        voucher_nullifier = engine.compute_voucher_nullifier(raw_blind, leaf_hash, epoch)

        return cls(
            deposit=deposit,
            unit_cost_sats=unit_cost_sats,
            epoch=epoch,
            seed=raw_seed,
            blinding_secret=raw_blind,
            chain=chain,
            secret_commit=secret_commit,
            leaf_hash=leaf_hash,
            voucher_nullifier=voucher_nullifier,
        )

    def mint_request(self) -> VoucherMintRequest:
        """Build a blinded mint request exposing ZERO secrets, ZERO h_0, ZERO PII."""
        return VoucherMintRequest(
            secret_commit_hex=self.secret_commit.hex(),
            deposit=self.deposit,
            unit_cost_sats=self.unit_cost_sats,
            epoch=self.epoch,
        )

    def attach_merkle_proof(
        self,
        engine: WeightHashEngine,
        proof: MerkleInclusionProof,
        merkle_root_hex: str | None = None,
    ) -> VoucherOpening:
        """Verify and attach the issuer's Merkle inclusion proof to create `VoucherOpening`."""
        root_hex = (merkle_root_hex or proof.merkle_root_hex).lower()
        if proof.leaf_hash_hex.lower() != self.leaf_hash.hex():
            raise VoucherVerificationError(
                "Issuer Merkle proof leaf hash does not match wallet voucher leaf",
                code="LEAF_HASH_MISMATCH",
            )
        if not verify_merkle_inclusion_proof(engine, proof, expected_root_hex=root_hex):
            raise VoucherVerificationError(
                "Issuer Merkle inclusion proof failed weight-resident verification",
                code="INVALID_MERKLE_PROOF",
            )
        self.opening = VoucherOpening(
            h0_hex=self.h0_hex,
            blinding_secret_hex=self.blinding_secret.hex(),
            deposit=self.deposit,
            unit_cost_sats=self.unit_cost_sats,
            epoch=self.epoch,
            merkle_root_hex=root_hex,
            merkle_proof=proof,
        )
        return self.opening

    def token_at(self, index: int) -> bytes:
        """Return chain token `h_index` (`0 <= index <= deposit`)."""
        if not (0 <= index <= self.deposit):
            raise IndexError(f"Chain index {index} out of range [0, {self.deposit}]")
        return self.chain[index]

    def next_redemption(
        self,
        steps: int = 1,
        *,
        include_opening: bool | None = None,
        api_action: str = "",
    ) -> RedemptionRequest:
        """Build the next incremental `steps`-credit redemption ticket and advance local cursor."""
        _require_positive_int(steps, "steps")
        if self.local_spent + steps > self.deposit:
            raise InsufficientCreditsError(
                f"Wallet remaining credits ({self.remaining}) < requested steps ({steps})",
                code="INSUFFICIENT_CREDITS",
            )
        target_index = self.local_spent + steps
        attach_opening = (not self._opened_on_ledger) if include_opening is None else include_opening
        if attach_opening and self.opening is None:
            raise VoucherVerificationError(
                "Cannot attach VoucherOpening before attaching issuer Merkle proof",
                code="MISSING_VOUCHER_OPENING",
            )
        req = RedemptionRequest(
            voucher_nullifier_hex=self.voucher_nullifier_hex,
            token_hex=self.chain[target_index].hex(),
            steps=steps,
            opening=self.opening if attach_opening else None,
            api_action=api_action,
        )
        self.local_spent = target_index
        if attach_opening:
            self._opened_on_ledger = True
        return req


# ---------------------------------------------------------------------------
# Weight-Resident Anonymous API Credit Ledger (Zero Accounts / Zero PII)
# ---------------------------------------------------------------------------

class AnonymousCreditLedger:
    """Zero-account prepaid API credit ledger backed strictly by safetensors SHA-256 weights.

    Tracks ONLY:
      - `trusted_pools`: issuer Merkle roots + batch leaf count & total deposited credits
      - `active_vouchers`: blinded `voucher_nullifier` -> `(current_anchor, total_spent, deposit, ...)`
      - `spent_step_nullifiers` & `spent_token_nullifiers` & `exhausted_voucher_nullifiers`
    Never stores user accounts, emails, seeds, or blinding secrets.
    """

    def __init__(self, engine: WeightHashEngine) -> None:
        self.engine = engine
        self.trusted_pools: dict[str, PoolRecord] = {}
        self.active_vouchers: dict[str, VoucherLedgerState] = {}
        self.spent_step_nullifiers: set[str] = set()
        self.spent_token_nullifiers: set[str] = set()
        self.exhausted_voucher_nullifiers: set[str] = set()
        self.receipts: list[RedemptionReceipt] = []

    def mint_batch(self, requests: list[VoucherMintRequest]) -> IssuancePool:
        """Commit a batch of blinded voucher mint requests into a weight-resident Merkle pool."""
        if not requests:
            raise VoucherVerificationError("Cannot mint an empty voucher batch", code="EMPTY_BATCH")

        leaves: list[bytes] = []
        total_deposit = 0
        total_sats = 0
        for req in requests:
            sc = _decode_bytes32(req.secret_commit_hex, "secret_commit")
            leaf = self.engine.compute_voucher_leaf(sc, req.deposit, req.unit_cost_sats, req.epoch)
            leaves.append(leaf)
            total_deposit += req.deposit
            total_sats += req.deposit * req.unit_cost_sats

        root, proofs = build_merkle_tree(self.engine, leaves)
        root_hex = root.hex()
        if root_hex in self.trusted_pools:
            raise DoubleSpendError(
                f"Duplicate Merkle pool root already minted: {root_hex[:16]}...",
                code="DUPLICATE_POOL_ROOT",
            )
        self.trusted_pools[root_hex] = PoolRecord(
            merkle_root_hex=root_hex,
            leaf_count=len(leaves),
            total_deposit=total_deposit,
            total_sats=total_sats,
        )
        return IssuancePool(
            merkle_root_hex=root_hex,
            leaf_hashes_hex=tuple(l.hex() for l in leaves),
            proofs=tuple(proofs),
            total_deposit=total_deposit,
            total_sats=total_sats,
        )

    def mint_voucher(self, request: VoucherMintRequest) -> tuple[str, MerkleInclusionProof]:
        """Convenience wrapper to mint a single blinded voucher into its own pool."""
        pool = self.mint_batch([request])
        return pool.merkle_root_hex, pool.proofs[0]

    def register_trusted_pool(
        self,
        merkle_root_hex: str,
        *,
        leaf_count: int,
        total_deposit: int,
        total_sats: int = 0,
    ) -> None:
        """Register an externally minted issuance pool root for stateless gateway verification."""
        root_bytes = _decode_bytes32(merkle_root_hex, "merkle_root")
        _require_positive_int(leaf_count, "leaf_count")
        _require_positive_int(total_deposit, "total_deposit")
        _require_nonneg_int(total_sats, "total_sats", max_bits=64)
        norm_root = root_bytes.hex()
        self.trusted_pools[norm_root] = PoolRecord(
            merkle_root_hex=norm_root,
            leaf_count=leaf_count,
            total_deposit=total_deposit,
            total_sats=total_sats,
        )

    def verify_merkle_proof(
        self,
        proof: MerkleInclusionProof,
        expected_root_hex: str | None = None,
    ) -> bool:
        """Verify a Merkle inclusion proof in weights (and against pool leaf_count when registered)."""
        root_hex = (expected_root_hex or proof.merkle_root_hex).lower()
        pool = self.trusted_pools.get(root_hex)
        if pool is not None and proof.leaf_count != pool.leaf_count:
            return False
        return verify_merkle_inclusion_proof(self.engine, proof, expected_root_hex=root_hex)

    def verify_chain_steps(self, anchor_hex: str, token_hex: str, steps: int) -> bool:
        """Stateless O(1)-per-step PayWord verification: check `H^steps(token) == anchor` in weights."""
        _require_positive_int(steps, "steps")
        anchor = _decode_bytes32(anchor_hex, "anchor")
        token = _decode_bytes32(token_hex, "token")
        derived = self.engine.hash_chain_advance(token, steps)
        return _ct_equal(derived, anchor)

    def verify_opening(self, opening: VoucherOpening) -> tuple[bytes, bytes, bytes]:
        """Verify a `VoucherOpening` strictly in weights; return `(secret_commit, leaf_hash, voucher_nullifier)`."""
        root_bytes = _decode_bytes32(opening.merkle_root_hex, "merkle_root")
        root_hex = root_bytes.hex()
        pool = self.trusted_pools.get(root_hex)
        if pool is None:
            raise VoucherVerificationError(
                f"Unrecognized issuance Merkle root: {root_hex[:16]}...",
                code="UNKNOWN_MERKLE_ROOT",
            )
        if opening.merkle_proof.merkle_root_hex.lower() != root_hex:
            raise VoucherVerificationError(
                "Merkle proof root does not match VoucherOpening merkle_root_hex",
                code="INVALID_MERKLE_PROOF",
            )
        if opening.merkle_proof.leaf_count != pool.leaf_count:
            raise VoucherVerificationError(
                f"Merkle proof leaf_count mismatch: {opening.merkle_proof.leaf_count} != {pool.leaf_count}",
                code="INVALID_MERKLE_PROOF",
            )

        h0 = _decode_bytes32(opening.h0_hex, "h0")
        blinding_secret = _decode_bytes32(opening.blinding_secret_hex, "blinding_secret")
        proof_leaf = _decode_bytes32(opening.merkle_proof.leaf_hash_hex, "proof.leaf_hash")

        secret_commit = self.engine.compute_secret_commit(blinding_secret, h0)
        leaf_hash = self.engine.compute_voucher_leaf(
            secret_commit, opening.deposit, opening.unit_cost_sats, opening.epoch
        )
        if not _ct_equal(leaf_hash, proof_leaf):
            raise VoucherVerificationError(
                "Recomputed voucher leaf hash does not match Merkle proof leaf",
                code="LEAF_HASH_MISMATCH",
            )
        if not verify_merkle_inclusion_proof(self.engine, opening.merkle_proof, expected_root_hex=root_hex):
            raise VoucherVerificationError(
                "Voucher Merkle inclusion proof failed weight-resident SHA-256 verification",
                code="INVALID_MERKLE_PROOF",
            )

        voucher_nullifier = self.engine.compute_voucher_nullifier(blinding_secret, leaf_hash, opening.epoch)
        return secret_commit, leaf_hash, voucher_nullifier

    def redeem(self, request: RedemptionRequest) -> RedemptionReceipt:
        """Atomically verify and settle `request.steps` prepaid API credits strictly in weights.

        On first spend of a voucher, verifies `request.opening` (Merkle inclusion + blinding
        commitment + blinded nullifier derivation) and discards `blinding_secret`.
        On every subsequent incremental spend, performs O(k) PayWord hash-chain verification
        (`k` calls to `ErgoQwencoinWeights.sha256_bytes()`) + nullifier checks.
        """
        calls_before = self.engine.call_count
        steps = _require_positive_int(request.steps, "steps")
        vnull_bytes = _decode_bytes32(request.voucher_nullifier_hex, "voucher_nullifier")
        token_bytes = _decode_bytes32(request.token_hex, "token")
        vnull_hex = vnull_bytes.hex()

        if vnull_hex in self.exhausted_voucher_nullifiers:
            raise DoubleSpendError(
                f"Voucher nullifier {vnull_hex[:16]}... is already exhausted",
                code="VOUCHER_EXHAUSTED",
            )

        existing = self.active_vouchers.get(vnull_hex)
        if existing is not None:
            if request.opening is not None:
                # Re-presenting an opening must remain consistent and NEVER reset spent balance
                _, _, derived_vnull = self.verify_opening(request.opening)
                if not _ct_equal(derived_vnull, vnull_bytes):
                    raise VoucherVerificationError(
                        "VoucherOpening nullifier mismatch against active voucher",
                        code="NULLIFIER_MISMATCH",
                    )
                if (
                    request.opening.deposit != existing.deposit
                    or request.opening.unit_cost_sats != existing.unit_cost_sats
                    or request.opening.epoch != existing.epoch
                    or request.opening.merkle_root_hex.lower() != existing.merkle_root_hex
                ):
                    raise VoucherVerificationError(
                        "VoucherOpening parameters conflict with active voucher state",
                        code="OPENING_STATE_CONFLICT",
                    )
            current_anchor = _decode_bytes32(existing.current_anchor_hex, "current_anchor")
            prev_spent = existing.total_spent
            deposit = existing.deposit
            unit_cost_sats = existing.unit_cost_sats
            epoch = existing.epoch
            merkle_root_hex = existing.merkle_root_hex
        else:
            if request.opening is None:
                raise VoucherVerificationError(
                    "First redemption for an unactivated voucher requires VoucherOpening",
                    code="MISSING_VOUCHER_OPENING",
                )
            _, _, derived_vnull = self.verify_opening(request.opening)
            if not _ct_equal(derived_vnull, vnull_bytes):
                raise VoucherVerificationError(
                    "Provided voucher_nullifier does not match VoucherOpening derivation",
                    code="NULLIFIER_MISMATCH",
                )
            current_anchor = _decode_bytes32(request.opening.h0_hex, "opening.h0")
            prev_spent = 0
            deposit = request.opening.deposit
            unit_cost_sats = request.opening.unit_cost_sats
            epoch = request.opening.epoch
            merkle_root_hex = request.opening.merkle_root_hex.lower()

        # Check token replay BEFORE overdraft so replaying a large spent step still reports DOUBLE_SPEND_REPLAY
        token_null_bytes = self.engine.compute_token_nullifier(vnull_bytes, token_bytes)
        token_null_hex = token_null_bytes.hex()
        if token_null_hex in self.spent_token_nullifiers:
            raise DoubleSpendError(
                f"Replayed PayWord token detected for voucher {vnull_hex[:16]}...",
                code="DOUBLE_SPEND_REPLAY",
            )

        new_spent = prev_spent + steps
        if new_spent > deposit:
            raise InsufficientCreditsError(
                f"Requested {steps} credits exceeds remaining {deposit - prev_spent} (deposit={deposit})",
                code="INSUFFICIENT_CREDITS",
            )

        step_null_bytes = self.engine.compute_step_nullifier(vnull_bytes, token_bytes, prev_spent, new_spent)
        step_null_hex = step_null_bytes.hex()
        if step_null_hex in self.spent_step_nullifiers:
            raise DoubleSpendError(
                f"Replayed step nullifier detected for voucher {vnull_hex[:16]}...",
                code="DOUBLE_SPEND_REPLAY",
            )

        # Core PayWord verification: apply weight-resident sha256_bytes() exactly `steps` times
        derived_anchor = self.engine.hash_chain_advance(token_bytes, steps)
        if not _ct_equal(derived_anchor, current_anchor):
            raise VoucherVerificationError(
                f"PayWord hash-chain verification failed after {steps} weight SHA-256 steps",
                code="INVALID_HASH_CHAIN_PROOF",
            )

        # All cryptographic & conservation checks passed -> commit state atomically
        remaining = deposit - new_spent
        if new_spent + remaining != deposit:
            raise LedgerError("Conservation invariant violated", code="CONSERVATION_ERROR")
        exhausted = remaining == 0

        self.active_vouchers[vnull_hex] = VoucherLedgerState(
            voucher_nullifier_hex=vnull_hex,
            current_anchor_hex=token_bytes.hex(),
            total_spent=new_spent,
            deposit=deposit,
            unit_cost_sats=unit_cost_sats,
            epoch=epoch,
            merkle_root_hex=merkle_root_hex,
            exhausted=exhausted,
        )
        self.spent_token_nullifiers.add(token_null_hex)
        self.spent_step_nullifiers.add(step_null_hex)
        if exhausted:
            self.exhausted_voucher_nullifiers.add(vnull_hex)

        merkle_root_bytes = _decode_bytes32(merkle_root_hex, "merkle_root")
        receipt_hash_bytes = self.engine.compute_receipt_hash(
            step_null_bytes, merkle_root_bytes, steps, new_spent, remaining
        )
        calls_used = self.engine.call_count - calls_before
        receipt = RedemptionReceipt(
            voucher_nullifier_hex=vnull_hex,
            step_nullifier_hex=step_null_hex,
            token_nullifier_hex=token_null_hex,
            merkle_root_hex=merkle_root_hex,
            steps_redeemed=steps,
            prev_spent=prev_spent,
            total_spent=new_spent,
            remaining=remaining,
            deposit=deposit,
            unit_cost_sats=unit_cost_sats,
            sats_settled=steps * unit_cost_sats,
            new_anchor_hex=token_bytes.hex(),
            receipt_hash_hex=receipt_hash_bytes.hex(),
            api_action=request.api_action,
            weight_sha256_calls=calls_used,
            in_weights=True,
        )
        self.receipts.append(receipt)
        return receipt

    def verify_receipt(self, receipt: RedemptionReceipt) -> bool:
        """Independently verify a `RedemptionReceipt` strictly in weights + check conservation."""
        if receipt.steps_redeemed <= 0:
            return False
        if receipt.prev_spent + receipt.steps_redeemed != receipt.total_spent:
            return False
        if receipt.total_spent + receipt.remaining != receipt.deposit:
            return False
        if receipt.sats_settled != receipt.steps_redeemed * receipt.unit_cost_sats:
            return False
        try:
            step_null = _decode_bytes32(receipt.step_nullifier_hex, "step_nullifier")
            root = _decode_bytes32(receipt.merkle_root_hex, "merkle_root")
            expected = _decode_bytes32(receipt.receipt_hash_hex, "receipt_hash")
        except VoucherVerificationError:
            return False
        recomputed = self.engine.compute_receipt_hash(
            step_null, root, receipt.steps_redeemed, receipt.total_spent, receipt.remaining
        )
        return _ct_equal(recomputed, expected)

    def voucher_status(self, voucher_nullifier_hex: str) -> dict[str, Any]:
        """Return anonymous credit accounting for a blinded voucher nullifier."""
        vnull = _decode_bytes32(voucher_nullifier_hex, "voucher_nullifier").hex()
        state = self.active_vouchers.get(vnull)
        if state is None:
            return {
                "voucher_nullifier_hex": vnull,
                "active": False,
                "exhausted": vnull in self.exhausted_voucher_nullifiers,
            }
        return {"active": True, **state.to_dict()}

    def conservation_snapshot(self) -> dict[str, Any]:
        """Compute and verify exact credit conservation across every active voucher and pool."""
        total_deposited = sum(p.total_deposit for p in self.trusted_pools.values())
        total_spent = sum(v.total_spent for v in self.active_vouchers.values())
        active_deposited = sum(v.deposit for v in self.active_vouchers.values())
        active_remaining = sum(v.remaining for v in self.active_vouchers.values())
        unactivated_deposited = total_deposited - active_deposited
        total_remaining = active_remaining + unactivated_deposited

        per_voucher_ok = all(
            (v.total_spent + v.remaining == v.deposit) and (0 <= v.total_spent <= v.deposit)
            for v in self.active_vouchers.values()
        )
        global_ok = (
            per_voucher_ok
            and unactivated_deposited >= 0
            and (total_spent + total_remaining == total_deposited)
        )
        return {
            "total_deposited": total_deposited,
            "total_spent": total_spent,
            "total_remaining": total_remaining,
            "active_deposited": active_deposited,
            "active_remaining": active_remaining,
            "unactivated_deposited": unactivated_deposited,
            "per_voucher_conserved": per_voucher_ok,
            "conserved": global_ok,
            "trusted_pool_count": len(self.trusted_pools),
            "active_voucher_count": len(self.active_vouchers),
            "exhausted_voucher_count": len(self.exhausted_voucher_nullifiers),
            "spent_step_nullifier_count": len(self.spent_step_nullifiers),
            "spent_token_nullifier_count": len(self.spent_token_nullifiers),
            "weight_sha256_calls": self.engine.call_count,
            "max_input_bytes": self.engine.max_input_bytes,
            "in_weights": True,
        }

    def export_state(self) -> dict[str, Any]:
        """Export zero-account, zero-secret ledger state snapshot."""
        return {
            "trusted_pools": {
                k: {
                    "merkle_root_hex": p.merkle_root_hex,
                    "leaf_count": p.leaf_count,
                    "total_deposit": p.total_deposit,
                    "total_sats": p.total_sats,
                }
                for k, p in sorted(self.trusted_pools.items())
            },
            "active_vouchers": {k: v.to_dict() for k, v in sorted(self.active_vouchers.items())},
            "spent_step_nullifiers": sorted(self.spent_step_nullifiers),
            "spent_token_nullifiers": sorted(self.spent_token_nullifiers),
            "exhausted_voucher_nullifiers": sorted(self.exhausted_voucher_nullifiers),
            "conservation": self.conservation_snapshot(),
        }


# ---------------------------------------------------------------------------
# Weight-Circuit Ablation Proof & End-to-End Demo
# ---------------------------------------------------------------------------

def run_ablation_proof(
    shard_path: Path | str | None = None,
    *,
    ablate: str = "round",
    deposit: int = 8,
    redeem_steps: int = 2,
) -> dict[str, Any]:
    """Prove that ablating `sha256.<ablate>` weights breaks voucher verification & redemption."""
    if ablate not in ("all", "pad", "schedule", "round", "feed"):
        raise ValueError(f"Ablation proof requires a non-empty SHA-256 selector, got {ablate!r}")
    _require_positive_int(deposit, "deposit")
    _require_positive_int(redeem_steps, "redeem_steps")
    if redeem_steps > deposit:
        raise ValueError("redeem_steps must be <= deposit")

    intact_engine = WeightHashEngine(load_weights(shard_path, ablate=""))
    ablated_engine = WeightHashEngine(load_weights(shard_path, ablate=ablate))

    # Deterministic seeds for reproducible proof output
    seed_main = bytes(range(1, 33))
    blind_main = bytes(range(33, 65))
    decoy_wallets = [
        PayWordVoucherWallet.generate(
            intact_engine,
            deposit=4,
            unit_cost_sats=100,
            epoch=1,
            seed=bytes([(i * 17 + b) & 0xFF for b in range(32)]),
            blinding_secret=bytes([(i * 29 + b) & 0xFF for b in range(32)]),
        )
        for i in range(1, 4)
    ]

    # 1. Mint a 4-voucher Merkle pool (depth=2) using intact weights
    wallet = PayWordVoucherWallet.generate(
        intact_engine,
        deposit=deposit,
        unit_cost_sats=100,
        epoch=1,
        seed=seed_main,
        blinding_secret=blind_main,
    )
    intact_ledger = AnonymousCreditLedger(intact_engine)
    batch_reqs = [wallet.mint_request()] + [w.mint_request() for w in decoy_wallets]
    pool = intact_ledger.mint_batch(batch_reqs)
    opening = wallet.attach_merkle_proof(intact_engine, pool.proofs[0], pool.merkle_root_hex)

    # 2. Redeem `redeem_steps` credits on intact ledger -> MUST succeed + conserve credits
    req = wallet.next_redemption(steps=redeem_steps, api_action="inference.chat")
    receipt = intact_ledger.redeem(req)
    intact_redeem_ok = (
        receipt.total_spent == redeem_steps
        and receipt.remaining == deposit - redeem_steps
        and (receipt.total_spent + receipt.remaining == receipt.deposit)
        and intact_ledger.verify_receipt(receipt)
    )

    # 3. Compute PayWord chain & nullifier under ablated weights -> MUST diverge
    ablated_wallet = PayWordVoucherWallet.generate(
        ablated_engine,
        deposit=deposit,
        unit_cost_sats=100,
        epoch=1,
        seed=seed_main,
        blinding_secret=blind_main,
    )
    h0_diverged = not _ct_equal(wallet.h0, ablated_wallet.h0)
    ablated_nullifier_same_leaf = ablated_engine.compute_voucher_nullifier(
        blind_main, wallet.leaf_hash, wallet.epoch
    )
    ablated_nullifier_diverged = not _ct_equal(wallet.voucher_nullifier, ablated_nullifier_same_leaf)

    # 4. Attempt to verify the EXACT intact Merkle proof, PayWord step, and redemption on ablated ledger
    ablated_ledger = AnonymousCreditLedger(ablated_engine)
    ablated_ledger.register_trusted_pool(
        pool.merkle_root_hex,
        leaf_count=len(batch_reqs),
        total_deposit=pool.total_deposit,
        total_sats=pool.total_sats,
    )
    ablated_merkle_proof_rejected = not ablated_ledger.verify_merkle_proof(
        opening.merkle_proof, expected_root_hex=pool.merkle_root_hex
    )
    ablated_chain_step_rejected = not ablated_ledger.verify_chain_steps(
        wallet.h0_hex, req.token_hex, redeem_steps
    )
    ablated_ledger_redeem_rejected = False
    ablated_rejection_code = ""
    try:
        ablated_ledger.redeem(req)
    except VoucherVerificationError as exc:
        ablated_ledger_redeem_rejected = True
        ablated_rejection_code = exc.code

    # 5. Reverse check: ablated-minted chain token must fail PayWord verification on intact weights
    reverse_chain_rejected = not intact_ledger.verify_chain_steps(
        ablated_wallet.h0_hex, ablated_wallet.token_at(redeem_steps).hex(), redeem_steps
    )

    max_bytes = max(intact_engine.max_input_bytes, ablated_engine.max_input_bytes)
    proof_passed = all(
        [
            intact_redeem_ok,
            h0_diverged,
            ablated_nullifier_diverged,
            ablated_merkle_proof_rejected,
            ablated_chain_step_rejected,
            ablated_ledger_redeem_rejected,
            reverse_chain_rejected,
            max_bytes <= WEIGHT_SHA256_MAX_BYTES,
        ]
    )

    return {
        "proof_passed": proof_passed,
        "ablate_selector": ablate,
        "deposit": deposit,
        "redeem_steps": redeem_steps,
        "intact_redeem_ok": intact_redeem_ok,
        "intact_total_spent": receipt.total_spent,
        "intact_remaining": receipt.remaining,
        "conservation_ok": (receipt.total_spent + receipt.remaining == deposit),
        "h0_intact": wallet.h0_hex,
        "h0_ablated": ablated_wallet.h0_hex,
        "h0_diverged": h0_diverged,
        "ablated_nullifier_diverged": ablated_nullifier_diverged,
        "ablated_merkle_proof_rejected": ablated_merkle_proof_rejected,
        "ablated_chain_step_rejected": ablated_chain_step_rejected,
        "ablated_ledger_redeem_rejected": ablated_ledger_redeem_rejected,
        "ablated_rejection_code": ablated_rejection_code,
        "reverse_chain_rejected": reverse_chain_rejected,
        "intact_weight_sha256_calls": intact_engine.call_count,
        "ablated_weight_sha256_calls": ablated_engine.call_count,
        "max_input_bytes": max_bytes,
        "in_weights": True,
        "zero_hashlib": "hashlib" not in sys.modules or sys.modules["hashlib"] is None,
    }


def run_demo(shard_path: Path | str | None = None, *, deposit: int = 10) -> dict[str, Any]:
    """Run an end-to-end anonymous PayWord API voucher mint -> redeem -> replay-reject demo."""
    engine = WeightHashEngine(load_weights(shard_path, ablate=""))
    ledger = AnonymousCreditLedger(engine)

    w1 = PayWordVoucherWallet.generate(engine, deposit=deposit, unit_cost_sats=50, epoch=7)
    w2 = PayWordVoucherWallet.generate(engine, deposit=4, unit_cost_sats=50, epoch=7)
    pool = ledger.mint_batch([w1.mint_request(), w2.mint_request()])
    w1.attach_merkle_proof(engine, pool.proofs[0], pool.merkle_root_hex)
    w2.attach_merkle_proof(engine, pool.proofs[1], pool.merkle_root_hex)

    # Incremental redemptions partitioning `deposit`
    plan = [1, 3, 2, deposit - 6] if deposit > 6 else [1, deposit - 1]
    plan = [k for k in plan if k > 0]
    receipts: list[dict[str, Any]] = []
    first_req: RedemptionRequest | None = None
    for idx, k in enumerate(plan):
        req = w1.next_redemption(steps=k, api_action=f"api.call.{idx + 1}")
        if first_req is None:
            first_req = req
        rcpt = ledger.redeem(req)
        receipts.append(rcpt.to_dict())

    # Replay check
    replay_rejected = False
    if first_req is not None:
        try:
            ledger.redeem(first_req)
        except DoubleSpendError:
            replay_rejected = True

    # Tampered token check on w2
    tamper_rejected = False
    w2_req = w2.next_redemption(steps=1, api_action="api.tamper.test")
    bad_tok = bytearray(bytes.fromhex(w2_req.token_hex))
    bad_tok[0] ^= 0x01
    bad_req = RedemptionRequest(
        voucher_nullifier_hex=w2_req.voucher_nullifier_hex,
        token_hex=bytes(bad_tok).hex(),
        steps=w2_req.steps,
        opening=w2_req.opening,
        api_action=w2_req.api_action,
    )
    try:
        ledger.redeem(bad_req)
    except VoucherVerificationError:
        tamper_rejected = True

    # Genuine w2 redemption still succeeds (no DoS poisoning from rejected bad_req!)
    w2_rcpt = ledger.redeem(w2_req)
    snap = ledger.conservation_snapshot()

    return {
        "ok": bool(snap["conserved"] and replay_rejected and tamper_rejected and w2_rcpt.total_spent == 1),
        "merkle_root_hex": pool.merkle_root_hex,
        "voucher1_nullifier_hex": w1.voucher_nullifier_hex,
        "voucher1_redemptions": receipts,
        "voucher2_first_receipt": w2_rcpt.to_dict(),
        "replay_rejected": replay_rejected,
        "tamper_rejected": tamper_rejected,
        "conservation": snap,
        "in_weights": True,
        "zero_hashlib": "hashlib" not in sys.modules or sys.modules["hashlib"] is None,
    }


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Weight-Resident Hash-Chained Anonymous API Credit Ledger (ZERO hashlib)."
    )
    p.add_argument(
        "--shard",
        default=None,
        help="Path to artifacts/model-qwencoin-circuits.safetensors (defaults to repo shard or QWENCOIN_CIRCUITS_SHARD).",
    )
    p.add_argument(
        "--ablate",
        default="",
        choices=["", "all", "pad", "schedule", "round", "feed"],
        help="Run live weight-circuit ablation break proof (e.g. --ablate=round).",
    )
    p.add_argument(
        "--deposit",
        type=int,
        default=8,
        help="Credit deposit length N for demo or ablation proof (default: 8).",
    )
    p.add_argument(
        "--demo",
        action="store_true",
        help="Run end-to-end anonymous mint, incremental redemption, replay, and tamper demo.",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    if args.ablate:
        report = run_ablation_proof(args.shard, ablate=args.ablate, deposit=args.deposit)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["proof_passed"] else 1
    report = run_demo(args.shard, deposit=args.deposit)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
