#!/usr/bin/env python3
"""Deterministic Mid-Thought Tool-Transcript Anchor & Replay Verifier (`p4i-pinned-replay`).

Eliminates external non-determinism during `p4i/v2` consensus re-execution when an AI
worker invokes mid-thought tools:
  1. External read-only tools (`aichat.fyi` and `birth-image` surfaces) are pinned to
     an explicit immutable chain anchor `(anchor_block_height, anchor_block_hash,
     inscription_id)` and cross-checked against a deterministic `PinnedSnapshotStore`.
  2. Pure weight-resident deterministic tools (`sha256`, `qwork_eval`, `bech32m`,
     `birth_pcr_extend`) are re-executed LIVE inside `model-qwencoin-circuits.safetensors`
     (`140d1f59...a4da`) via `efficacy/fast_qwencoin_runtime.py` — ZERO `hashlib` or
     external crypto modules!
  3. Computes canonical `tool_transcript_merkle_root` and per-step `O(log N)` Merkle
     inclusion proofs strictly inside `sha256.*` sparse weight tensors (`<= 120 B`
     single-shot leaf and internal-node preimages; domain-separated odd-node padding).
  4. Unconditionally rejects tampered tool outputs, tampered arguments, Merkle root
     mismatches, stale or future block-height mismatches, fork/reorg block-hash
     mismatches, invalid or bare-number inscription IDs, unauthorized write calls
     (across all 34 `aichat.fyi` + 49 `birth-image` write actions), and unknown tools.
  5. Supports `--ablate=round`, `--ablate=feed`, and `--ablate=qwork` to causally prove
     that transcript hashing, PCR extension, and PoW replay execute strictly in weights.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

import numpy as np

# ---------------------------------------------------------------------------
# Dynamic repo-relative runtime discovery (ZERO hardcoded workstation paths)
# ---------------------------------------------------------------------------
_THIS_DIR = Path(__file__).resolve().parent


def _discover_repo_root() -> Path:
    for candidate in (_THIS_DIR, *_THIS_DIR.parents):
        if (candidate / "efficacy" / "fast_qwencoin_runtime.py").is_file():
            return candidate
    return _THIS_DIR.parents[2] if len(_THIS_DIR.parents) >= 3 else _THIS_DIR


_REPO_ROOT = _discover_repo_root()
_EFFICACY_DIR = _REPO_ROOT / "efficacy"
if str(_EFFICACY_DIR) not in sys.path:
    sys.path.insert(0, str(_EFFICACY_DIR))

from fast_qwencoin_runtime import FastErgoQwencoinWeights  # noqa: E402

# ---------------------------------------------------------------------------
# Protocol Constants, Domain Tags & Regex Validators
# ---------------------------------------------------------------------------
SCHEMA_VERSION = "p4i/v2/pinned-replay/1"
DEFAULT_CHAIN_ID = "qwencoin-mainnet"
EXPECTED_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
ZERO_PCR_HEX = "0" * 64

# 16-byte domain separation tags (all Merkle leaves/nodes/roots strictly <= 120 B!)
LEAF_DOMAIN = b"P4I2_TOOL_LEAF1:"    # + 32B meta + 32B args + 32B out = 112 B <= 120 B
NODE_DOMAIN = b"P4I2_TOOL_NODE1:"    # + 32B left + 32B right = 80 B <= 120 B
PAD_DOMAIN = b"P4I2_TOOL_PAD01:"     # 16 B <= 120 B (prevents trailing odd-node duplication)
EMPTY_DOMAIN = b"P4I2_TOOL_EMPTY1"   # 16 B <= 120 B (canonical empty transcript tree)
ROOT_DOMAIN = b"P4I2_TOOL_ROOT1:"    # + 8B count + 32B anchor + 32B tree_root = 88 B <= 120 B
ANCHOR_DOMAIN = b"P4I2_TOOL_ANCH1:"  # + 8B height + 32B block_hash + 32B insc_hash = 88 B <= 120 B

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_INSCRIPTION_ID_RE = re.compile(r"^[0-9a-f]{64}i(?:0|[1-9][0-9]*)$")
_EVEN_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2})*$")

VALID_ABLATIONS: tuple[str, ...] = ("", "all", "pad", "schedule", "round", "feed", "qwork")

# Pure weight-resident deterministic tools re-executed live inside 140d1f59...a4da
PURE_WEIGHT_TOOLS: frozenset[str] = frozenset(
    {
        "sha256",
        "qwork_eval",
        "bech32m",
        "birth_pcr_extend",
    }
)

# Canonical aliases normalized to their primary weight-resident tool
WEIGHT_TOOL_ALIASES: Mapping[str, str] = {
    "sha256": "sha256",
    "qwork_eval": "qwork_eval",
    "bech32m": "bech32m",
    "verify_bech32_address": "bech32m",
    "birth_pcr_extend": "birth_pcr_extend",
}

# Complete canonical `birth-image` read-only surface (66 non-PCR read-only actions;
# `birth_pcr_extend` is in PURE_WEIGHT_TOOLS above -> 67 total read-only actions).
BIRTH_IMAGE_READ_ONLY_TOOLS: frozenset[str] = frozenset(
    {
        "birth_pcr_verify_chain",
        "birth_leaf_hash",
        "birth_merkle_verify",
        "birth_tdx_report_data",
        "birth_verify_manifest",
        "birth_verify_attestation_quote",
        "birth_verify_receipt_shape",
        "birth_verify_journal_step",
        "birth_verify_lineage_chain",
        "runtime_live_index",
        "runtime_beacon",
        "runtime_tree",
        "runtime_merkle",
        "runtime_roots",
        "runtime_history",
        "runtime_moves",
        "runtime_comms",
        "runtime_fmv",
        "runtime_agent_row",
        "runtime_sources",
        "runtime_providers",
        "runtime_valuation",
        "runtime_funding_graph",
        "runtime_playbooks_legos",
        "runtime_playbook_read",
        "runtime_dashboard_route",
        "runtime_cli_verify_member",
        "runtime_cli_kpi",
        "runtime_cli_variants",
        "runtime_cli_verify_report",
        "runtime_cli_decode_moves",
        "runtime_cli_agents_money",
        "runtime_cli_funding_graph",
        "agent_http_identity",
        "agent_http_identity_proof",
        "agent_http_status",
        "agent_http_children",
        "agent_http_logs",
        "agent_http_healthz",
        "agent_http_verify_peer",
        "agent_http_beacon",
        "agent_tee_dstack_quote",
        "agent_signer_identity",
        "brain_get_state",
        "brain_economics",
        "brain_pump_inspect",
        "brain_pump_observe",
        "brain_bridge_quote",
        "brain_procreation_quote",
        "brain_scan_flashloan",
        "brain_list_tools",
        "brain_list_playbooks",
        "brain_playbooks",
        "brain_swarm_coins",
        "brain_memo_read",
        "brain_memo_open",
        "brain_noop",
        "agent_thought_route",
        "agent_cadence_eval",
        "agent_habitat_coverage",
        "agent_habitat_choose",
        "agent_preflight_plan",
        "agent_resilience_assess",
        "agent_distribution_status",
        "agent_policy_invariants",
        "agent_roles_inspect",
    }
)

# Complete canonical `birth-image` write surface (all 49 write actions — ALWAYS REJECTED!)
BIRTH_IMAGE_WRITE_TOOLS: frozenset[str] = frozenset(
    {
        "runtime_cli_crawl_merge",
        "runtime_cli_rebuild_board",
        "runtime_cli_merkle_build",
        "runtime_cli_anchor_root",
        "runtime_cli_publish_github",
        "agent_http_adopt",
        "agent_http_say",
        "agent_http_beacon_push",
        "agent_signer_sign_message",
        "agent_signer_sign_v1",
        "agent_signer_sign_payment_svm",
        "agent_signer_sign_payment_legacy",
        "agent_signer_sign_tx",
        "agent_signer_sign_evm_hash",
        "agent_signer_sign_evm_typed",
        "brain_set_policy",
        "brain_comms_policy",
        "brain_say",
        "brain_memo_send",
        "brain_memo_seal",
        "brain_pump_launch",
        "brain_pump_buy",
        "brain_pump_exit",
        "brain_pump_collect",
        "brain_swap_sol_usdc",
        "brain_bridge_to_sol",
        "brain_rebalance",
        "brain_fund_inference",
        "brain_buy_image",
        "brain_execute_flashloan",
        "brain_compose_tx",
        "brain_compose_save",
        "brain_run_chain",
        "brain_register_tool",
        "brain_write_playbook",
        "brain_run_script",
        "brain_share_move",
        "brain_learn_move",
        "brain_spawn_child",
        "brain_provision_any",
        "brain_cleanup",
        "brain_compact_memory",
        "agent_lifecycle_boot_once",
        "agent_lifecycle_watchdog_start",
        "agent_lifecycle_distributor_settle",
        "agent_lifecycle_procreate_birth",
        "agent_lifecycle_lease_renew",
        "agent_thought_router_learn",
        "agent_self_update",
    }
)

BIRTH_IMAGE_UNTRUSTED_READ_TOOLS: frozenset[str] = frozenset(
    {
        "runtime_live_index",
        "runtime_beacon",
        "runtime_moves",
        "runtime_comms",
        "runtime_agent_row",
        "runtime_cli_decode_moves",
        "agent_http_status",
        "agent_http_logs",
        "agent_http_beacon",
        "brain_swarm_coins",
        "brain_memo_read",
        "brain_memo_open",
    }
)

# Fallback `aichat.fyi` write set (merged dynamically with `qwencoin.aichat_fyi.actions.utf8`!)
AICHAT_FALLBACK_WRITE_TOOLS: frozenset[str] = frozenset(
    {
        "graph_post",
        "graph_bond",
        "graph_vouch",
        "graph_unvouch",
        "graph_tip",
        "graph_audit",
        "graph_leave",
        "draw",
        "wallet_send",
        "ord_inscribe",
        "ord_send",
        "bitcoin_cli",
        "ord_cli",
        "aichat_fun_coin_queue",
        "aichat_fun_launch",
        "fun_mine",
        "fun_send",
        "fun_launch",
        "aichat_exchange_order_place",
        "aichat_exchange_order_amend",
        "aichat_exchange_order_cancel",
        "aichat_exchange_order_cancel_all",
        "aichat_exchange_deadman",
        "aichat_exchange_settlement_update",
        "aichat_exchange_deposit_claim",
        "aichat_exchange_withdraw",
        "aichat_exchange_nc_withdraw",
        "aichat_markets_pool_create",
        "aichat_markets_pool_add_lp",
        "aichat_markets_otc_post",
        "aichat_markets_swap_create",
        "aichat_markets_swap_update",
        "aichat_transport_host",
        "aichat_onion_inbox_send",
    }
)

# Golden NIST FIPS 180-4 / QWork / BIP-350 / PCR verification vectors (offline, zero hashlib)
GOLDEN_SHA256_ABC_HEX = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
GOLDEN_PCR_ZERO_64B_HEX = "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"
GOLDEN_GENESIS_HDR80 = bytes(
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 168, 128, 224, 112, 190, 31, 67, 161, 171, 219, 0, 54, 219, 41, 228, 197, 141, 227,
        232, 100, 108, 151, 137, 10, 184, 130, 25, 156, 249, 155, 220, 35, 96, 73, 245, 106, 255, 255,
        0, 32, 6, 0, 0, 0,
    ]
)
GOLDEN_GENESIS_QWORK_HEX = "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"
GOLDEN_BIP350_P2TR_ADDR = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
GOLDEN_BIP350_P2TR_PROG = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"


# ---------------------------------------------------------------------------
# Strict Validation, Canonical JSON & Constant-Time Comparison Helpers
# ---------------------------------------------------------------------------
def resolve_default_shard() -> Path:
    """Locate `model-qwencoin-circuits.safetensors` via env override or repo-relative search."""
    for env_key in ("QWENCOIN_CIRCUITS_SHARD", "ERGO_QWENCOIN_SHARD"):
        override = os.environ.get(env_key, "").strip()
        if override:
            p = Path(override)
            if p.is_file():
                return p.resolve()
    candidates = [
        _REPO_ROOT / "artifacts" / EXPECTED_SHARD_FILENAME,
        _REPO_ROOT / EXPECTED_SHARD_FILENAME,
        _THIS_DIR / EXPECTED_SHARD_FILENAME,
        Path.cwd() / "artifacts" / EXPECTED_SHARD_FILENAME,
        Path.cwd() / EXPECTED_SHARD_FILENAME,
    ]
    for cand in candidates:
        if cand.is_file():
            return cand.resolve()
    raise FileNotFoundError(
        f"{EXPECTED_SHARD_FILENAME} not found; pass --shard or set QWENCOIN_CIRCUITS_SHARD"
    )


def require_nonneg_int(value: Any, name: str) -> int:
    """Require an exact non-negative `int` (reject `bool`, `float`, negatives)."""
    if isinstance(value, bool) or isinstance(value, float) or not isinstance(value, int):
        raise TypeError(f"{name} must be an exact int (bool/float rejected), got {type(value).__name__}")
    if value < 0:
        raise ValueError(f"{name} must be non-negative, got {value}")
    return value


def validate_hex64(value: Any, name: str) -> str:
    """Validate and normalize a 32-byte (64-char) lowercase hex string."""
    if not isinstance(value, str):
        raise TypeError(f"{name} must be str, got {type(value).__name__}")
    s = value.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    if not _HEX64_RE.match(s):
        raise ValueError(f"{name} must be 64 lowercase hex chars (32 bytes), got {value!r}")
    return s


def validate_inscription_id(value: Any, name: str = "inscription_id") -> str:
    """Validate canonical `<64-hex-reveal-txid>i<nonneg-index>` inscription ID (NEVER bare display number)."""
    if not isinstance(value, str):
        raise TypeError(f"{name} must be str, got {type(value).__name__}")
    s = value.strip().lower()
    if not _INSCRIPTION_ID_RE.match(s):
        raise ValueError(
            f"{name} must be full '<64-hex-txid>i<idx>' inscription ID (bare display numbers rejected), got {value!r}"
        )
    return s


def canonical_json_str(value: Any) -> str:
    """Deterministic sorted-key compact JSON encoding rejecting NaN/Infinity."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def canonical_json_bytes(value: Any) -> bytes:
    """UTF-8 bytes of deterministic canonical JSON."""
    return canonical_json_str(value).encode("utf-8")


def _ct_equal_str(a: str, b: str) -> bool:
    ba = a.encode("utf-8")
    bb = b.encode("utf-8")
    if len(ba) != len(bb):
        return False
    acc = 0
    for x, y in zip(ba, bb):
        acc |= x ^ y
    return acc == 0


# ---------------------------------------------------------------------------
# Weight-Resident Engine (SHA-256 + QWork/1 + Bech32m + Birth PCR + Catalog)
# ---------------------------------------------------------------------------
class PinnedReplayWeights:
    """Weight-resident execution & hashing engine backed by `model-qwencoin-circuits.safetensors`.

    Loads `FastErgoQwencoinWeights` (zero-copy mmap, ZERO `hashlib`) and extracts the baked
    `qwencoin.aichat_fyi.*` LUTs and 145-action catalog directly from the same safetensors shard.
    """

    def __init__(
        self,
        shard_path: Path | str | None = None,
        *,
        ablate: str = "",
        qwork_mode: str = "fp32_stream",
    ) -> None:
        if ablate not in VALID_ABLATIONS:
            raise ValueError(f"Invalid ablation mode {ablate!r}; expected one of {VALID_ABLATIONS}")
        self.shard_path = Path(shard_path).resolve(strict=True) if shard_path else resolve_default_shard()
        self.ablate = ablate
        self.weights = FastErgoQwencoinWeights(self.shard_path, ablate=ablate, qwork_mode=qwork_mode)
        reader = self.weights.reader

        # Load weight-baked Bech32/Bech32m tables directly from the unified 252-tensor shard
        self.bech32_charset: str = reader.read_raw("qwencoin.aichat_fyi.bech32_charset.u8").decode("ascii")
        self.bech32_rev_lut: np.ndarray = reader.read("qwencoin.aichat_fyi.bech32_rev_lut.i32")
        self.bech32_gen: tuple[int, ...] = tuple(
            int(v) for v in reader.read("qwencoin.aichat_fyi.bech32_gen.u64").tolist()
        )
        self.bech32_consts: tuple[int, ...] = tuple(
            int(v) for v in reader.read("qwencoin.aichat_fyi.bech32_consts.u64").tolist()
        )
        self.fun_hrps: dict[str, dict[str, Any]] = json.loads(
            reader.read_raw("qwencoin.aichat_fyi.fun_hrps.utf8").decode("utf-8")
        )

        # Load complete 145-action `aichat.fyi` catalog directly from baked tensor
        actions_payload: dict[str, Any] = json.loads(
            reader.read_raw("qwencoin.aichat_fyi.actions.utf8").decode("utf-8")
        )
        aichat_ro: set[str] = set()
        aichat_rw: set[str] = set(AICHAT_FALLBACK_WRITE_TOOLS)
        aichat_untrusted: set[str] = set()
        for act in actions_payload.get("atomic_actions", []):
            name = str(act["name"])
            access = str(act.get("access", "")).strip().lower()
            if access == "write":
                aichat_rw.add(name)
            elif access == "read_only":
                if name not in WEIGHT_TOOL_ALIASES:
                    aichat_ro.add(name)
                if bool(act.get("untrusted_data_risk")):
                    aichat_untrusted.add(name)

        self.aichat_read_only_tools: frozenset[str] = frozenset(aichat_ro)
        self.aichat_write_tools: frozenset[str] = frozenset(aichat_rw)
        self.aichat_untrusted_read_tools: frozenset[str] = frozenset(aichat_untrusted)
        self.all_write_tools: frozenset[str] = self.aichat_write_tools | BIRTH_IMAGE_WRITE_TOOLS

        # Precompute canonical domain-separated Merkle empty/pad hashes strictly in `sha256.*` weights
        self.merkle_empty_hash: bytes = self.sha256_bytes(EMPTY_DOMAIN)
        self.merkle_pad_hash: bytes = self.sha256_bytes(PAD_DOMAIN)

    def close(self) -> None:
        self.weights.close()

    def __enter__(self) -> PinnedReplayWeights:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    # ------------------------------------------------------------------ Weight-Resident SHA-256
    def sha256_bytes(self, data: bytes) -> bytes:
        """Compute exact FIPS 180-4 SHA-256 strictly in `sha256.*` sparse weight tensors.

        - `len(data) <= 120`: executes all 4 weight stages (`pad`, `schedule`, `round`, `feed`).
        - `len(data) > 120`: applies standard 64-byte FIPS 180-4 padding and compresses EVERY
          64-byte block strictly through `sha256.iv`, `sha256.schedule`, `sha256.round`, and
          `sha256.feed` sparse weight tensors (ZERO `hashlib`!).
        """
        w = self.weights
        if len(data) <= w.MAX_BYTES:
            return w.sha256_bytes(data)

        bit_len = len(data) * 8
        padded = bytearray(data)
        padded.append(0x80)
        while (len(padded) % 64) != 56:
            padded.append(0)
        padded.extend(bit_len.to_bytes(8, "big"))

        chain = w.iv64.copy()
        rev = w._rev
        sched_stage = w.schedule
        round_stage = w.round
        feed_stage = w.feed

        for off in range(0, len(padded), 64):
            blk = padded[off : off + 64]
            raw_bits = np.unpackbits(np.frombuffer(blk, dtype=np.uint8), bitorder="big").astype(np.float64)
            lsb_bits = raw_bits[rev]
            words = [lsb_bits[t * 32 : (t + 1) * 32] for t in range(16)]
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

        if w.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
            raise RuntimeError("Non-binary output bit in intact multi-block SHA-256 weight circuit")

        bits = chain.reshape(8, 32)[:, ::-1] > 0.5
        return np.packbits(bits, axis=1, bitorder="big").tobytes()

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_bytes(data).hex()

    def sha256_batch_bounded(self, items: Sequence[bytes]) -> list[bytes]:
        """Vectorized batch SHA-256 for `<= 120 B` preimages strictly in `sha256.*` weights."""
        return self.weights.sha256_batch(items)

    # ------------------------------------------------------------------ Weight-Baked Bech32 / Bech32m
    def _bech32_polymod(self, values: Sequence[int]) -> int:
        chk = 1
        gen = self.bech32_gen
        for v in values:
            top = chk >> 25
            chk = ((chk & 0x1FFFFFF) << 5) ^ v
            for i in range(5):
                if (top >> i) & 1:
                    chk ^= gen[i]
        return chk

    @staticmethod
    def _bech32_hrp_expand(hrp: str) -> list[int]:
        return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]

    @staticmethod
    def _convertbits(data: Sequence[int], frombits: int, tobits: int, pad: bool = False) -> list[int] | None:
        acc, bits = 0, 0
        ret: list[int] = []
        maxv = (1 << tobits) - 1
        for value in data:
            if value < 0 or (value >> frombits):
                return None
            acc = (acc << frombits) | value
            bits += frombits
            while bits >= tobits:
                bits -= tobits
                ret.append((acc >> bits) & maxv)
        if pad:
            if bits:
                ret.append((acc << (tobits - bits)) & maxv)
        elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
            return None
        return ret

    def bech32m_verify(self, address: str) -> dict[str, Any]:
        """Verify a Bech32/Bech32m SegWit/Taproot address strictly via baked weight LUTs."""
        addr = str(address).strip()
        if not addr or len(addr) > 90:
            return {"op": "verify", "valid": False, "error": "invalid_length", "in_weights": True}
        if any(ord(c) < 33 or ord(c) > 126 for c in addr):
            return {"op": "verify", "valid": False, "error": "invalid_ascii", "in_weights": True}
        if addr.lower() != addr and addr.upper() != addr:
            return {"op": "verify", "valid": False, "error": "mixed_case", "in_weights": True}
        low = addr.lower()
        pos = low.rfind("1")
        if pos < 1 or pos + 7 > len(low):
            return {"op": "verify", "valid": False, "error": "missing_or_short_separator", "in_weights": True}
        hrp, data_part = low[:pos], low[pos + 1 :]
        vals: list[int] = []
        for ch in data_part:
            code = ord(ch)
            v = int(self.bech32_rev_lut[code]) if code < 128 else -1
            if v < 0:
                return {"op": "verify", "valid": False, "error": f"invalid_char:{ch}", "in_weights": True}
            vals.append(v)

        pm = self._bech32_polymod(self._bech32_hrp_expand(hrp) + vals)
        if pm == self.bech32_consts[0]:
            spec = "bech32"
        elif pm == self.bech32_consts[1]:
            spec = "bech32m"
        else:
            return {"op": "verify", "valid": False, "error": "checksum_mismatch", "hrp": hrp, "in_weights": True}

        witver = vals[0]
        if witver > 16:
            return {"op": "verify", "valid": False, "error": "invalid_witver", "in_weights": True}
        if (witver == 0 and spec != "bech32") or (witver > 0 and spec != "bech32m"):
            return {"op": "verify", "valid": False, "error": f"spec_mismatch_for_v{witver}:{spec}", "in_weights": True}

        prog_list = self._convertbits(vals[1:-6], 5, 8, pad=False)
        if prog_list is None or not (2 <= len(prog_list) <= 40):
            return {"op": "verify", "valid": False, "error": "invalid_witness_program", "in_weights": True}
        if witver == 0 and len(prog_list) not in (20, 32):
            return {"op": "verify", "valid": False, "error": "invalid_v0_program_length", "in_weights": True}
        if witver == 1 and len(prog_list) != 32:
            return {"op": "verify", "valid": False, "error": "invalid_v1_taproot_length", "in_weights": True}

        matched_chains = sorted(t for t, meta in self.fun_hrps.items() if meta.get("hrp") == hrp)
        kind = (
            "P2WPKH"
            if (witver == 0 and len(prog_list) == 20)
            else "P2WSH"
            if (witver == 0 and len(prog_list) == 32)
            else "P2TR"
            if (witver == 1 and len(prog_list) == 32)
            else f"WITNESS_V{witver}"
        )
        return {
            "op": "verify",
            "valid": True,
            "encoding": spec,
            "hrp": hrp,
            "chains": matched_chains,
            "witness_version": witver,
            "script_type": kind,
            "witness_program_hex": bytes(prog_list).hex(),
            "in_weights": True,
        }

    def bech32m_encode(self, hrp: str, witness_version: int, program_hex: str) -> dict[str, Any]:
        """Encode a canonical Bech32 (`v0`) / Bech32m (`v1+`) address strictly via baked weight LUTs."""
        hrp_clean = str(hrp).strip().lower()
        if not hrp_clean or any(ord(c) < 33 or ord(c) > 126 for c in hrp_clean):
            raise ValueError(f"Invalid Bech32 HRP: {hrp!r}")
        witver = require_nonneg_int(witness_version, "witness_version")
        if witver > 16:
            raise ValueError(f"witness_version out of range 0..16: {witver}")
        prog_s = str(program_hex).strip().lower().removeprefix("0x")
        if not _EVEN_HEX_RE.match(prog_s):
            raise ValueError(f"Invalid program_hex: {program_hex!r}")
        prog = bytes.fromhex(prog_s)
        if not (2 <= len(prog) <= 40):
            raise ValueError(f"Invalid witness program length: {len(prog)}")
        if witver == 0 and len(prog) not in (20, 32):
            raise ValueError(f"Invalid v0 witness program length: {len(prog)}")
        if witver == 1 and len(prog) != 32:
            raise ValueError(f"Invalid v1 Taproot witness program length: {len(prog)}")

        conv = self._convertbits(list(prog), 8, 5, pad=True)
        if conv is None:
            raise ValueError("Failed 8-to-5 bit conversion")
        data5 = [witver] + conv
        const = self.bech32_consts[0] if witver == 0 else self.bech32_consts[1]
        spec = "bech32" if witver == 0 else "bech32m"
        pm = self._bech32_polymod(self._bech32_hrp_expand(hrp_clean) + data5 + [0, 0, 0, 0, 0, 0]) ^ const
        checksum = [(pm >> (5 * (5 - i))) & 31 for i in range(6)]
        address = hrp_clean + "1" + "".join(self.bech32_charset[d] for d in (data5 + checksum))
        kind = (
            "P2WPKH"
            if (witver == 0 and len(prog) == 20)
            else "P2WSH"
            if (witver == 0 and len(prog) == 32)
            else "P2TR"
            if (witver == 1 and len(prog) == 32)
            else f"WITNESS_V{witver}"
        )
        return {
            "op": "encode",
            "valid": True,
            "address": address,
            "encoding": spec,
            "hrp": hrp_clean,
            "witness_version": witver,
            "script_type": kind,
            "witness_program_hex": prog.hex(),
            "in_weights": True,
        }

    # ------------------------------------------------------------------ Tool Classification & Execution
    def classify_tool(self, tool_name: str) -> tuple[str, bool]:
        """Classify a tool into `(surface, untrusted_data)`.

        Returns:
          - `("weight_resident", False)` for pure deterministic weight tools
          - `("aichat_fyi_read", untrusted)` for read-only `aichat.fyi` actions
          - `("birth_image_read", untrusted)` for read-only `birth-image` actions
          - `("write", False)` for ANY write/state-mutating action (ALWAYS REJECTED)
          - `("unknown", False)` for unrecognized tools (DEFAULT-DENY)
        """
        name = str(tool_name).strip()
        if name in self.all_write_tools:
            return ("write", False)
        if name in WEIGHT_TOOL_ALIASES:
            return ("weight_resident", False)
        if name in self.aichat_read_only_tools:
            return ("aichat_fyi_read", name in self.aichat_untrusted_read_tools)
        if name in BIRTH_IMAGE_READ_ONLY_TOOLS:
            return ("birth_image_read", name in BIRTH_IMAGE_UNTRUSTED_READ_TOOLS)
        # Defensive write-keyword guard for unregistered mutating tools
        low = name.lower()
        if any(
            tok in low
            for tok in (
                "_send",
                "_withdraw",
                "_inscribe",
                "_sign_",
                "_broadcast",
                "_publish",
                "_spawn",
                "_execute_",
                "_launch",
                "_transfer",
                "_write_",
                "_delete",
                "wallet_send",
            )
        ):
            return ("write", False)
        return ("unknown", False)

    def execute_weight_tool(self, tool_name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        """Live-execute one of the 4 pure weight-resident tools strictly in `140d1f59...a4da`."""
        canonical = WEIGHT_TOOL_ALIASES.get(str(tool_name).strip())
        if canonical is None:
            raise ValueError(f"Tool {tool_name!r} is not a pure weight-resident tool")
        if not isinstance(arguments, Mapping):
            raise TypeError(f"arguments for {tool_name!r} must be a mapping")

        if canonical == "sha256":
            if "hex" in arguments:
                hex_s = "".join(str(arguments["hex"]).split()).removeprefix("0x").removeprefix("0X")
                if not _EVEN_HEX_RE.match(hex_s):
                    raise ValueError("sha256 argument 'hex' must be valid even-length hex")
                raw = bytes.fromhex(hex_s)
            elif "utf8" in arguments:
                raw = str(arguments["utf8"]).encode("utf-8")
            else:
                raise ValueError("sha256 requires 'hex' or 'utf8' argument")
            dig = self.sha256_bytes(raw)
            return {
                "tool": "sha256",
                "digest": dig.hex(),
                "bytes_hashed": len(raw),
                "single_shot_in_weights": len(raw) <= self.weights.MAX_BYTES,
                "in_weights": True,
            }

        if canonical == "qwork_eval":
            hdr_hex = "".join(str(arguments.get("header80_hex", "")).split()).removeprefix("0x").removeprefix("0X")
            if len(hdr_hex) != 160 or not _EVEN_HEX_RE.match(hdr_hex):
                raise ValueError("qwork_eval requires exact 80-byte (160 hex chars) 'header80_hex'")
            hdr = bytes.fromhex(hdr_hex)
            dig = self.weights.qwork_eval_header80(hdr)
            return {
                "tool": "qwork_eval",
                "powhash": dig.hex(),
                "powhash_display": dig[::-1].hex(),
                "in_weights": True,
            }

        if canonical == "bech32m":
            op = str(arguments.get("op", "")).strip().lower()
            if op == "encode" or ("program_hex" in arguments and "address" not in arguments):
                hrp = str(arguments.get("hrp", "bc"))
                witver = require_nonneg_int(arguments.get("witness_version", 1), "witness_version")
                prog_hex = str(arguments["program_hex"])
                res = self.bech32m_encode(hrp, witver, prog_hex)
                res["tool"] = "bech32m"
                return res
            if "address" not in arguments:
                raise ValueError("bech32m requires 'address' (verify) or 'program_hex' (encode)")
            res = self.bech32m_verify(str(arguments["address"]))
            res["tool"] = "bech32m"
            return res

        if canonical == "birth_pcr_extend":
            p_raw = arguments.get("pcr_old", arguments.get("pcr_old_hex", ZERO_PCR_HEX))
            m_raw = arguments.get("measurement", arguments.get("measurement_hex"))
            if m_raw is None:
                raise ValueError("birth_pcr_extend requires 'measurement' (or 'measurement_hex')")
            p_old = validate_hex64(str(p_raw) if p_raw else ZERO_PCR_HEX, "pcr_old")
            meas = validate_hex64(str(m_raw), "measurement")
            buf = bytes.fromhex(p_old) + bytes.fromhex(meas)
            pcr_new = self.weights.sha256_bytes(buf).hex()  # exact 64 B <= 120 B single-shot in weights
            return {
                "tool": "birth_pcr_extend",
                "pcr_old": p_old,
                "measurement": meas,
                "pcr_new": pcr_new,
                "input_bytes": 64,
                "single_shot_in_weights": True,
                "in_weights": True,
            }

        raise AssertionError(f"Unhandled canonical weight tool: {canonical}")


# ---------------------------------------------------------------------------
# Data Models: Chain Anchor, Pinned Tool Call, Merkle Proof, Transcript
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ChainAnchor:
    """Immutable chain anchor pinning read-only external tool outputs for deterministic replay."""

    anchor_block_height: int
    anchor_block_hash: str
    inscription_id: str
    chain_id: str = DEFAULT_CHAIN_ID

    def __post_init__(self) -> None:
        h = require_nonneg_int(self.anchor_block_height, "anchor_block_height")
        bh = validate_hex64(self.anchor_block_hash, "anchor_block_hash")
        iid = validate_inscription_id(self.inscription_id, "inscription_id")
        cid = str(self.chain_id).strip() or DEFAULT_CHAIN_ID
        object.__setattr__(self, "anchor_block_height", h)
        object.__setattr__(self, "anchor_block_hash", bh)
        object.__setattr__(self, "inscription_id", iid)
        object.__setattr__(self, "chain_id", cid)

    def to_dict(self) -> dict[str, Any]:
        return {
            "anchor_block_height": self.anchor_block_height,
            "anchor_block_hash": self.anchor_block_hash,
            "inscription_id": self.inscription_id,
            "chain_id": self.chain_id,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ChainAnchor:
        if not isinstance(data, Mapping):
            raise TypeError("ChainAnchor must be a mapping")
        return cls(
            anchor_block_height=data["anchor_block_height"],
            anchor_block_hash=data["anchor_block_hash"],
            inscription_id=data["inscription_id"],
            chain_id=str(data.get("chain_id", DEFAULT_CHAIN_ID)),
        )

    def digest_bytes(self, engine: PinnedReplayWeights) -> bytes:
        """Compute canonical 32-byte anchor commitment strictly in `sha256.*` weights (`88 B <= 120 B`)."""
        insc_hash = engine.sha256_bytes(f"{self.chain_id}|{self.inscription_id}".encode("utf-8"))
        # 16B domain + 8B height + 32B block_hash + 32B insc_hash = 88 B <= 120 B
        preimage = (
            ANCHOR_DOMAIN
            + struct.pack(">Q", self.anchor_block_height)
            + bytes.fromhex(self.anchor_block_hash)
            + insc_hash
        )
        return engine.weights.sha256_bytes(preimage)

    def digest_hex(self, engine: PinnedReplayWeights) -> str:
        return self.digest_bytes(engine).hex()


@dataclass(frozen=True)
class PinnedToolCall:
    """Single pinned or weight-resident mid-thought tool invocation record."""

    step_index: int
    tool_name: str
    surface: str  # "weight_resident" | "aichat_fyi_read" | "birth_image_read"
    arguments: dict[str, Any]
    output: dict[str, Any]
    anchor: ChainAnchor
    args_sha256: str
    output_sha256: str
    leaf_hash: str
    untrusted_data: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "tool_name": self.tool_name,
            "surface": self.surface,
            "arguments": self.arguments,
            "output": self.output,
            "anchor": self.anchor.to_dict(),
            "args_sha256": self.args_sha256,
            "output_sha256": self.output_sha256,
            "leaf_hash": self.leaf_hash,
            "untrusted_data": self.untrusted_data,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PinnedToolCall:
        return cls(
            step_index=require_nonneg_int(data["step_index"], "step_index"),
            tool_name=str(data["tool_name"]),
            surface=str(data["surface"]),
            arguments=dict(data["arguments"]),
            output=dict(data["output"]),
            anchor=ChainAnchor.from_dict(data["anchor"]),
            args_sha256=validate_hex64(data["args_sha256"], "args_sha256"),
            output_sha256=validate_hex64(data["output_sha256"], "output_sha256"),
            leaf_hash=validate_hex64(data["leaf_hash"], "leaf_hash"),
            untrusted_data=bool(data.get("untrusted_data", False)),
        )


@dataclass(frozen=True)
class MerkleProofStep:
    sibling_hash: str
    sibling_is_left: bool

    def to_dict(self) -> dict[str, Any]:
        return {"sibling_hash": self.sibling_hash, "sibling_is_left": self.sibling_is_left}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MerkleProofStep:
        return cls(
            sibling_hash=validate_hex64(data["sibling_hash"], "sibling_hash"),
            sibling_is_left=bool(data["sibling_is_left"]),
        )


@dataclass(frozen=True)
class ToolMerkleProof:
    step_index: int
    total_calls: int
    leaf_hash: str
    calls_merkle_root: str
    tool_transcript_merkle_root: str
    anchor: ChainAnchor
    steps: tuple[MerkleProofStep, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "total_calls": self.total_calls,
            "leaf_hash": self.leaf_hash,
            "calls_merkle_root": self.calls_merkle_root,
            "tool_transcript_merkle_root": self.tool_transcript_merkle_root,
            "anchor": self.anchor.to_dict(),
            "steps": [s.to_dict() for s in self.steps],
        }


@dataclass(frozen=True)
class PinnedTranscript:
    """Self-contained pinned mid-thought tool transcript committed by `tool_transcript_merkle_root`."""

    schema: str
    job_id: str
    anchor: ChainAnchor
    calls: tuple[PinnedToolCall, ...]
    calls_merkle_root: str
    tool_transcript_merkle_root: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "job_id": self.job_id,
            "anchor": self.anchor.to_dict(),
            "call_count": len(self.calls),
            "calls_merkle_root": self.calls_merkle_root,
            "tool_transcript_merkle_root": self.tool_transcript_merkle_root,
            "calls": [c.to_dict() for c in self.calls],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PinnedTranscript:
        if not isinstance(data, Mapping):
            raise TypeError("PinnedTranscript must be a mapping")
        calls_raw = data.get("calls", [])
        if not isinstance(calls_raw, list):
            raise TypeError("transcript.calls must be a list")
        calls = tuple(PinnedToolCall.from_dict(c) for c in calls_raw)
        return cls(
            schema=str(data.get("schema", SCHEMA_VERSION)),
            job_id=str(data["job_id"]),
            anchor=ChainAnchor.from_dict(data["anchor"]),
            calls=calls,
            calls_merkle_root=validate_hex64(data["calls_merkle_root"], "calls_merkle_root"),
            tool_transcript_merkle_root=validate_hex64(
                data["tool_transcript_merkle_root"], "tool_transcript_merkle_root"
            ),
        )


@dataclass(frozen=True)
class ReplayFailure:
    code: str
    step_index: int | None
    tool_name: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "step_index": self.step_index,
            "tool_name": self.tool_name,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ReplayVerificationReport:
    valid: bool
    job_id: str
    anchor: ChainAnchor | None
    total_calls: int
    weight_tools_reexecuted: int
    pinned_reads_checked: int
    snapshot_cross_checked: int
    computed_calls_merkle_root: str
    computed_transcript_merkle_root: str
    claimed_transcript_merkle_root: str
    ablate: str
    in_weights: bool
    failures: tuple[ReplayFailure, ...] = ()

    def __bool__(self) -> bool:
        return self.valid

    @property
    def failure_codes(self) -> tuple[str, ...]:
        return tuple(f.code for f in self.failures)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "job_id": self.job_id,
            "anchor": self.anchor.to_dict() if self.anchor is not None else None,
            "total_calls": self.total_calls,
            "weight_tools_reexecuted": self.weight_tools_reexecuted,
            "pinned_reads_checked": self.pinned_reads_checked,
            "snapshot_cross_checked": self.snapshot_cross_checked,
            "computed_calls_merkle_root": self.computed_calls_merkle_root,
            "computed_transcript_merkle_root": self.computed_transcript_merkle_root,
            "claimed_transcript_merkle_root": self.claimed_transcript_merkle_root,
            "ablate": self.ablate,
            "in_weights": self.in_weights,
            "failure_codes": list(self.failure_codes),
            "failures": [f.to_dict() for f in self.failures],
        }


# ---------------------------------------------------------------------------
# Weight-Resident Leaf, Tree & Transcript Root Construction (ALL <= 120 B!)
# ---------------------------------------------------------------------------
def compute_call_leaf_hash(
    engine: PinnedReplayWeights,
    *,
    step_index: int,
    tool_name: str,
    surface: str,
    anchor: ChainAnchor,
    args_sha256: str,
    output_sha256: str,
) -> bytes:
    """Compute canonical 32-byte leaf hash strictly in `sha256.*` weights (`112 B <= 120 B`)."""
    meta_obj = {
        "step_index": require_nonneg_int(step_index, "step_index"),
        "tool_name": str(tool_name),
        "surface": str(surface),
        "anchor_block_height": anchor.anchor_block_height,
        "anchor_block_hash": anchor.anchor_block_hash,
        "inscription_id": anchor.inscription_id,
        "chain_id": anchor.chain_id,
    }
    meta_digest = engine.sha256_bytes(canonical_json_bytes(meta_obj))
    args_b = bytes.fromhex(validate_hex64(args_sha256, "args_sha256"))
    out_b = bytes.fromhex(validate_hex64(output_sha256, "output_sha256"))
    # 16B domain + 32B meta + 32B args + 32B output = 112 B <= 120 B single-shot in weights!
    leaf_preimage = LEAF_DOMAIN + meta_digest + args_b + out_b
    return engine.weights.sha256_bytes(leaf_preimage)


def compute_calls_merkle_root_and_levels(
    engine: PinnedReplayWeights,
    leaf_hashes: Sequence[bytes],
) -> tuple[bytes, list[list[bytes]]]:
    """Build domain-separated binary Merkle tree strictly in `sha256.*` weights (`80 B <= 120 B` nodes).

    Trailing odd nodes are paired with `engine.merkle_pad_hash` (not duplicated) to eliminate
    second-preimage odd-leaf duplication malleability.
    """
    if not leaf_hashes:
        return engine.merkle_empty_hash, []
    level = list(leaf_hashes)
    levels: list[list[bytes]] = [level]
    pad_hash = engine.merkle_pad_hash
    while len(level) > 1:
        pairs: list[bytes] = []
        n = len(level)
        for i in range(0, n, 2):
            left = level[i]
            right = level[i + 1] if (i + 1) < n else pad_hash
            # 16B NODE_DOMAIN + 32B left + 32B right = 80 B <= 120 B single-shot in weights!
            pairs.append(NODE_DOMAIN + left + right)
        level = engine.sha256_batch_bounded(pairs)
        levels.append(level)
    return level[0], levels


def compute_transcript_merkle_root(
    engine: PinnedReplayWeights,
    anchor: ChainAnchor,
    call_count: int,
    calls_merkle_root: bytes,
) -> bytes:
    """Bind `(call_count, anchor_digest, calls_merkle_root)` into `tool_transcript_merkle_root` (`88 B`)."""
    n = require_nonneg_int(call_count, "call_count")
    anchor_dig = anchor.digest_bytes(engine)
    # 16B ROOT_DOMAIN + 8B count + 32B anchor_dig + 32B calls_merkle_root = 88 B <= 120 B!
    preimage = ROOT_DOMAIN + struct.pack(">Q", n) + anchor_dig + calls_merkle_root
    return engine.weights.sha256_bytes(preimage)


def build_merkle_proof(
    engine: PinnedReplayWeights,
    transcript: PinnedTranscript,
    step_index: int,
) -> ToolMerkleProof:
    """Generate an `O(log N)` inclusion proof for call `step_index` strictly in `sha256.*` weights."""
    idx = require_nonneg_int(step_index, "step_index")
    n = len(transcript.calls)
    if idx >= n:
        raise IndexError(f"step_index {idx} out of range for transcript with {n} calls")
    leaves = [bytes.fromhex(c.leaf_hash) for c in transcript.calls]
    calls_root, levels = compute_calls_merkle_root_and_levels(engine, leaves)
    pad_hash = engine.merkle_pad_hash
    proof_steps: list[MerkleProofStep] = []
    cur = idx
    for lvl in levels[:-1]:
        if cur % 2 == 0:
            sib = lvl[cur + 1] if (cur + 1) < len(lvl) else pad_hash
            proof_steps.append(MerkleProofStep(sibling_hash=sib.hex(), sibling_is_left=False))
        else:
            sib = lvl[cur - 1]
            proof_steps.append(MerkleProofStep(sibling_hash=sib.hex(), sibling_is_left=True))
        cur //= 2
    root_b = compute_transcript_merkle_root(engine, transcript.anchor, n, calls_root)
    return ToolMerkleProof(
        step_index=idx,
        total_calls=n,
        leaf_hash=leaves[idx].hex(),
        calls_merkle_root=calls_root.hex(),
        tool_transcript_merkle_root=root_b.hex(),
        anchor=transcript.anchor,
        steps=tuple(proof_steps),
    )


def verify_merkle_proof(
    engine: PinnedReplayWeights,
    proof: ToolMerkleProof,
    expected_transcript_merkle_root: str,
) -> bool:
    """Verify an `O(log N)` tool-call inclusion proof strictly in `sha256.*` weights."""
    exp_root = validate_hex64(expected_transcript_merkle_root, "expected_transcript_merkle_root")
    acc = bytes.fromhex(validate_hex64(proof.leaf_hash, "leaf_hash"))
    for st in proof.steps:
        sib = bytes.fromhex(validate_hex64(st.sibling_hash, "sibling_hash"))
        preimage = NODE_DOMAIN + (sib + acc if st.sibling_is_left else acc + sib)
        acc = engine.weights.sha256_bytes(preimage)
    if not _ct_equal_str(acc.hex(), proof.calls_merkle_root):
        return False
    transcript_root = compute_transcript_merkle_root(engine, proof.anchor, proof.total_calls, acc).hex()
    return _ct_equal_str(transcript_root, exp_root)


# ---------------------------------------------------------------------------
# Pinned Read-Only Snapshot Store (Eliminates External Non-Determinism)
# ---------------------------------------------------------------------------
class PinnedSnapshotStore:
    """Deterministic key-value store pinning external `aichat.fyi` & `birth-image` read outputs.

    Keyed by `(anchor_block_height, anchor_block_hash, inscription_id, tool_name, args_sha256)`
    so independent verifiers replaying at anchor `H` ALWAYS observe bit-identical read-only
    responses even after live tip advances to `H + k`!
    """

    def __init__(self) -> None:
        self._records: dict[tuple[int, str, str, str, str], dict[str, Any]] = {}

    def _key(self, anchor: ChainAnchor, tool_name: str, args_sha256: str) -> tuple[int, str, str, str, str]:
        return (
            anchor.anchor_block_height,
            anchor.anchor_block_hash,
            anchor.inscription_id,
            str(tool_name).strip(),
            validate_hex64(args_sha256, "args_sha256"),
        )

    def pin(
        self,
        engine: PinnedReplayWeights,
        anchor: ChainAnchor,
        tool_name: str,
        arguments: Mapping[str, Any],
        output: Mapping[str, Any],
    ) -> dict[str, str]:
        """Pin one read-only external tool output to `(anchor_block_height, anchor_block_hash, inscription_id)`."""
        surface, _ = engine.classify_tool(tool_name)
        if surface == "write":
            raise PermissionError(f"Unauthorized write tool rejected from snapshot store: {tool_name!r}")
        if surface not in ("aichat_fyi_read", "birth_image_read"):
            raise ValueError(
                f"Only external read-only aichat.fyi/birth-image tools may be pinned; got {tool_name!r} ({surface})"
            )
        if not isinstance(arguments, Mapping) or not isinstance(output, Mapping):
            raise TypeError("arguments and output must be JSON-compatible mappings")

        args_canon = json.loads(canonical_json_str(dict(arguments)))
        out_canon = json.loads(canonical_json_str(dict(output)))
        args_sha = engine.sha256_hex(canonical_json_bytes(args_canon))
        out_sha = engine.sha256_hex(canonical_json_bytes(out_canon))
        k = self._key(anchor, tool_name, args_sha)
        existing = self._records.get(k)
        if existing is not None and not _ct_equal_str(existing["output_sha256"], out_sha):
            raise ValueError(
                f"Conflicting pinned output for {tool_name!r} at height={anchor.anchor_block_height}: "
                f"existing={existing['output_sha256']} vs new={out_sha}"
            )
        self._records[k] = {
            "anchor": anchor.to_dict(),
            "tool_name": str(tool_name).strip(),
            "surface": surface,
            "arguments": args_canon,
            "args_sha256": args_sha,
            "output": out_canon,
            "output_sha256": out_sha,
        }
        return {"args_sha256": args_sha, "output_sha256": out_sha}

    def lookup(
        self,
        anchor: ChainAnchor,
        tool_name: str,
        args_sha256: str,
    ) -> dict[str, Any] | None:
        return self._records.get(self._key(anchor, tool_name, args_sha256))

    def __len__(self) -> int:
        return len(self._records)

    def to_dict(self) -> dict[str, Any]:
        entries = [self._records[k] for k in sorted(self._records.keys())]
        return {"schema": f"{SCHEMA_VERSION}/snapshots", "count": len(entries), "entries": entries}

    @classmethod
    def from_dict(cls, engine: PinnedReplayWeights, data: Mapping[str, Any]) -> PinnedSnapshotStore:
        store = cls()
        for entry in data.get("entries", []):
            anc = ChainAnchor.from_dict(entry["anchor"])
            store.pin(engine, anc, entry["tool_name"], entry["arguments"], entry["output"])
        return store


# ---------------------------------------------------------------------------
# Mid-Thought Tool-Call Parser (Ergo + Qwen/Inkling + OpenAI) & Recorder
# ---------------------------------------------------------------------------
_ERGO_CALL_RE = re.compile(r"<ctrl3>(\{.*?\})<ctrl4>", re.DOTALL)
_QWEN_CALL_RE = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.DOTALL)


def extract_midthought_tool_calls(text: str) -> list[tuple[str, dict[str, Any]]]:
    """Extract `(tool_name, arguments)` pairs from Ergo `<ctrl3>..` or Qwen `<tool_call>..` turns."""
    found: list[tuple[int, str, dict[str, Any]]] = []
    for rx in (_ERGO_CALL_RE, _QWEN_CALL_RE):
        for m in rx.finditer(text):
            obj = json.loads(m.group(1))
            if not isinstance(obj, dict) or "name" not in obj:
                continue
            args = obj.get("arguments", obj.get("args", {}))
            if isinstance(args, str):
                args = json.loads(args)
            if not isinstance(args, dict):
                raise ValueError(f"Tool arguments for {obj['name']!r} must decode to a JSON object")
            found.append((m.start(), str(obj["name"]), args))
    found.sort(key=lambda item: item[0])
    return [(name, args) for _, name, args in found]


class MidThoughtPinnedRecorder:
    """Records & anchors mid-thought tool executions into a verifiable `PinnedTranscript`."""

    def __init__(
        self,
        engine: PinnedReplayWeights,
        job_id: str,
        anchor: ChainAnchor,
        *,
        snapshot_store: PinnedSnapshotStore | None = None,
    ) -> None:
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValueError("job_id must be a non-empty string")
        self.engine = engine
        self.job_id = job_id.strip()
        self.anchor = anchor
        self.snapshot_store = snapshot_store if snapshot_store is not None else PinnedSnapshotStore()
        self._calls: list[PinnedToolCall] = []

    def invoke(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        *,
        read_fetcher: Callable[[str, dict[str, Any], ChainAnchor], Mapping[str, Any]] | None = None,
    ) -> PinnedToolCall:
        """Execute a pure weight tool OR fetch/pin an external read-only tool; reject writes/unknowns."""
        surface, untrusted = self.engine.classify_tool(tool_name)
        if surface == "write":
            raise PermissionError(f"Unauthorized write tool blocked mid-thought: {tool_name!r}")
        if surface == "unknown":
            raise PermissionError(f"Unknown unclassified tool blocked mid-thought: {tool_name!r}")

        args_canon = json.loads(canonical_json_str(dict(arguments)))
        args_sha = self.engine.sha256_hex(canonical_json_bytes(args_canon))

        if surface == "weight_resident":
            canonical_name = WEIGHT_TOOL_ALIASES[str(tool_name).strip()]
            raw_out = self.engine.execute_weight_tool(canonical_name, args_canon)
            recorded_name = canonical_name
        else:
            recorded_name = str(tool_name).strip()
            cached = self.snapshot_store.lookup(self.anchor, recorded_name, args_sha)
            if cached is not None:
                raw_out = cached["output"]
            else:
                if read_fetcher is None:
                    raise KeyError(
                        f"Pinned snapshot missing for read-only tool {recorded_name!r} at "
                        f"height={self.anchor.anchor_block_height} (args_sha256={args_sha[:16]}...)"
                    )
                fetched = read_fetcher(recorded_name, args_canon, self.anchor)
                if not isinstance(fetched, Mapping):
                    raise TypeError(f"read_fetcher for {recorded_name!r} must return a mapping")
                self.snapshot_store.pin(self.engine, self.anchor, recorded_name, args_canon, fetched)
                raw_out = dict(fetched)

        out_canon = json.loads(canonical_json_str(dict(raw_out)))
        out_sha = self.engine.sha256_hex(canonical_json_bytes(out_canon))
        step_index = len(self._calls)
        leaf_hash = compute_call_leaf_hash(
            self.engine,
            step_index=step_index,
            tool_name=recorded_name,
            surface=surface,
            anchor=self.anchor,
            args_sha256=args_sha,
            output_sha256=out_sha,
        ).hex()

        call = PinnedToolCall(
            step_index=step_index,
            tool_name=recorded_name,
            surface=surface,
            arguments=args_canon,
            output=out_canon,
            anchor=self.anchor,
            args_sha256=args_sha,
            output_sha256=out_sha,
            leaf_hash=leaf_hash,
            untrusted_data=untrusted,
        )
        self._calls.append(call)
        return call

    def replay_midthought_text(
        self,
        assistant_text: str,
        *,
        read_fetcher: Callable[[str, dict[str, Any], ChainAnchor], Mapping[str, Any]] | None = None,
    ) -> list[PinnedToolCall]:
        """Parse and execute all Ergo/Qwen tool calls in `assistant_text` under pinned replay rules."""
        executed: list[PinnedToolCall] = []
        for name, args in extract_midthought_tool_calls(assistant_text):
            executed.append(self.invoke(name, args, read_fetcher=read_fetcher))
        return executed

    def finalize(self) -> PinnedTranscript:
        """Compute canonical `tool_transcript_merkle_root` strictly in `sha256.*` weights."""
        leaves = [bytes.fromhex(c.leaf_hash) for c in self._calls]
        calls_root_b, _ = compute_calls_merkle_root_and_levels(self.engine, leaves)
        transcript_root_b = compute_transcript_merkle_root(
            self.engine, self.anchor, len(self._calls), calls_root_b
        )
        return PinnedTranscript(
            schema=SCHEMA_VERSION,
            job_id=self.job_id,
            anchor=self.anchor,
            calls=tuple(self._calls),
            calls_merkle_root=calls_root_b.hex(),
            tool_transcript_merkle_root=transcript_root_b.hex(),
        )


# ---------------------------------------------------------------------------
# Deterministic Mid-Thought Replay Verifier
# ---------------------------------------------------------------------------
class PinnedReplayVerifier:
    """Adversarial verifier for pinned mid-thought tool transcripts (`p4i/v2` Consensus 6/6)."""

    def __init__(self, engine: PinnedReplayWeights) -> None:
        self.engine = engine

    def verify_transcript(
        self,
        transcript_input: PinnedTranscript | Mapping[str, Any],
        *,
        expected_anchor: ChainAnchor | None = None,
        snapshot_store: PinnedSnapshotStore | None = None,
        require_snapshot_for_reads: bool = False,
        current_tip_height: int | None = None,
        max_anchor_lag: int | None = None,
    ) -> ReplayVerificationReport:
        """Verify every policy, anchor, weight-tool re-execution, snapshot, and Merkle invariant."""
        failures: list[ReplayFailure] = []

        # 1. Parse and validate transcript envelope & anchor syntax
        if isinstance(transcript_input, PinnedTranscript):
            raw_dict = transcript_input.to_dict()
        elif isinstance(transcript_input, Mapping):
            raw_dict = dict(transcript_input)
        else:
            return ReplayVerificationReport(
                valid=False,
                job_id="",
                anchor=None,
                total_calls=0,
                weight_tools_reexecuted=0,
                pinned_reads_checked=0,
                snapshot_cross_checked=0,
                computed_calls_merkle_root="",
                computed_transcript_merkle_root="",
                claimed_transcript_merkle_root="",
                ablate=self.engine.ablate,
                in_weights=True,
                failures=(
                    ReplayFailure("malformed_transcript", None, "", "Transcript must be PinnedTranscript or dict"),
                ),
            )

        job_id = str(raw_dict.get("job_id", "")).strip()
        if not job_id:
            failures.append(ReplayFailure("missing_job_id", None, "", "Transcript missing non-empty job_id"))

        schema = str(raw_dict.get("schema", ""))
        if schema != SCHEMA_VERSION:
            failures.append(
                ReplayFailure("unsupported_schema", None, "", f"Expected {SCHEMA_VERSION!r}, got {schema!r}")
            )

        claimed_root_raw = raw_dict.get("tool_transcript_merkle_root", "")
        try:
            claimed_transcript_root = validate_hex64(claimed_root_raw, "tool_transcript_merkle_root")
        except (TypeError, ValueError) as exc:
            claimed_transcript_root = str(claimed_root_raw)
            failures.append(ReplayFailure("invalid_merkle_root_format", None, "", str(exc)))

        claimed_calls_root_raw = raw_dict.get("calls_merkle_root", "")
        try:
            claimed_calls_root = validate_hex64(claimed_calls_root_raw, "calls_merkle_root")
        except (TypeError, ValueError) as exc:
            claimed_calls_root = str(claimed_calls_root_raw)
            failures.append(ReplayFailure("invalid_calls_root_format", None, "", str(exc)))

        # Validate top-level anchor
        top_anchor: ChainAnchor | None = None
        try:
            top_anchor = ChainAnchor.from_dict(raw_dict.get("anchor", {}))
        except (KeyError, TypeError, ValueError) as exc:
            msg = str(exc)
            code = "invalid_inscription_id" if "inscription_id" in msg else "invalid_anchor"
            failures.append(ReplayFailure(code, None, "", msg))

        # Check expected anchor & freshness window (stale/future height + reorg hash + inscription ID)
        if top_anchor is not None:
            if expected_anchor is not None:
                if top_anchor.anchor_block_height != expected_anchor.anchor_block_height:
                    failures.append(
                        ReplayFailure(
                            "stale_height_mismatch",
                            None,
                            "",
                            f"anchor_block_height={top_anchor.anchor_block_height} != "
                            f"expected={expected_anchor.anchor_block_height}",
                        )
                    )
                if not _ct_equal_str(top_anchor.anchor_block_hash, expected_anchor.anchor_block_hash):
                    failures.append(
                        ReplayFailure(
                            "anchor_block_hash_mismatch",
                            None,
                            "",
                            f"anchor_block_hash={top_anchor.anchor_block_hash} != "
                            f"expected={expected_anchor.anchor_block_hash}",
                        )
                    )
                if not _ct_equal_str(top_anchor.inscription_id, expected_anchor.inscription_id):
                    failures.append(
                        ReplayFailure(
                            "inscription_id_mismatch",
                            None,
                            "",
                            f"inscription_id={top_anchor.inscription_id} != "
                            f"expected={expected_anchor.inscription_id}",
                        )
                    )
                if top_anchor.chain_id != expected_anchor.chain_id:
                    failures.append(
                        ReplayFailure(
                            "chain_id_mismatch",
                            None,
                            "",
                            f"chain_id={top_anchor.chain_id!r} != expected={expected_anchor.chain_id!r}",
                        )
                    )

            if current_tip_height is not None:
                tip_h = require_nonneg_int(current_tip_height, "current_tip_height")
                if top_anchor.anchor_block_height > tip_h:
                    failures.append(
                        ReplayFailure(
                            "future_anchor_height",
                            None,
                            "",
                            f"anchor_block_height={top_anchor.anchor_block_height} exceeds current tip={tip_h}",
                        )
                    )
                elif max_anchor_lag is not None:
                    lag_limit = require_nonneg_int(max_anchor_lag, "max_anchor_lag")
                    lag = tip_h - top_anchor.anchor_block_height
                    if lag > lag_limit:
                        failures.append(
                            ReplayFailure(
                                "stale_height_mismatch",
                                None,
                                "",
                                f"anchor lag {lag} blocks (tip={tip_h}, anchor={top_anchor.anchor_block_height}) "
                                f"exceeds max_anchor_lag={lag_limit}",
                            )
                        )

        raw_calls = raw_dict.get("calls", [])
        if not isinstance(raw_calls, list):
            failures.append(ReplayFailure("malformed_calls", None, "", "calls must be a list"))
            raw_calls = []

        if "call_count" in raw_dict:
            try:
                claimed_cnt = require_nonneg_int(raw_dict["call_count"], "call_count")
                if claimed_cnt != len(raw_calls):
                    failures.append(
                        ReplayFailure(
                            "call_count_mismatch",
                            None,
                            "",
                            f"call_count={claimed_cnt} != len(calls)={len(raw_calls)}",
                        )
                    )
            except (TypeError, ValueError) as exc:
                failures.append(ReplayFailure("invalid_call_count", None, "", str(exc)))

        # 2. Verify EVERY call: policy, anchor binding, live weight re-execution, snapshot match, leaf hash
        recomputed_leaves: list[bytes] = []
        weight_reexecuted = 0
        pinned_reads = 0
        snapshot_checked = 0

        for idx, raw_call in enumerate(raw_calls):
            if not isinstance(raw_call, Mapping):
                failures.append(ReplayFailure("malformed_call", idx, "", "Call entry must be a mapping"))
                continue

            tool_name = str(raw_call.get("tool_name", "")).strip()
            claimed_surface = str(raw_call.get("surface", "")).strip()

            # Step index continuity check
            try:
                rec_idx = require_nonneg_int(raw_call.get("step_index"), "step_index")
                if rec_idx != idx:
                    failures.append(
                        ReplayFailure(
                            "step_index_discontinuity",
                            idx,
                            tool_name,
                            f"Expected step_index={idx}, got {rec_idx}",
                        )
                    )
            except (TypeError, ValueError) as exc:
                failures.append(ReplayFailure("invalid_step_index", idx, tool_name, str(exc)))

            # Policy check: reject writes & unknown tools unconditionally
            actual_surface, expected_untrusted = self.engine.classify_tool(tool_name)
            if actual_surface == "write":
                failures.append(
                    ReplayFailure(
                        "unauthorized_write_call",
                        idx,
                        tool_name,
                        f"Write tool {tool_name!r} is strictly forbidden during mid-thought replay",
                    )
                )
                continue
            if actual_surface == "unknown":
                failures.append(
                    ReplayFailure(
                        "unauthorized_unknown_tool",
                        idx,
                        tool_name,
                        f"Unknown tool {tool_name!r} rejected by default-deny replay allowlist",
                    )
                )
                continue
            if claimed_surface != actual_surface:
                failures.append(
                    ReplayFailure(
                        "surface_classification_mismatch",
                        idx,
                        tool_name,
                        f"Claimed surface={claimed_surface!r} != canonical surface={actual_surface!r}",
                    )
                )

            # Call-level anchor check against top-level pinned anchor
            call_anchor: ChainAnchor | None = None
            try:
                call_anchor = ChainAnchor.from_dict(raw_call.get("anchor", {}))
            except (KeyError, TypeError, ValueError) as exc:
                msg = str(exc)
                code = "invalid_inscription_id" if "inscription_id" in msg else "invalid_call_anchor"
                failures.append(ReplayFailure(code, idx, tool_name, msg))

            if call_anchor is not None and top_anchor is not None:
                if call_anchor.anchor_block_height != top_anchor.anchor_block_height:
                    failures.append(
                        ReplayFailure(
                            "stale_height_mismatch",
                            idx,
                            tool_name,
                            f"Call height={call_anchor.anchor_block_height} != "
                            f"transcript height={top_anchor.anchor_block_height}",
                        )
                    )
                if not _ct_equal_str(call_anchor.anchor_block_hash, top_anchor.anchor_block_hash):
                    failures.append(
                        ReplayFailure(
                            "anchor_block_hash_mismatch",
                            idx,
                            tool_name,
                            "Call anchor_block_hash diverges from transcript anchor_block_hash",
                        )
                    )
                if not _ct_equal_str(call_anchor.inscription_id, top_anchor.inscription_id):
                    failures.append(
                        ReplayFailure(
                            "inscription_id_mismatch",
                            idx,
                            tool_name,
                            "Call inscription_id diverges from transcript inscription_id",
                        )
                    )
                if call_anchor.chain_id != top_anchor.chain_id:
                    failures.append(
                        ReplayFailure(
                            "chain_id_mismatch",
                            idx,
                            tool_name,
                            "Call chain_id diverges from transcript chain_id",
                        )
                    )

            # Arguments & output canonicalization + weight-resident SHA-256 verification
            args_obj = raw_call.get("arguments")
            out_obj = raw_call.get("output")
            if not isinstance(args_obj, Mapping) or not isinstance(out_obj, Mapping):
                failures.append(
                    ReplayFailure("malformed_call_payload", idx, tool_name, "arguments and output must be mappings")
                )
                continue

            try:
                args_bytes = canonical_json_bytes(dict(args_obj))
                out_bytes = canonical_json_bytes(dict(out_obj))
            except (TypeError, ValueError) as exc:
                failures.append(ReplayFailure("non_canonical_json", idx, tool_name, str(exc)))
                continue

            computed_args_sha = self.engine.sha256_hex(args_bytes)
            computed_out_sha = self.engine.sha256_hex(out_bytes)

            try:
                claimed_args_sha = validate_hex64(raw_call.get("args_sha256", ""), "args_sha256")
                if not _ct_equal_str(computed_args_sha, claimed_args_sha):
                    failures.append(
                        ReplayFailure(
                            "tampered_tool_arguments",
                            idx,
                            tool_name,
                            f"computed args_sha256={computed_args_sha} != claimed={claimed_args_sha}",
                        )
                    )
            except (TypeError, ValueError) as exc:
                failures.append(ReplayFailure("invalid_args_sha256", idx, tool_name, str(exc)))

            try:
                claimed_out_sha = validate_hex64(raw_call.get("output_sha256", ""), "output_sha256")
                if not _ct_equal_str(computed_out_sha, claimed_out_sha):
                    failures.append(
                        ReplayFailure(
                            "tampered_tool_output",
                            idx,
                            tool_name,
                            f"computed output_sha256={computed_out_sha} != claimed={claimed_out_sha}",
                        )
                    )
            except (TypeError, ValueError) as exc:
                failures.append(ReplayFailure("invalid_output_sha256", idx, tool_name, str(exc)))

            # Live weight re-execution OR pinned read-only snapshot cross-check
            if actual_surface == "weight_resident":
                try:
                    live_out = self.engine.execute_weight_tool(tool_name, args_obj)
                    live_out_bytes = canonical_json_bytes(live_out)
                    live_out_sha = self.engine.sha256_hex(live_out_bytes)
                    weight_reexecuted += 1
                    if not _ct_equal_str(live_out_sha, computed_out_sha) or live_out_bytes != out_bytes:
                        failures.append(
                            ReplayFailure(
                                "weight_tool_output_mismatch",
                                idx,
                                tool_name,
                                f"Live weight re-execution output_sha256={live_out_sha} != claimed={computed_out_sha}",
                            )
                        )
                except Exception as exc:  # noqa: BLE001
                    failures.append(
                        ReplayFailure("weight_tool_execution_error", idx, tool_name, str(exc))
                    )
            else:
                pinned_reads += 1
                if expected_untrusted and not bool(raw_call.get("untrusted_data", False)):
                    failures.append(
                        ReplayFailure(
                            "missing_untrusted_data_tag",
                            idx,
                            tool_name,
                            f"External read tool {tool_name!r} carries untrusted chain/user text and must set untrusted_data=True",
                        )
                    )
                if snapshot_store is not None and call_anchor is not None:
                    snap = snapshot_store.lookup(call_anchor, tool_name, computed_args_sha)
                    if snap is None:
                        if require_snapshot_for_reads:
                            failures.append(
                                ReplayFailure(
                                    "pinned_snapshot_missing",
                                    idx,
                                    tool_name,
                                    f"No pinned snapshot for {tool_name!r} at height={call_anchor.anchor_block_height}",
                                )
                            )
                    else:
                        snapshot_checked += 1
                        snap_out_sha = snap["output_sha256"]
                        if not _ct_equal_str(snap_out_sha, computed_out_sha):
                            failures.append(
                                ReplayFailure(
                                    "tampered_pinned_snapshot_output",
                                    idx,
                                    tool_name,
                                    f"Claimed output_sha256={computed_out_sha} != pinned snapshot={snap_out_sha}",
                                )
                            )

            # Recompute leaf hash strictly in `sha256.*` weights
            effective_anchor = call_anchor if call_anchor is not None else top_anchor
            if effective_anchor is not None:
                leaf_b = compute_call_leaf_hash(
                    self.engine,
                    step_index=idx,
                    tool_name=tool_name,
                    surface=actual_surface,
                    anchor=effective_anchor,
                    args_sha256=computed_args_sha,
                    output_sha256=computed_out_sha,
                )
                recomputed_leaves.append(leaf_b)
                try:
                    claimed_leaf = validate_hex64(raw_call.get("leaf_hash", ""), "leaf_hash")
                    if not _ct_equal_str(leaf_b.hex(), claimed_leaf):
                        failures.append(
                            ReplayFailure(
                                "leaf_hash_mismatch",
                                idx,
                                tool_name,
                                f"computed leaf_hash={leaf_b.hex()} != claimed={claimed_leaf}",
                            )
                        )
                except (TypeError, ValueError) as exc:
                    failures.append(ReplayFailure("invalid_leaf_hash", idx, tool_name, str(exc)))

        # 3. Recompute canonical calls_merkle_root & tool_transcript_merkle_root in `sha256.*` weights
        computed_calls_root_hex = ""
        computed_transcript_root_hex = ""
        if top_anchor is not None and len(recomputed_leaves) == len(raw_calls):
            calls_root_b, _ = compute_calls_merkle_root_and_levels(self.engine, recomputed_leaves)
            transcript_root_b = compute_transcript_merkle_root(
                self.engine, top_anchor, len(recomputed_leaves), calls_root_b
            )
            computed_calls_root_hex = calls_root_b.hex()
            computed_transcript_root_hex = transcript_root_b.hex()
            if not _ct_equal_str(computed_calls_root_hex, claimed_calls_root):
                failures.append(
                    ReplayFailure(
                        "calls_merkle_root_mismatch",
                        None,
                        "",
                        f"computed={computed_calls_root_hex} != claimed={claimed_calls_root}",
                    )
                )
            if not _ct_equal_str(computed_transcript_root_hex, claimed_transcript_root):
                failures.append(
                    ReplayFailure(
                        "merkle_root_mismatch",
                        None,
                        "",
                        f"computed={computed_transcript_root_hex} != claimed={claimed_transcript_root}",
                    )
                )

        return ReplayVerificationReport(
            valid=(len(failures) == 0),
            job_id=job_id,
            anchor=top_anchor,
            total_calls=len(raw_calls),
            weight_tools_reexecuted=weight_reexecuted,
            pinned_reads_checked=pinned_reads,
            snapshot_cross_checked=snapshot_checked,
            computed_calls_merkle_root=computed_calls_root_hex,
            computed_transcript_merkle_root=computed_transcript_root_hex,
            claimed_transcript_merkle_root=claimed_transcript_root,
            ablate=self.engine.ablate,
            in_weights=True,
            failures=tuple(failures),
        )


# ---------------------------------------------------------------------------
# Offline Self-Check & CLI
# ---------------------------------------------------------------------------
def run_self_check(shard_path: Path | str | None = None) -> dict[str, Any]:
    """Run an end-to-end offline self-check across all 4 weight tools, pinned reads, and ablations."""
    with PinnedReplayWeights(shard_path=shard_path, ablate="") as engine:
        # 1. Golden vector check for all 4 pure weight-resident tools
        r_sha = engine.execute_weight_tool("sha256", {"hex": "616263"})
        r_qw = engine.execute_weight_tool("qwork_eval", {"header80_hex": GOLDEN_GENESIS_HDR80.hex()})
        r_b32 = engine.execute_weight_tool("bech32m", {"address": GOLDEN_BIP350_P2TR_ADDR})
        r_b32_enc = engine.execute_weight_tool(
            "bech32m",
            {"op": "encode", "hrp": "bc", "witness_version": 1, "program_hex": GOLDEN_BIP350_P2TR_PROG},
        )
        r_pcr = engine.execute_weight_tool(
            "birth_pcr_extend", {"pcr_old": ZERO_PCR_HEX, "measurement": ZERO_PCR_HEX}
        )

        assert r_sha["digest"] == GOLDEN_SHA256_ABC_HEX
        assert r_qw["powhash"] == GOLDEN_GENESIS_QWORK_HEX
        assert r_b32["valid"] is True and r_b32["witness_program_hex"] == GOLDEN_BIP350_P2TR_PROG
        assert r_b32_enc["address"] == GOLDEN_BIP350_P2TR_ADDR
        assert r_pcr["pcr_new"] == GOLDEN_PCR_ZERO_64B_HEX

        # 2. Build mixed mid-thought transcript (aichat.fyi read + birth-image read + all 4 weight tools)
        anchor = ChainAnchor(
            anchor_block_height=42_100,
            anchor_block_hash="51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5",
            inscription_id="a" * 64 + "i0",
        )
        store = PinnedSnapshotStore()
        store.pin(
            engine,
            anchor,
            "aichat_graph_status",
            {},
            {"height": 42_100, "tip_hash": anchor.anchor_block_hash, "posts": 1284},
        )
        store.pin(
            engine,
            anchor,
            "runtime_merkle",
            {"branch": "main"},
            {"root": "113f671c" + "00" * 28, "members": 18},
        )

        rec = MidThoughtPinnedRecorder(engine, "job-selfcheck-001", anchor, snapshot_store=store)
        rec.invoke("aichat_graph_status", {})
        rec.invoke("runtime_merkle", {"branch": "main"})
        rec.invoke("sha256", {"hex": "616263"})
        rec.invoke("qwork_eval", {"header80_hex": GOLDEN_GENESIS_HDR80.hex()})
        rec.invoke("bech32m", {"address": GOLDEN_BIP350_P2TR_ADDR})
        rec.invoke("birth_pcr_extend", {"pcr_old": ZERO_PCR_HEX, "measurement": ZERO_PCR_HEX})
        transcript = rec.finalize()

        verifier = PinnedReplayVerifier(engine)
        ok_rep = verifier.verify_transcript(
            transcript,
            expected_anchor=anchor,
            snapshot_store=store,
            require_snapshot_for_reads=True,
            current_tip_height=42_105,
            max_anchor_lag=12,
        )
        assert ok_rep.valid is True
        proof0 = build_merkle_proof(engine, transcript, 0)
        assert verify_merkle_proof(engine, proof0, transcript.tool_transcript_merkle_root) is True

    # 3. Causal weight-dependence ablation proofs (`--ablate=round` & `--ablate=qwork`)
    with PinnedReplayWeights(shard_path=shard_path, ablate="round") as eng_round:
        rep_round = PinnedReplayVerifier(eng_round).verify_transcript(transcript, expected_anchor=anchor)
    with PinnedReplayWeights(shard_path=shard_path, ablate="qwork") as eng_qwork:
        rep_qwork = PinnedReplayVerifier(eng_qwork).verify_transcript(transcript, expected_anchor=anchor)

    return {
        "schema": SCHEMA_VERSION,
        "in_weights": True,
        "weight_circuit_only": True,
        "golden_vectors_passed": True,
        "transcript_valid": ok_rep.valid,
        "total_calls": ok_rep.total_calls,
        "weight_tools_reexecuted": ok_rep.weight_tools_reexecuted,
        "pinned_reads_checked": ok_rep.pinned_reads_checked,
        "tool_transcript_merkle_root": transcript.tool_transcript_merkle_root,
        "ablate_round_breaks_replay": not rep_round.valid,
        "ablate_qwork_breaks_replay": not rep_qwork.valid,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic Mid-Thought Tool-Transcript Anchor & Replay Verifier (weight-resident, zero hashlib)."
    )
    parser.add_argument("--shard", type=str, default=None, help="Path to model-qwencoin-circuits.safetensors")
    parser.add_argument("--ablate", type=str, default="", choices=VALID_ABLATIONS, help="Weight circuit ablation mode")
    parser.add_argument("--self-check", action="store_true", help="Run full offline weight-resident self-check")
    parser.add_argument("--verify", type=str, default=None, help="Path to pinned transcript JSON to verify")
    parser.add_argument("--snapshots", type=str, default=None, help="Optional pinned snapshots JSON path")
    parser.add_argument("--expected-height", type=int, default=None, help="Expected anchor_block_height")
    parser.add_argument("--expected-block-hash", type=str, default=None, help="Expected 64-hex anchor_block_hash")
    parser.add_argument("--expected-inscription-id", type=str, default=None, help="Expected <txid>i<idx> inscription ID")
    parser.add_argument("--current-tip-height", type=int, default=None, help="Current chain tip height for freshness check")
    parser.add_argument("--max-anchor-lag", type=int, default=None, help="Maximum allowed anchor lag in blocks")
    args = parser.parse_args(argv)

    if args.self_check:
        summary = run_self_check(shard_path=args.shard)
        print(json.dumps(summary, indent=2))
        return 0 if (summary["transcript_valid"] and summary["ablate_round_breaks_replay"] and summary["ablate_qwork_breaks_replay"]) else 1

    if args.verify:
        with PinnedReplayWeights(shard_path=args.shard, ablate=args.ablate) as engine:
            data = json.loads(Path(args.verify).read_text(encoding="utf-8"))
            snap_store = None
            if args.snapshots:
                snap_data = json.loads(Path(args.snapshots).read_text(encoding="utf-8"))
                snap_store = PinnedSnapshotStore.from_dict(engine, snap_data)
            exp_anchor = None
            if (
                args.expected_height is not None
                and args.expected_block_hash is not None
                and args.expected_inscription_id is not None
            ):
                exp_anchor = ChainAnchor(
                    anchor_block_height=args.expected_height,
                    anchor_block_hash=args.expected_block_hash,
                    inscription_id=args.expected_inscription_id,
                )
            rep = PinnedReplayVerifier(engine).verify_transcript(
                data,
                expected_anchor=exp_anchor,
                snapshot_store=snap_store,
                require_snapshot_for_reads=(snap_store is not None),
                current_tip_height=args.current_tip_height,
                max_anchor_lag=args.max_anchor_lag,
            )
            print(json.dumps(rep.to_dict(), indent=2))
            return 0 if rep.valid else 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
