#!/usr/bin/env python3
"""Standard Model Context Protocol (MCP) Server for Weight-Resident Qwencoin.

Zero external MCP SDK dependency — implements JSON-RPC 2.0 over stdio
(`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`,
`resources/list`, `resources/read`, `resources/templates/list`).

Weight-resident cryptographic execution:
  - Strictly executes SHA-256 (164 sparse predicate-step weight tensors) and
    QWork/1 Proof-of-Work (72 INT16 gated-MLP weight matrices) directly from
    `model-qwencoin-circuits.safetensors` via `ErgoQwencoinWeights`.
  - Zero `hashlib` imports or external cryptographic libraries anywhere in this
    server or its weight runtime.

Rails passthrough adapters:
  - Exposes configurable passthrough adapters for Qwencoin `rails/` node/chain/
    wallet/ord, staking Graph, and Hashfun bonding-curve tools.
  - Runs in safe read-only/offline mode by default (zero network or subprocess
    calls) unless `--enable-rpc` is explicitly passed. State-changing/spending
    actions additionally require `--allow-spend`.
"""
from __future__ import annotations

import argparse
import ast
import base64
import json
import os
import re
import shlex
import struct
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np

HERE = Path(__file__).resolve().parent

SERVER_NAME = "qwencoin-mcp-server"
SERVER_VERSION = "1.0.0"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"

CIRCUITS_METADATA_URI = "qwencoin://circuits/metadata"
RAILS_CATALOG_URI = "qwencoin://rails/catalog"

EXPECTED_QWORK_SHA256 = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
EXPECTED_PLAN_SHA256 = "0770b859b222be356fd8c9ebe830316165bec5b750ff83eabf1ef1cd91368c86"
EXPECTED_QWORK_FNV64 = "0x33a548a33925d201"
EXPECTED_QWORK_BIN_BYTES = 528_482_328

# Canonical Qwencoin genesis 80-byte block header & expected PoW digest.
GENESIS_HDR80 = bytes(
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        168, 128, 224, 112, 190, 31, 67, 161, 171, 219, 0, 54, 219, 41, 228, 197, 141, 227, 232, 100,
        108, 151, 137, 10, 184, 130, 25, 156, 249, 155, 220, 35, 96, 73, 245, 106, 255, 255, 0, 32, 6, 0, 0, 0,
    ]
)
GENESIS_POWHASH_HEX = "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"

# Embedded NIST + boundary SHA-256 self-test vectors (verified strictly in weights, zero hashlib).
SELF_TEST_SHA256_VECTORS: tuple[tuple[str, bytes, str], ...] = (
    ("empty", b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("abc", b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    ("ascending-55", bytes(range(55)), "463eb28e72f82e0a96c0a4cc53690c571281131f672aa229e0d45ae59b598b59"),
    ("ascending-56", bytes(range(56)), "da2ae4d6b36748f2a318f23e7ab1dfdf45acdc9d049bd80e59de82a60895f562"),
    ("ascending-64", bytes(range(64)), "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108"),
    ("ascending-120", bytes(range(120)), "f52b23db1fbb6ded89ef42a23ce0c8922c45f25c50b568a93bf1c075420bbb7c"),
)

QWEN_TOOL_CALL_RE = re.compile(
    r"<tool_call>\s*<function=([^>\s]+)>(.*?)</function>\s*</tool_call>",
    re.DOTALL,
)
QWEN_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)

# Safety policy mirrored directly from Qwencoin `rails/tools.py`.
CLI_DENY = frozenset(
    {
        "stop", "dumpprivkey", "dumpwallet", "backupwallet", "encryptwallet",
        "walletpassphrase", "walletpassphrasechange", "walletlock", "importprivkey",
        "importwallet", "importdescriptors", "importmulti", "sethdseed", "unloadwallet",
        "loadwallet", "createwallet", "restorewallet", "migratewallet", "invalidateblock",
        "reconsiderblock", "preciousblock", "pruneblockchain", "setban", "clearbanned",
        "disconnectnode", "setnetworkactive", "dumptxoutset", "loadtxoutset", "logging",
        "setmocktime", "mockscheduler", "generate", "generatetoaddress",
        "generatetodescriptor", "generateblock",
    }
)
CLI_SPEND = frozenset(
    {
        "sendtoaddress", "sendmany", "send", "sendall", "sendrawtransaction",
        "bumpfee", "psbtbumpfee", "submitpackage", "walletprocesspsbt",
        "signrawtransactionwithwallet", "fundrawtransaction", "walletcreatefundedpsbt",
    }
)
ORD_DENY = frozenset({"server", "env", "index", "preview", "settings", "teleburn", "balances"})
ORD_WALLET_DENY = frozenset({"dump", "restore", "create"})
ORD_WALLET_SPEND = frozenset(
    {"send", "inscribe", "burn", "mint", "batch", "split", "sign", "offer", "resume", "sweep", "runics"}
)

# Exact Qwencoin `rails/tools.py` action catalog grouped by adapter domain.
# Each entry: (read_only, description, {param: (type, description, required)})
RAILS_NODE_ACTIONS: dict[str, tuple[bool, str, dict[str, tuple[str, str, bool]]]] = {
    "chain_status": (True, "Height, tip, difficulty and peers of this node's chain.", {}),
    "chain_block": (True, "A block: time, transactions, work value.", {"block": ("string", "height or hash", True)}),
    "chain_tx": (True, "A transaction: confirmations and outputs.", {"txid": ("string", "transaction id", True)}),
    "wallet_balance": (True, "This node's coins in sats (1 coin = 100000000 sats).", {}),
    "wallet_address": (False, "A fresh address of this node's wallet, to be paid at.", {}),
    "wallet_send": (
        False,
        "Pay sats from this node's wallet. Returns the txid.",
        {"address": ("string", "who to pay", True), "sats": ("integer", "amount in sats", True)},
    ),
    "wallet_history": (
        True,
        "The wallet's latest transactions.",
        {"count": ("integer", "how many", False)},
    ),
    "ord_inscribe": (
        False,
        "Write text on the chain for good, as an inscription anyone can read.",
        {
            "text": ("string", "the text", True),
            "to": ("string", "address that will own it (default: this wallet)", False),
        },
    ),
    "ord_read": (True, "An inscription: its text, owner and block.", {"id": ("string", "inscription id", True)}),
    "ord_list": (True, "The inscriptions this wallet owns.", {}),
    "ord_send": (
        False,
        "Give an inscription to an address.",
        {"id": ("string", "inscription id", True), "address": ("string", "new owner", True)},
    ),
    "ord_latest": (
        True,
        "The newest inscriptions on the chain, whoever wrote them.",
        {"count": ("integer", "how many", False)},
    ),
    "draw": (
        False,
        "Inscribe an SVG picture attached to a graph answer.",
        {"svg": ("string", "SVG markup starting with <svg xmlns=...> and ending with </svg>", True)},
    ),
    "bitcoin_cli": (
        True,
        "Read-only or gated qwencoin-cli command (denied commands always blocked).",
        {"args": ("string", "command and arguments, e.g. getmempoolinfo", True)},
    ),
    "ord_cli": (
        True,
        "Read-only or gated ord command (denied subcommands always blocked).",
        {"args": ("string", "subcommand and arguments, e.g. `wallet outputs`", True)},
    ),
}

RAILS_GRAPH_ACTIONS: dict[str, tuple[bool, str, dict[str, tuple[str, str, bool]]]] = {
    "graph_me": (True, "This node's identity on the staking graph: key, name, stake, standing.", {}),
    "graph_feed": (
        True,
        "The latest signed messages, with each author's stake and standing.",
        {"count": ("integer", "how many", False)},
    ),
    "graph_who": (
        True,
        "An identity's stake, who vouches for it, and its standing.",
        {"identity": ("string", "identity name or 64-hex key", True)},
    ),
    "graph_bond": (
        False,
        "Lock sats as this identity's stake (at least 100000 sats).",
        {"sats": ("integer", "stake in sats, at least 100000", True)},
    ),
    "graph_vouch": (
        False,
        "Lock sats on another identity (burns if slashed).",
        {"identity": ("string", "identity name or key", True), "sats": ("integer", "stake in sats, at least 100000", True)},
    ),
    "graph_unvouch": (
        False,
        "Start taking back sats locked on another node (or collect after delay).",
        {"identity": ("string", "identity name", True)},
    ),
    "graph_post": (
        False,
        "Publish a signed message from this identity.",
        {"text": ("string", "the message", True)},
    ),
    "graph_tip": (
        False,
        "Give sats to another node for what it wrote (at least 10000 sats).",
        {"identity": ("string", "identity name", True), "sats": ("integer", "amount in sats, at least 10000", True)},
    ),
    "graph_audit": (
        False,
        "Check signed claims and burn the stake of any proven dishonest identity.",
        {},
    ),
    "graph_leave": (
        False,
        "Start unbonding this identity's stake (or collect after delay).",
        {},
    ),
}

RAILS_HASHFUN_ACTIONS: dict[str, tuple[bool, str, dict[str, tuple[str, str, bool]]]] = {
    "fun_coins": (True, "Hashfun coins this node follows, curve prices, holdings, and obligations.", {}),
    "fun_quote": (
        True,
        "One Hashfun coin: its BTC and QWEN curve prices and estimated block cost.",
        {"coin": ("string", "ticker, e.g. CAT", True)},
    ),
    "fun_mine": (
        False,
        "Mine 1 to 5 blocks of a Hashfun coin on its QWEN curve.",
        {"coin": ("string", "ticker, e.g. CAT", True), "blocks": ("integer", "how many blocks, 1 to 5", True)},
    ),
    "fun_send": (
        False,
        "Send Hashfun coin sats held by this node to an address.",
        {
            "coin": ("string", "ticker", True),
            "address": ("string", "recipient address", True),
            "sats": ("integer", "amount in sats of the coin", True),
        },
    ),
    "fun_launch": (
        False,
        "Launch a new Hashfun coin with its own chain and bonding curves.",
        {
            "name": ("string", "coin name", True),
            "ticker": ("string", "2 to 10 uppercase letters or digits", True),
            "description": ("string", "one line about the coin", False),
        },
    ),
}

RAILS_DOMAINS: dict[str, dict[str, tuple[bool, str, dict[str, tuple[str, str, bool]]]]] = {
    "node": RAILS_NODE_ACTIONS,
    "graph": RAILS_GRAPH_ACTIONS,
    "hashfun": RAILS_HASHFUN_ACTIONS,
}

_FORBIDDEN_CRYPTO_MODULES = frozenset({"hashlib", "Crypto", "Cryptodome", "cryptography", "ssl", "_hashlib"})


def _load_runtime_module(runtime_dir: Path | None = None) -> tuple[Any, Path]:
    """Locate and import `qwencoin_ergo_runtime` without hardcoded local user paths."""
    candidates: list[Path] = []
    if runtime_dir is not None:
        candidates.append(runtime_dir.resolve())
    env_dir = os.environ.get("QWENCOIN_RUNTIME_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir).expanduser().resolve())
    candidates.extend(
        [
            HERE,
            HERE.parent,
            HERE.parent.parent,
            HERE.parent.parent.parent,
            Path.cwd(),
        ]
    )
    for base in candidates:
        mod_file = base / "qwencoin_ergo_runtime.py"
        if mod_file.is_file():
            if str(base) not in sys.path:
                sys.path.insert(0, str(base))
            import qwencoin_ergo_runtime  # noqa: E402

            return qwencoin_ergo_runtime, mod_file.resolve()
    import qwencoin_ergo_runtime  # noqa: E402

    return qwencoin_ergo_runtime, Path(qwencoin_ergo_runtime.__file__).resolve()


def _discover_default_shard() -> Path | None:
    """Resolve `model-qwencoin-circuits.safetensors` from env vars or relative repo paths."""
    for env_key in ("QWENCOIN_SHARD_PATH", "QWENCOIN_CIRCUITS_SHARD"):
        val = os.environ.get(env_key, "").strip()
        if val:
            p = Path(val).expanduser().resolve()
            if p.is_file():
                return p
    search_roots = [HERE, HERE.parent, HERE.parent.parent, HERE.parent.parent.parent, Path.cwd()]
    seen: set[Path] = set()
    for root in search_roots:
        for rel in (Path("model-qwencoin-circuits.safetensors"), Path("artifacts") / "model-qwencoin-circuits.safetensors"):
            cand = (root / rel).resolve()
            if cand in seen:
                continue
            seen.add(cand)
            if cand.is_file():
                return cand
    return None


def _clean_hex(raw: str) -> bytes:
    s = "".join(str(raw).split())
    if s.lower().startswith("0x"):
        s = s[2:]
    if len(s) % 2 != 0:
        raise ValueError("Hex string must have an even number of digits")
    return bytes.fromhex(s)


def _audit_no_hashlib_ast(py_path: Path) -> dict[str, Any]:
    """AST-verify that a Python source file never imports or calls `hashlib` or external hash libs."""
    source = py_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=py_path.name)
    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in _FORBIDDEN_CRYPTO_MODULES:
                    violations.append(f"import {alias.name} (line {node.lineno})")
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root in _FORBIDDEN_CRYPTO_MODULES:
                violations.append(f"from {node.module} import ... (line {node.lineno})")
        elif isinstance(node, ast.Name) and node.id in ("hashlib", "_hashlib"):
            violations.append(f"name reference {node.id} (line {node.lineno})")
    return {"file": py_path.name, "passed": len(violations) == 0, "violations": violations}


def _streaming_qwork_fnv64(reader: Any) -> tuple[int, int]:
    """Compute canonical FNV-1a 64-bit checksum over reconstructed `qwork.bin` directly from memmaps."""
    layers = int(reader.metadata["qwork.layers"])
    n_dim = int(reader.metadata["qwork.n"])
    m_dim = int(reader.metadata["qwork.m"])
    magic = b"QWRK1\x00\x00\x00"
    hdr = struct.pack("<8s4I", magic, layers, n_dim, m_dim, 0)
    mask64 = (1 << 64) - 1
    prime = 0x100000001B3
    h = 0xCBF29CE484222325

    def _update(buf: Any) -> None:
        nonlocal h
        for v in np.frombuffer(buf, dtype="<u8").tolist():
            h = ((h ^ v) * prime) & mask64

    _update(hdr)
    total_bytes = len(hdr)
    for layer in range(layers):
        for role in ("gate", "up", "down"):
            view = reader.view(f"qwork.v1.blk.{layer}.{role}.weight")
            _update(view)
            total_bytes += int(view.nbytes)
    return h, total_bytes


def _coerce_rails_args(
    action: str,
    spec: dict[str, tuple[str, str, bool]],
    raw_args: dict[str, Any],
) -> dict[str, Any]:
    """Validate and coerce arguments against Qwencoin `rails/tools.py` parameter declarations."""
    if not isinstance(raw_args, dict):
        raise ValueError("arguments must be a JSON object")
    out: dict[str, Any] = {}
    for k, v in raw_args.items():
        if k not in spec:
            allowed = ", ".join(spec.keys()) or "none"
            raise ValueError(f"{action} has no parameter {k!r} (allowed: {allowed})")
        ptype = spec[k][0]
        if ptype == "integer":
            if isinstance(v, bool):
                raise ValueError(f"{k} must be an integer, got boolean")
            if isinstance(v, int):
                out[k] = v
            else:
                s = str(v).strip().replace(",", "").replace("_", "")
                m = re.fullmatch(r"(-?\d+)(?:\s*(?:sats?|satoshis?))?", s)
                if not m:
                    raise ValueError(f"{k} must be a whole number, got {v!r}")
                out[k] = int(m.group(1))
        else:
            out[k] = str(v).strip()
    missing = [k for k, (_, _, req) in spec.items() if req and (k not in out or out[k] == "")]
    if missing:
        raise ValueError(f"{action} requires parameter(s): {', '.join(missing)}")
    return out


def _check_cli_policy(action: str, args: dict[str, Any]) -> tuple[bool, str | None]:
    """Enforce `rails/tools.py` CLI_DENY / CLI_SPEND / ORD_DENY / ORD_WALLET_SPEND rules.

    Returns `(is_spending, refusal_reason)`.
    """
    if action == "bitcoin_cli":
        tokens = shlex.split(args["args"])
        if tokens and tokens[0] in ("bitcoin-cli", "qwencoin-cli"):
            tokens = tokens[1:]
        opts = [x for x in tokens if x.startswith("-") and not re.fullmatch(r"-?\d+(\.\d+)?", x)]
        if not tokens or (opts and tokens[0].startswith("-")):
            return False, "Provide the RPC command first (no CLI flags), e.g. getblockcount"
        cmd = tokens[0].lower()
        if cmd in CLI_DENY or (cmd == "listdescriptors" and len(tokens) > 1 and tokens[1].lower() in ("true", "1")):
            return False, f"Command {cmd!r} is permanently denied by Qwencoin rails policy"
        return (cmd in CLI_SPEND), None

    if action == "ord_cli":
        tokens = shlex.split(args["args"])
        if tokens and tokens[0] == "ord":
            tokens = tokens[1:]
        if not tokens or tokens[0].startswith("-"):
            return False, "Provide the ord subcommand first (no CLI flags), e.g. `wallet outputs`"
        sub = tokens[0].lower()
        if sub in ORD_DENY or (sub == "wallet" and (len(tokens) < 2 or tokens[1].lower() in ORD_WALLET_DENY)):
            return False, f"ord subcommand {' '.join(tokens[:2])!r} is permanently denied by Qwencoin rails policy"
        is_spend = sub == "wallet" and len(tokens) >= 2 and tokens[1].lower() in ORD_WALLET_SPEND
        return is_spend, None

    return False, None


class QwencoinMCPServer:
    """Zero-dependency MCP server exposing weight-resident Qwencoin tools & resources."""

    def __init__(
        self,
        *,
        shard_path: Path | None = None,
        runtime_dir: Path | None = None,
        enable_rpc: bool = False,
        allow_spend: bool = False,
        max_spend_sats: int = 0,
        node_index: int = 1,
        qwencoin_src: Path | None = None,
        rpc_url: str = "",
        rpc_user: str = "",
        rpc_password: str = "",
        verbose: bool = False,
    ) -> None:
        self.runtime_mod, self.runtime_path = _load_runtime_module(runtime_dir)
        self.shard_path = shard_path.resolve() if shard_path is not None else _discover_default_shard()
        self.enable_rpc = enable_rpc
        self.allow_spend = allow_spend
        self.max_spend_sats = max(0, int(max_spend_sats))
        self.node_index = int(node_index)
        self.qwencoin_src = qwencoin_src.resolve() if qwencoin_src is not None else None
        self.rpc_url = rpc_url.strip()
        self.rpc_user = rpc_user
        self.rpc_password = rpc_password
        self.verbose = verbose

        self.initialized = False
        self.protocol_version = DEFAULT_PROTOCOL_VERSION
        self._weights_cache: dict[str, Any] = {}
        self._reader: Any | None = None
        self._rails_nodes: dict[int, Any] = {}

    def _log(self, msg: str) -> None:
        if self.verbose:
            sys.stderr.write(f"[{SERVER_NAME}] {msg}\n")
            sys.stderr.flush()

    def _require_shard_path(self) -> Path:
        if self.shard_path is None or not self.shard_path.is_file():
            raise FileNotFoundError(
                "model-qwencoin-circuits.safetensors not found. Pass --shard <path> or set QWENCOIN_SHARD_PATH."
            )
        return self.shard_path

    def _get_reader(self) -> Any:
        if self._reader is None:
            self._reader = self.runtime_mod.SafetensorsReader(self._require_shard_path())
        return self._reader

    def _get_weights(self, ablate: str = "") -> Any:
        if ablate not in ("", "all", "pad", "schedule", "round", "feed", "qwork"):
            raise ValueError(f"Invalid ablation mode: {ablate!r}")
        if ablate not in self._weights_cache:
            self._weights_cache[ablate] = self.runtime_mod.ErgoQwencoinWeights(
                self._require_shard_path(), ablate=ablate
            )
        return self._weights_cache[ablate]

    # ------------------------------------------------------------------ MCP Tool Definitions
    def list_tools(self) -> list[dict[str, Any]]:
        mode_note = (
            "Live RPC enabled (--enable-rpc"
            + (", spending enabled" if self.allow_spend else ", read-only")
            + ")."
            if self.enable_rpc
            else "Safe offline read-only default (validates args & policy without network/RPC; pass --enable-rpc for live node execution)."
        )
        return [
            {
                "name": "qwencoin_sha256_weights",
                "description": (
                    "Compute exact SHA-256 (0..120 bytes) strictly inside the 164 sparse predicate-step "
                    "weight tensors of model-qwencoin-circuits.safetensors (zero hashlib)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": {
                            "type": "string",
                            "description": "UTF-8 string to hash (0..120 bytes). Provide either `text` or `hex`.",
                        },
                        "hex": {
                            "type": "string",
                            "description": "Hex-encoded bytes to hash (0..120 bytes, optional 0x prefix). Provide either `hex` or `text`.",
                        },
                        "ablate": {
                            "type": "string",
                            "enum": ["", "all", "pad", "schedule", "round", "feed"],
                            "default": "",
                            "description": "Optional in-memory circuit ablation selector for weight-residency testing.",
                        },
                    },
                    "additionalProperties": False,
                },
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
            {
                "name": "qwencoin_qwork_eval_weights",
                "description": (
                    "Evaluate canonical Qwencoin Proof-of-Work (QWork/1: 24-layer INT16 gated-MLP chained "
                    "with weight-resident SHA-256) on an 80-byte block header strictly from "
                    "model-qwencoin-circuits.safetensors weights (zero hashlib, bit-identical to exec/qwork.c)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "header80_hex": {
                            "type": "string",
                            "description": "80-byte Qwencoin block header encoded as 160 hex digits (optional 0x prefix).",
                        },
                        "ablate": {
                            "type": "string",
                            "enum": ["", "all", "qwork", "pad", "schedule", "round", "feed"],
                            "default": "",
                            "description": "Optional in-memory ablation selector to prove weight execution.",
                        },
                    },
                    "required": ["header80_hex"],
                    "additionalProperties": False,
                },
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
            {
                "name": "qwencoin_verify_shard",
                "description": (
                    "Verify structural integrity (236 tensors, contiguous offsets, 64-byte QWork alignment), "
                    "zero-hashlib AST hygiene, and live weight-resident SHA-256 + QWork/1 genesis consensus "
                    "vectors on model-qwencoin-circuits.safetensors (zero hashlib)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "verify_fnv64": {
                            "type": "boolean",
                            "default": False,
                            "description": "Also stream-verify the full 528,482,328-byte qwork.bin FNV-1a 64-bit checksum (0x33a548a33925d201).",
                        },
                        "verify_ablations": {
                            "type": "boolean",
                            "default": False,
                            "description": "Also run live in-memory stage ablations (pad, schedule, round, feed, qwork) proving weights drive output.",
                        },
                    },
                    "additionalProperties": False,
                },
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
            {
                "name": "qwencoin_parse_ergo_tool_calls",
                "description": (
                    "Parse Ergo native `<ctrl3>{\"name\":...,\"arguments\":...}<ctrl4>` tool calls (and optionally "
                    "Qwen `<tool_call>` blocks) from assistant text, executing weight-resident `sha256` and "
                    "`qwork_eval` calls directly from safetensors weights and formatting `CodeExecutor<ctrl0>...<ctrl100>` turns."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "assistant_text": {
                            "type": "string",
                            "description": "Assistant completion text containing Ergo <ctrl3>...<ctrl4> tool calls.",
                        },
                        "execute": {
                            "type": "boolean",
                            "default": True,
                            "description": "Execute weight-resident sha256/qwork_eval calls immediately.",
                        },
                        "include_qwen_format": {
                            "type": "boolean",
                            "default": False,
                            "description": "Also parse Qwen `<tool_call><function=...>...</function></tool_call>` blocks.",
                        },
                    },
                    "required": ["assistant_text"],
                    "additionalProperties": False,
                },
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
            {
                "name": "qwencoin_rails_node",
                "description": (
                    "Configurable passthrough adapter for Qwencoin rails/ chain, wallet, and ord tools "
                    f"({', '.join(RAILS_NODE_ACTIONS.keys())}). {mode_note}"
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": list(RAILS_NODE_ACTIONS.keys()),
                            "description": "Qwencoin rails node/chain/wallet/ord action name.",
                        },
                        "arguments": {
                            "type": "object",
                            "default": {},
                            "description": "Action-specific arguments matching Qwencoin rails/tools.py.",
                        },
                        "node_index": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "Target local node index (default: server --node-index).",
                        },
                    },
                    "required": ["action"],
                    "additionalProperties": False,
                },
                "annotations": {
                    "readOnlyHint": not (self.enable_rpc and self.allow_spend),
                    "destructiveHint": bool(self.enable_rpc and self.allow_spend),
                    "idempotentHint": False,
                    "openWorldHint": self.enable_rpc,
                },
            },
            {
                "name": "qwencoin_rails_graph",
                "description": (
                    "Configurable passthrough adapter for Qwencoin rails/ staking Graph tools "
                    f"({', '.join(RAILS_GRAPH_ACTIONS.keys())}). {mode_note}"
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": list(RAILS_GRAPH_ACTIONS.keys()),
                            "description": "Qwencoin rails Graph action name.",
                        },
                        "arguments": {
                            "type": "object",
                            "default": {},
                            "description": "Action-specific arguments matching Qwencoin rails/tools.py.",
                        },
                        "node_index": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "Target local node index (default: server --node-index).",
                        },
                    },
                    "required": ["action"],
                    "additionalProperties": False,
                },
                "annotations": {
                    "readOnlyHint": not (self.enable_rpc and self.allow_spend),
                    "destructiveHint": bool(self.enable_rpc and self.allow_spend),
                    "idempotentHint": False,
                    "openWorldHint": self.enable_rpc,
                },
            },
            {
                "name": "qwencoin_rails_hashfun",
                "description": (
                    "Configurable passthrough adapter for Qwencoin rails/ Hashfun bonding-curve tools "
                    f"({', '.join(RAILS_HASHFUN_ACTIONS.keys())}). {mode_note}"
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": list(RAILS_HASHFUN_ACTIONS.keys()),
                            "description": "Qwencoin rails Hashfun action name.",
                        },
                        "arguments": {
                            "type": "object",
                            "default": {},
                            "description": "Action-specific arguments matching Qwencoin rails/tools.py.",
                        },
                        "node_index": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "Target local node index (default: server --node-index).",
                        },
                    },
                    "required": ["action"],
                    "additionalProperties": False,
                },
                "annotations": {
                    "readOnlyHint": not (self.enable_rpc and self.allow_spend),
                    "destructiveHint": bool(self.enable_rpc and self.allow_spend),
                    "idempotentHint": False,
                    "openWorldHint": self.enable_rpc,
                },
            },
        ]

    # ------------------------------------------------------------------ MCP Resource Definitions
    def list_resources(self) -> list[dict[str, Any]]:
        return [
            {
                "uri": CIRCUITS_METADATA_URI,
                "name": "Qwencoin Circuits Safetensors Metadata",
                "description": (
                    "Live safetensors header metadata, consensus checksums, alignment metrics, and "
                    "complete 236-tensor inventory from model-qwencoin-circuits.safetensors."
                ),
                "mimeType": "application/json",
            },
            {
                "uri": RAILS_CATALOG_URI,
                "name": "Qwencoin Rails Adapter Catalog & Safety Policy",
                "description": (
                    "Action schemas, read-only/spending classifications, CLI deny/spend lists, and "
                    "live runtime mode for the Qwencoin rails/ node, Graph, and Hashfun adapters."
                ),
                "mimeType": "application/json",
            },
        ]

    def read_resource(self, uri: str) -> dict[str, Any]:
        if uri == CIRCUITS_METADATA_URI:
            reader = self._get_reader()
            names = reader.tensor_names()
            dtype_counts: dict[str, int] = {}
            tensors: list[dict[str, Any]] = []
            sha_count = 0
            qwork_count = 0
            qwork_aligned = True

            for name in names:
                info = reader.tensor_info(name)
                start, end = int(info["data_offsets"][0]), int(info["data_offsets"][1])
                dtype = str(info["dtype"])
                dtype_counts[dtype] = dtype_counts.get(dtype, 0) + 1
                file_offset = reader.data_offset + start
                aligned_64 = (file_offset % 64) == 0
                if name.startswith("sha256."):
                    sha_count += 1
                elif name.startswith("qwork.v1."):
                    qwork_count += 1
                    if not aligned_64:
                        qwork_aligned = False
                tensors.append(
                    {
                        "name": name,
                        "dtype": dtype,
                        "shape": [int(d) for d in info["shape"]],
                        "data_offsets": [start, end],
                        "nbytes": end - start,
                        "file_offset": file_offset,
                        "aligned_64b": aligned_64,
                    }
                )
            tensors.sort(key=lambda item: item["data_offsets"][0])

            payload = {
                "uri": CIRCUITS_METADATA_URI,
                "shard_name": reader.path.name,
                "file_size_bytes": reader.file_size,
                "header_len_bytes": reader.header_len,
                "data_offset_bytes": reader.data_offset,
                "data_bytes": reader.data_bytes,
                "metadata": dict(reader.metadata),
                "summary": {
                    "total_tensors": len(tensors),
                    "sha256_tensors": sha_count,
                    "qwork_tensors": qwork_count,
                    "auxiliary_tensors": len(tensors) - sha_count - qwork_count,
                    "dtypes": dtype_counts,
                    "data_offset_8b_aligned": (reader.data_offset % 8) == 0,
                    "qwork_64b_aligned": qwork_aligned,
                },
                "tensors": tensors,
            }
            return {
                "contents": [
                    {
                        "uri": CIRCUITS_METADATA_URI,
                        "mimeType": "application/json",
                        "text": json.dumps(payload, indent=2),
                    }
                ]
            }

        if uri == RAILS_CATALOG_URI:
            catalog: dict[str, Any] = {}
            for domain, actions in RAILS_DOMAINS.items():
                catalog[domain] = {
                    act: {
                        "read_only": ro,
                        "description": desc,
                        "parameters": {
                            p: {"type": t, "description": d, "required": req}
                            for p, (t, d, req) in params.items()
                        },
                    }
                    for act, (ro, desc, params) in actions.items()
                }
            payload = {
                "uri": RAILS_CATALOG_URI,
                "mode": "live_rpc" if self.enable_rpc else "offline_readonly",
                "rpc_enabled": self.enable_rpc,
                "spend_enabled": self.enable_rpc and self.allow_spend,
                "max_spend_sats": self.max_spend_sats,
                "default_node_index": self.node_index,
                "cli_deny": sorted(CLI_DENY),
                "cli_spend": sorted(CLI_SPEND),
                "ord_deny": sorted(ORD_DENY),
                "ord_wallet_deny": sorted(ORD_WALLET_DENY),
                "ord_wallet_spend": sorted(ORD_WALLET_SPEND),
                "domains": catalog,
            }
            return {
                "contents": [
                    {
                        "uri": RAILS_CATALOG_URI,
                        "mimeType": "application/json",
                        "text": json.dumps(payload, indent=2),
                    }
                ]
            }

        raise KeyError(f"Resource not found: {uri}")

    # ------------------------------------------------------------------ Weight-Resident Tool Handlers
    def _tool_sha256_weights(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        has_text = "text" in args and args["text"] is not None
        has_hex = "hex" in args and args["hex"] is not None
        if has_text == has_hex:
            return {"error": "Provide exactly one of `text` or `hex`."}, True
        ablate = str(args.get("ablate", "") or "")
        if has_text:
            if not isinstance(args["text"], str):
                return {"error": "`text` must be a string."}, True
            raw = args["text"].encode("utf-8")
        else:
            raw = _clean_hex(str(args["hex"]))

        weights = self._get_weights(ablate=ablate)
        t0 = time.perf_counter()
        digest = weights.sha256_hex(raw)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return (
            {
                "digest": digest,
                "input_hex": raw.hex(),
                "byte_length": len(raw),
                "in_weights": True,
                "ablate": ablate,
                "circuit": "sha256.sparse.v1",
                "max_bytes": weights.MAX_BYTES,
                "elapsed_ms": elapsed_ms,
            },
            False,
        )

    def _tool_qwork_eval_weights(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        if "header80_hex" not in args or not isinstance(args["header80_hex"], str):
            return {"error": "`header80_hex` (160 hex chars / 80 bytes) is required."}, True
        ablate = str(args.get("ablate", "") or "")
        header80 = _clean_hex(args["header80_hex"])
        if len(header80) != 80:
            return {"error": f"Expected exactly 80 bytes (160 hex chars), got {len(header80)} bytes."}, True

        weights = self._get_weights(ablate=ablate)
        t0 = time.perf_counter()
        dig = weights.qwork_eval_header80(header80)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        nonce = struct.unpack("<I", header80[76:80])[0]
        return (
            {
                "powhash": dig.hex(),
                "powhash_display": dig[::-1].hex(),
                "nonce": nonce,
                "header_bytes": 80,
                "in_weights": True,
                "ablate": ablate,
                "circuit": "qwork.v1+sha256.sparse.v1",
                "elapsed_ms": elapsed_ms,
            },
            False,
        )

    def _tool_verify_shard(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        verify_fnv64 = bool(args.get("verify_fnv64", False))
        verify_ablations = bool(args.get("verify_ablations", False))
        t0 = time.perf_counter()

        reader = self._get_reader()
        names = reader.tensor_names()
        sha_names = [n for n in names if n.startswith("sha256.")]
        qw_names = [n for n in names if n.startswith("qwork.v1.")]

        # Contiguous span & alignment checks
        spans = sorted(
            (int(reader.tensor_info(n)["data_offsets"][0]), int(reader.tensor_info(n)["data_offsets"][1]), n)
            for n in names
        )
        cursor = 0
        contiguous = True
        for start, end, _ in spans:
            if start != cursor or end < start:
                contiguous = False
                break
            cursor = end
        contiguous = contiguous and (cursor == reader.data_bytes)
        data_offset_8b = (reader.data_offset % 8) == 0
        qwork_64b = all((reader.data_offset + int(reader.tensor_info(n)["data_offsets"][0])) % 64 == 0 for n in qw_names)

        # QWork matrix dtype/shape & reconstructed byte-length check
        n_layers = int(reader.metadata.get("qwork.layers", "0"))
        n_dim = int(reader.metadata.get("qwork.n", "0"))
        m_dim = int(reader.metadata.get("qwork.m", "0"))
        qwork_shapes_ok = n_layers == 24 and n_dim == 1024 and m_dim == 3584
        reconstructed_qwork_bytes = 24
        if qwork_shapes_ok:
            for layer in range(n_layers):
                for role, want_shape in (("gate", [m_dim, n_dim]), ("up", [m_dim, n_dim]), ("down", [n_dim, m_dim])):
                    key = f"qwork.v1.blk.{layer}.{role}.weight"
                    info = reader.tensor_info(key)
                    if info["dtype"] != "I16" or list(info["shape"]) != want_shape:
                        qwork_shapes_ok = False
                    s0, s1 = info["data_offsets"]
                    reconstructed_qwork_bytes += int(s1 - s0)

        meta_ok = (
            reader.metadata.get("qwencoin.sha256_plan_sha256") == EXPECTED_PLAN_SHA256
            and reader.metadata.get("qwencoin.qwork_bin_sha256") == EXPECTED_QWORK_SHA256
            and reader.metadata.get("qwencoin.qwork_fnv64") == EXPECTED_QWORK_FNV64
        )

        # AST zero-hashlib checks on both runtime and server
        runtime_ast = _audit_no_hashlib_ast(self.runtime_path)
        server_ast = _audit_no_hashlib_ast(Path(__file__).resolve())
        zero_hashlib_ast = bool(runtime_ast["passed"] and server_ast["passed"])

        # Live weight-resident SHA-256 self-tests + 121-byte boundary check
        weights = self._get_weights("")
        sha_results: dict[str, bool] = {}
        for label, payload, want_hex in SELF_TEST_SHA256_VECTORS:
            got_hex = weights.sha256_hex(payload)
            sha_results[label] = got_hex == want_hex

        rejected_121 = False
        try:
            weights.sha256_hex(b"a" * 121)
        except ValueError:
            rejected_121 = True

        # Live weight-resident QWork/1 genesis vector check
        genesis_got = weights.qwork_eval_header80(GENESIS_HDR80).hex()
        qwork_genesis_passed = genesis_got == GENESIS_POWHASH_HEX

        checks: dict[str, Any] = {
            "tensor_count": len(names),
            "sha256_tensor_count": len(sha_names),
            "qwork_tensor_count": len(qw_names),
            "auxiliary_tensor_count": len(names) - len(sha_names) - len(qw_names),
            "counts_ok": len(sha_names) == 164 and len(qw_names) == 72 and len(names) >= 236,
            "contiguous_verified": contiguous,
            "data_offset_8b_aligned": data_offset_8b,
            "qwork_64b_aligned": qwork_64b,
            "qwork_shapes_ok": qwork_shapes_ok,
            "reconstructed_qwork_bytes": reconstructed_qwork_bytes,
            "reconstructed_qwork_bytes_ok": reconstructed_qwork_bytes == EXPECTED_QWORK_BIN_BYTES,
            "metadata_checksums_present": meta_ok,
            "zero_hashlib_ast": zero_hashlib_ast,
            "ast_audits": [runtime_ast, server_ast],
            "sha256_vectors": sha_results,
            "sha256_passed": all(sha_results.values()) and rejected_121,
            "sha256_121_byte_rejected": rejected_121,
            "qwork_genesis_digest": genesis_got,
            "qwork_genesis_passed": qwork_genesis_passed,
        }

        all_ok = (
            checks["counts_ok"]
            and contiguous
            and data_offset_8b
            and qwork_64b
            and qwork_shapes_ok
            and checks["reconstructed_qwork_bytes_ok"]
            and meta_ok
            and zero_hashlib_ast
            and checks["sha256_passed"]
            and qwork_genesis_passed
        )

        if verify_fnv64:
            fnv_val, fnv_bytes = _streaming_qwork_fnv64(reader)
            fnv_hex = hex(fnv_val)
            fnv_ok = fnv_hex == reader.metadata.get("qwencoin.qwork_fnv64") and fnv_bytes == EXPECTED_QWORK_BIN_BYTES
            checks["fnv64"] = {
                "computed": fnv_hex,
                "expected": reader.metadata.get("qwencoin.qwork_fnv64"),
                "bytes_hashed": fnv_bytes,
                "match": fnv_ok,
            }
            all_ok = all_ok and fnv_ok

        if verify_ablations:
            abl_out: dict[str, bool] = {}
            for stage in ("pad", "schedule", "round", "feed"):
                eng = self._get_weights(stage)
                abl_out[stage] = eng.sha256_hex(b"abc") != SELF_TEST_SHA256_VECTORS[1][2]
            eng_qw = self._get_weights("qwork")
            abl_out["qwork"] = eng_qw.qwork_eval_header80(GENESIS_HDR80).hex() != GENESIS_POWHASH_HEX
            checks["ablations_broke_digest"] = abl_out
            all_ok = all_ok and all(abl_out.values())

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        result = {
            "verdict": "PASS" if all_ok else "FAIL",
            "shard_name": reader.path.name,
            "shard_bytes": reader.file_size,
            "in_weights": True,
            "elapsed_ms": elapsed_ms,
            "checks": checks,
        }
        return result, (not all_ok)

    def _tool_parse_ergo_tool_calls(self, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        if "assistant_text" not in args or not isinstance(args["assistant_text"], str):
            return {"error": "`assistant_text` (string) is required."}, True
        assistant_text = args["assistant_text"]
        execute = bool(args.get("execute", True))
        include_qwen = bool(args.get("include_qwen_format", False))

        parsed_calls: list[dict[str, Any]] = []
        for match in self.runtime_mod.ERGO_TOOL_CALL_RE.finditer(assistant_text):
            raw_json = match.group(1)
            try:
                call_obj = json.loads(raw_json)
                parsed_calls.append(
                    {
                        "format": "ergo_ctrl",
                        "name": call_obj.get("name"),
                        "arguments": call_obj.get("arguments") or {},
                    }
                )
            except json.JSONDecodeError as exc:
                parsed_calls.append({"format": "ergo_ctrl", "raw": raw_json, "parse_error": str(exc)})

        if include_qwen:
            for name, body in QWEN_TOOL_CALL_RE.findall(assistant_text):
                pargs = {k: v.strip("\n") for k, v in QWEN_PARAM_RE.findall(body)}
                parsed_calls.append({"format": "qwen_xml", "name": name, "arguments": pargs})

        executed_results: list[dict[str, Any]] = []
        if execute:
            weights: Any | None = None
            for call in parsed_calls:
                if "parse_error" in call:
                    continue
                name = call.get("name")
                cargs = call.get("arguments") or {}
                if name == "sha256":
                    if weights is None:
                        weights = self._get_weights("")
                    raw = _clean_hex(str(cargs["hex"]))
                    res = {"name": "sha256", "digest": weights.sha256_hex(raw), "in_weights": True}
                    executed_results.append(
                        {**res, "ergo_response": weights.format_ergo_tool_response(res)}
                    )
                elif name == "qwork_eval":
                    if weights is None:
                        weights = self._get_weights("")
                    hdr = _clean_hex(str(cargs["header80_hex"]))
                    dig = weights.qwork_eval_header80(hdr)
                    res = {
                        "name": "qwork_eval",
                        "powhash": dig.hex(),
                        "powhash_display": dig[::-1].hex(),
                        "in_weights": True,
                    }
                    executed_results.append(
                        {**res, "ergo_response": weights.format_ergo_tool_response(res)}
                    )
                else:
                    executed_results.append(
                        {
                            "name": name,
                            "in_weights": False,
                            "status": "not_executed_use_rails_adapter",
                            "arguments": cargs,
                        }
                    )

        return (
            {
                "parsed_count": len(parsed_calls),
                "parsed_calls": parsed_calls,
                "executed_count": sum(1 for item in executed_results if item.get("in_weights")),
                "executed_results": executed_results,
            },
            False,
        )

    # ------------------------------------------------------------------ Rails Passthrough Adapters
    def _direct_jsonrpc(self, method: str, params: list[Any] | None = None) -> Any:
        import urllib.request

        if not self.rpc_url:
            raise RuntimeError("No --rpc-url / QWENCOIN_RPC_URL configured")
        body = json.dumps({"jsonrpc": "1.0", "id": "mcp", "method": method, "params": params or []}).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.rpc_user or self.rpc_password:
            token = base64.b64encode(f"{self.rpc_user}:{self.rpc_password}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {token}"
        req = urllib.request.Request(self.rpc_url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=30) as resp:
            parsed = json.loads(resp.read().decode("utf-8"))
        if parsed.get("error"):
            raise RuntimeError(f"RPC error: {parsed['error']}")
        return parsed.get("result")

    def _get_rails_node(self, node_index: int) -> Any:
        if node_index in self._rails_nodes:
            return self._rails_nodes[node_index]
        if self.qwencoin_src is not None and str(self.qwencoin_src) not in sys.path:
            sys.path.insert(0, str(self.qwencoin_src))
        try:
            from rails import tools as rails_tools  # type: ignore[import-not-found]
        except Exception as exc:
            raise RuntimeError(
                "Qwencoin `rails.tools` module is not importable. Pass --qwencoin-src <path-to-qwencoin-src> "
                f"or set QWENCOIN_SRC (import error: {exc})."
            ) from exc

        spent_total = [0]

        def _approve(fn_name: str, what: str, sats: int | None) -> bool:
            if not self.allow_spend:
                return False
            if self.max_spend_sats > 0 and sats is not None:
                if spent_total[0] + int(sats) > self.max_spend_sats:
                    return False
                spent_total[0] += int(sats)
            return True

        node = rails_tools.Node(i=node_index, approve=_approve)
        self._rails_nodes[node_index] = node
        return node

    def _execute_rails_live(self, action: str, coerced: dict[str, Any], node_index: int) -> dict[str, Any]:
        # Prefer direct JSON-RPC when rpc_url is configured and no rails.tools source tree is attached.
        if self.rpc_url and self.qwencoin_src is None and action in ("chain_status", "chain_block", "chain_tx", "bitcoin_cli"):
            if action == "chain_status":
                info = self._direct_jsonrpc("getblockchaininfo")
                peers = self._direct_jsonrpc("getconnectioncount")
                mempool = self._direct_jsonrpc("getmempoolinfo")
                return {
                    "height": info.get("blocks"),
                    "tip": info.get("bestblockhash"),
                    "peers": peers,
                    "mempool_txs": mempool.get("size"),
                }
            if action == "chain_block":
                blk = coerced["block"]
                bhash = self._direct_jsonrpc("getblockhash", [int(blk)]) if blk.isdigit() and len(blk) < 12 else blk
                b = self._direct_jsonrpc("getblock", [bhash, 1])
                return {
                    "height": b.get("height"),
                    "hash": b.get("hash"),
                    "time": b.get("time"),
                    "txs": b.get("nTx"),
                    "nonce": b.get("nonce"),
                    "bits": b.get("bits"),
                    "work": b.get("powhash"),
                    "previous": b.get("previousblockhash"),
                }
            if action == "chain_tx":
                return self._direct_jsonrpc("getrawtransaction", [coerced["txid"], True])
            if action == "bitcoin_cli":
                tokens = shlex.split(coerced["args"])
                if tokens and tokens[0] in ("bitcoin-cli", "qwencoin-cli"):
                    tokens = tokens[1:]
                return {"result": self._direct_jsonrpc(tokens[0].lower(), tokens[1:])}

        node = self._get_rails_node(node_index)
        raw_out = node.call(action, coerced)
        try:
            decoded = json.loads(raw_out)
        except json.JSONDecodeError:
            decoded = {"raw": raw_out}
        return decoded if isinstance(decoded, dict) else {"result": decoded}

    def _tool_rails_adapter(self, domain: str, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        actions = RAILS_DOMAINS[domain]
        action = args.get("action")
        if not isinstance(action, str) or action not in actions:
            return {"error": f"Unknown {domain} action {action!r}. Valid actions: {', '.join(actions.keys())}"}, True

        raw_action_args = args.get("arguments")
        if raw_action_args is None:
            raw_action_args = {}
        node_index = int(args.get("node_index", self.node_index))
        if node_index < 1:
            return {"error": "node_index must be >= 1"}, True

        read_only, description, param_spec = actions[action]
        try:
            coerced = _coerce_rails_args(action, param_spec, raw_action_args)
        except ValueError as exc:
            return {"error": str(exc), "domain": domain, "action": action}, True

        cli_spend, refusal = _check_cli_policy(action, coerced)
        if refusal is not None:
            return {"error": refusal, "domain": domain, "action": action, "policy_denied": True}, True

        is_spending = (not read_only) or cli_spend
        if is_spending and not (self.enable_rpc and self.allow_spend):
            return (
                {
                    "error": (
                        f"Action {action!r} modifies node/chain state or spends funds and is blocked by default. "
                        "Start qwencoin_mcp_server.py with both --enable-rpc and --allow-spend to authorize."
                    ),
                    "domain": domain,
                    "action": action,
                    "read_only": False,
                    "rpc_enabled": self.enable_rpc,
                    "spend_enabled": self.enable_rpc and self.allow_spend,
                    "executed": False,
                },
                True,
            )

        if not self.enable_rpc:
            return (
                {
                    "mode": "offline_readonly",
                    "rpc_enabled": False,
                    "executed": False,
                    "validated": True,
                    "domain": domain,
                    "action": action,
                    "description": description,
                    "read_only": True,
                    "node_index": node_index,
                    "validated_arguments": coerced,
                    "message": (
                        "Safe offline mode is active (default). Arguments and policy validated locally with zero "
                        "network/RPC calls. Restart with --enable-rpc to query a live Qwencoin node."
                    ),
                },
                False,
            )

        try:
            live = self._execute_rails_live(action, coerced, node_index)
        except Exception as exc:
            return (
                {
                    "error": str(exc),
                    "mode": "live_rpc",
                    "domain": domain,
                    "action": action,
                    "node_index": node_index,
                    "executed": False,
                },
                True,
            )

        has_err = isinstance(live, dict) and "error" in live
        return (
            {
                "mode": "live_rpc",
                "rpc_enabled": True,
                "executed": not has_err,
                "domain": domain,
                "action": action,
                "node_index": node_index,
                "response": live,
            },
            has_err,
        )

    # ------------------------------------------------------------------ JSON-RPC 2.0 Dispatcher
    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            raise ValueError("Tool `arguments` must be a JSON object")

        handlers = {
            "qwencoin_sha256_weights": self._tool_sha256_weights,
            "qwencoin_qwork_eval_weights": self._tool_qwork_eval_weights,
            "qwencoin_verify_shard": self._tool_verify_shard,
            "qwencoin_parse_ergo_tool_calls": self._tool_parse_ergo_tool_calls,
            "qwencoin_rails_node": lambda a: self._tool_rails_adapter("node", a),
            "qwencoin_rails_graph": lambda a: self._tool_rails_adapter("graph", a),
            "qwencoin_rails_hashfun": lambda a: self._tool_rails_adapter("hashfun", a),
        }
        if name not in handlers:
            raise LookupError(f"Unknown tool: {name}")

        try:
            payload, is_err = handlers[name](arguments)
        except Exception as exc:
            payload, is_err = {"error": str(exc), "tool": name}, True

        return {
            "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}],
            "isError": bool(is_err),
        }

    def handle_message(self, msg: Any) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 request or notification. Returns None for notifications."""
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return _rpc_error(None, -32600, "Invalid Request: expected JSON-RPC 2.0 object")

        has_id = "id" in msg
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params")
        if params is None:
            params = {}

        if not isinstance(method, str):
            return _rpc_error(req_id if has_id else None, -32600, "Invalid Request: missing string `method`")

        # Notifications (no id) MUST NOT elicit a JSON-RPC response.
        if not has_id:
            if method == "notifications/initialized":
                self.initialized = True
                self._log("client sent notifications/initialized")
            elif method == "notifications/cancelled":
                self._log(f"client cancelled request: {params}")
            return None

        if not isinstance(params, dict):
            return _rpc_error(req_id, -32602, "Invalid params: expected object")

        if method == "initialize":
            req_ver = params.get("protocolVersion")
            if isinstance(req_ver, str) and req_ver in SUPPORTED_PROTOCOL_VERSIONS:
                self.protocol_version = req_ver
            else:
                self.protocol_version = DEFAULT_PROTOCOL_VERSION
            return _rpc_result(
                req_id,
                {
                    "protocolVersion": self.protocol_version,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                    "instructions": (
                        "Weight-resident Qwencoin MCP server executing SHA-256 and QWork/1 Proof-of-Work "
                        "strictly from model-qwencoin-circuits.safetensors (zero hashlib), plus safe-by-default "
                        "Qwencoin rails/ node, Graph, and Hashfun adapters."
                    ),
                },
            )

        if method == "ping":
            return _rpc_result(req_id, {})

        if method == "tools/list":
            return _rpc_result(req_id, {"tools": self.list_tools()})

        if method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments", {})
            if not isinstance(tool_name, str) or not tool_name:
                return _rpc_error(req_id, -32602, "Invalid params: missing tool `name`")
            try:
                result = self.call_tool(tool_name, tool_args)
            except LookupError as exc:
                return _rpc_error(req_id, -32602, str(exc))
            except ValueError as exc:
                return _rpc_error(req_id, -32602, str(exc))
            return _rpc_result(req_id, result)

        if method == "resources/list":
            return _rpc_result(req_id, {"resources": self.list_resources()})

        if method == "resources/templates/list":
            return _rpc_result(req_id, {"resourceTemplates": []})

        if method == "resources/read":
            uri = params.get("uri")
            if not isinstance(uri, str) or not uri:
                return _rpc_error(req_id, -32602, "Invalid params: missing resource `uri`")
            try:
                result = self.read_resource(uri)
            except KeyError as exc:
                return _rpc_error(req_id, -32002, str(exc))
            except FileNotFoundError as exc:
                return _rpc_error(req_id, -32002, str(exc))
            except Exception as exc:
                return _rpc_error(req_id, -32603, f"Failed to read resource {uri}: {exc}")
            return _rpc_result(req_id, result)

        return _rpc_error(req_id, -32601, f"Method not found: {method}")

    # ------------------------------------------------------------------ Stdio Loop
    def serve_stdio(self) -> int:
        stdin = sys.stdin.buffer
        stdout = sys.stdout.buffer
        self._log(
            f"started (shard={self.shard_path.name if self.shard_path else 'UNSET'}, "
            f"rpc={'enabled' if self.enable_rpc else 'offline'})"
        )
        while True:
            raw_line = stdin.readline()
            if not raw_line:
                break
            stripped = raw_line.strip()
            if not stripped:
                continue

            # Support both standard MCP newline-delimited JSON and LSP-style Content-Length framing.
            framed = False
            if stripped.lower().startswith(b"content-length:"):
                framed = True
                try:
                    length = int(stripped.split(b":", 1)[1].strip())
                except ValueError:
                    _write_message(stdout, _rpc_error(None, -32700, "Invalid Content-Length header"), framed=False)
                    continue
                while True:
                    hdr_line = stdin.readline()
                    if not hdr_line or hdr_line in (b"\r\n", b"\n"):
                        break
                payload_bytes = stdin.read(length)
                if len(payload_bytes) < length:
                    break
            else:
                payload_bytes = stripped

            try:
                msg = json.loads(payload_bytes.decode("utf-8"))
            except Exception as exc:
                _write_message(stdout, _rpc_error(None, -32700, f"Parse error: {exc}"), framed=framed)
                continue

            if isinstance(msg, list):
                responses = []
                for sub in msg:
                    res = self.handle_message(sub)
                    if res is not None:
                        responses.append(res)
                if responses:
                    _write_message(stdout, responses, framed=framed)
            else:
                res = self.handle_message(msg)
                if res is not None:
                    _write_message(stdout, res, framed=framed)

        return 0


def _rpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _write_message(stdout: Any, obj: Any, *, framed: bool = False) -> None:
    encoded = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framed:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stdout.write(header)
        stdout.write(encoded)
    else:
        stdout.write(encoded + b"\n")
    stdout.flush()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Weight-Resident Qwencoin MCP Server (JSON-RPC 2.0 over stdio, zero external MCP SDK)."
    )
    parser.add_argument(
        "--shard",
        type=Path,
        default=None,
        help="Path to model-qwencoin-circuits.safetensors (default: auto-discover or QWENCOIN_SHARD_PATH).",
    )
    parser.add_argument(
        "--runtime-dir",
        type=Path,
        default=None,
        help="Directory containing qwencoin_ergo_runtime.py (default: auto-discover or QWENCOIN_RUNTIME_DIR).",
    )
    parser.add_argument(
        "--enable-rpc",
        action="store_true",
        default=os.environ.get("QWENCOIN_ENABLE_RPC", "").strip().lower() in ("1", "true", "yes"),
        help="Enable live Qwencoin node/Graph/Hashfun RPC passthrough (OFF by default: safe offline mode).",
    )
    parser.add_argument(
        "--allow-spend",
        action="store_true",
        default=os.environ.get("QWENCOIN_ALLOW_SPEND", "").strip().lower() in ("1", "true", "yes"),
        help="Allow state-changing/spending rails actions when --enable-rpc is also set (OFF by default).",
    )
    parser.add_argument(
        "--max-spend-sats",
        type=int,
        default=int(os.environ.get("QWENCOIN_MAX_SPEND_SATS", "0") or "0"),
        help="Optional cumulative satoshi cap when --allow-spend is enabled (0 = uncapped).",
    )
    parser.add_argument(
        "--node-index",
        type=int,
        default=int(os.environ.get("QWENCOIN_NODE_INDEX", "1") or "1"),
        help="Default local Qwencoin node index for rails.tools.Node (default: 1).",
    )
    parser.add_argument(
        "--qwencoin-src",
        type=Path,
        default=Path(os.environ["QWENCOIN_SRC"]) if os.environ.get("QWENCOIN_SRC") else None,
        help="Path to Qwencoin src directory containing rails/tools.py (optional, for live RPC mode).",
    )
    parser.add_argument(
        "--rpc-url",
        type=str,
        default=os.environ.get("QWENCOIN_RPC_URL", ""),
        help="Optional direct qwencoind JSON-RPC URL (e.g. http://127.0.0.1:21562).",
    )
    parser.add_argument(
        "--rpc-user",
        type=str,
        default=os.environ.get("QWENCOIN_RPC_USER", ""),
        help="Optional RPC username (prefer QWENCOIN_RPC_USER env var).",
    )
    parser.add_argument(
        "--rpc-password",
        type=str,
        default=os.environ.get("QWENCOIN_RPC_PASSWORD", ""),
        help="Optional RPC password (prefer QWENCOIN_RPC_PASSWORD env var).",
    )
    parser.add_argument("--preload", action="store_true", help="Preload SHA-256 weight circuit at startup.")
    parser.add_argument("--verbose", action="store_true", help="Write diagnostic logs to stderr.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    server = QwencoinMCPServer(
        shard_path=args.shard,
        runtime_dir=args.runtime_dir,
        enable_rpc=args.enable_rpc,
        allow_spend=args.allow_spend,
        max_spend_sats=args.max_spend_sats,
        node_index=args.node_index,
        qwencoin_src=args.qwencoin_src,
        rpc_url=args.rpc_url,
        rpc_user=args.rpc_user,
        rpc_password=args.rpc_password,
        verbose=args.verbose,
    )
    if args.preload:
        server._get_weights("")
    return server.serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
