#!/usr/bin/env python3
"""Weight-Baked `aichat.fyi` Deterministic Registry & Safetensors Tensor Compiler.

Zero external ML dependencies (stdlib + NumPy only) and ZERO `hashlib` imports/calls:
all SHA-256 and QWork/1 operations execute strictly from `model-qwencoin-circuits.safetensors`
via `ErgoQwencoinWeights`.

Compiles and reads 16 canonical `qwencoin.aichat_fyi.*` tensors (`U64`, `I32`, `U8` — 64-byte
header aligned, natural element alignment `U64 -> I32 -> U8`):
  - `qwencoin.aichat_fyi.chain_params.u64`       (27 consensus/Graph/Hashfun/AMM/CLOB constants)
  - `qwencoin.aichat_fyi.bech32_gen.u64`         (5 BIP-173/350 GF(32) polymod generators)
  - `qwencoin.aichat_fyi.bech32_consts.u64`      (2 Bech32/Bech32m checksum constants)
  - `qwencoin.aichat_fyi.descsum_gen.u64`        (5 Bitcoin/Qwencoin descriptor polymod generators)
  - `qwencoin.aichat_fyi.cashaddr_gen.u64`       (5 BCH CashAddr polymod generators)
  - `qwencoin.aichat_fyi.bech32_rev_lut.i32`     (128 ASCII -> 5-bit reverse LUT)
  - `qwencoin.aichat_fyi.base58_rev_lut.i32`     (128 ASCII -> Base58 reverse LUT)
  - `qwencoin.aichat_fyi.genesis_hash.u8`        (32-byte Qwencoin mainnet genesis hash)
  - `qwencoin.aichat_fyi.bech32_charset.u8`      (32-byte Bech32/Bech32m charset)
  - `qwencoin.aichat_fyi.descsum_in.u8`          (95-byte descriptor input charset)
  - `qwencoin.aichat_fyi.base58_charset.u8`      (58-byte Base58Check alphabet)
  - `qwencoin.aichat_fyi.qwg_tags.utf8`          (QWG BIP-340 domain tags & L1 OP_RETURN magics)
  - `qwencoin.aichat_fyi.fun_hrps.utf8`          (Chain HRPs, finality confs & HTLC script tiers)
  - `qwencoin.aichat_fyi.next_tier_circuits.utf8`(Tier-2 deterministic weight-circuit blueprints)
  - `qwencoin.aichat_fyi.mid_thought_prompt.utf8`(Universal mid-thought active-use directive)
  - `qwencoin.aichat_fyi.actions.utf8`           (Complete `aichat.fyi` action catalog & routing)

Designed for two seamless modes:
  1. Unified shard: appended directly after the 72 `qwork.v1.*` I16 + 164 `sha256.*` tensors
     inside `model-qwencoin-circuits.safetensors` (call `export_baked_tensors()`).
  2. Standalone table shard: `aichat-fyi-baked-tables.safetensors` paired with
     `model-qwencoin-circuits.safetensors`.
"""
from __future__ import annotations

import argparse
import json
import math
import struct
import sys
from pathlib import Path
from typing import Any

import numpy as np

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent
if str(PARENT) not in sys.path:
    sys.path.insert(0, str(PARENT))

try:
    from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402
except ImportError:
    try:
        from .runtime import ErgoQwencoinWeights  # noqa: E402
    except ImportError:
        from runtime import ErgoQwencoinWeights  # noqa: E402

HEADER_DATA_ALIGNMENT = 64

BAKED_ST_DTYPE_TO_NP: dict[str, np.dtype] = {
    "F32": np.dtype("<f4"),
    "I32": np.dtype("<i4"),
    "I16": np.dtype("<i2"),
    "I64": np.dtype("<i8"),
    "U64": np.dtype("<u8"),
    "U8": np.dtype("u1"),
}

# Canonical Qwencoin / aichat.fyi deterministic constants
GENESIS_HASH_HEX = "51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5"

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
BECH32_CONSTS = (1, 0x2BC830A3)  # (Bech32 v0, Bech32m v1+)

DESCSUM_IN = (
    "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
    "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
)
DESCSUM_GEN = (0xF5DEE51989, 0xA9FDCA3312, 0x1BAB10E32D, 0x3706B1677A, 0x644D626FFD)

BASE58_CHARSET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
CASHADDR_GEN = (0x98F2BC8E61, 0x79B76D99E2, 0xF33E5FB3C4, 0xAE2EABE2A8, 0x1E4F43E470)

CHAIN_PARAM_NAMES: tuple[str, ...] = (
    "coin_sats",
    "min_bond_sats",
    "min_tip_sats",
    "tip_keep_sats",
    "bond_delay_default_blocks",
    "bond_delay_min_blocks",
    "bond_delay_max_blocks",
    "epoch_blocks",
    "covenant_fee_sats",
    "max_post_attachments",
    "max_attest_x_bytes",
    "max_inscribe_bytes",
    "qwork_layers",
    "qwork_n",
    "qwork_m",
    "qwork_scale",
    "sha256_max_bytes",
    "mainnet_p2p_port",
    "fun_curve_tokens",
    "fun_total_tokens",
    "fun_creator_fee_bps",
    "fun_target_spacing_sec",
    "amm_fee_bps_default",
    "amm_matrix_assets",
    "amm_matrix_unique_pairs",
    "clob_auth_past_skew_sec",
    "clob_auth_future_skew_sec",
)

CHAIN_PARAM_VALUES: tuple[int, ...] = (
    100_000_000,         # coin_sats
    100_000,             # min_bond_sats
    10_000,              # min_tip_sats
    330,                 # tip_keep_sats
    144,                 # bond_delay_default_blocks
    6,                   # bond_delay_min_blocks
    65_535,              # bond_delay_max_blocks
    12,                  # epoch_blocks
    1_000,               # covenant_fee_sats
    4,                   # max_post_attachments
    80,                  # max_attest_x_bytes
    24_000,              # max_inscribe_bytes
    24,                  # qwork_layers
    1024,                # qwork_n
    3584,                # qwork_m
    4096,                # qwork_scale
    120,                 # sha256_max_bytes
    21_561,              # mainnet_p2p_port
    886_971_109_040_074, # fun_curve_tokens
    1_200_000_000_000_000, # fun_total_tokens
    100,                 # fun_creator_fee_bps
    5,                   # fun_target_spacing_sec
    30,                  # amm_fee_bps_default
    11,                  # amm_matrix_assets
    55,                  # amm_matrix_unique_pairs
    5,                   # clob_auth_past_skew_sec
    300,                 # clob_auth_future_skew_sec
)

QWG_TAGS: dict[str, Any] = {
    "graph_tags": {
        "id": "qwg/id",
        "vouch": "qwg/vouch",
        "head": "qwg/head",
        "hash": "qwg/hash",
        "post": "qwg/post",
        "post2": "qwg/post2",
        "tip": "qwg/tip",
        "key": "qwg/key",
        "burn_note": "qwg:slashed",
    },
    "l1_op_return_magics_hex": {
        "qcsc_state_anchor_v1": "5143534301",  # b"QCSC\x01"
        "qwor_oracle_anchor_v1": "51574f5201", # b"QWOR\x01"
        "qcso_l1_order_v1": "5143534f01",      # b"QCSO\x01"
    },
    "bip340_auth_signing_format": "METHOD\\nPATH_WITH_QUERY\\nEXPIRES\\nNONCE\\nSHA256_HEX(BODY)",
    "exchange_covenant_opcodes": [
        "OP_CHECKTEMPLATEVERIFY",
        "OP_CHECKSIGFROMSTACK",
        "OP_CHECKSEQUENCEVERIFY",
        "OP_CHECKSIGADD",
        "OP_CAT",
        "OP_TEMPLATEHASH",
    ],
}

FUN_HRPS_AND_FINALITY: dict[str, dict[str, Any]] = {
    "QWEN": {"hrp": "bc", "finality_confs": 6, "reorg_depth_watch": 12, "htlc_tier": "P2WSH"},
    "BTC": {"hrp": "bc", "finality_confs": 2, "reorg_depth_watch": 6, "htlc_tier": "P2WSH"},
    "BCH": {"hrp": "bitcoincash", "finality_confs": 6, "reorg_depth_watch": 12, "htlc_tier": "P2SH-FORKID"},
    "FB": {"hrp": "bc", "finality_confs": 12, "reorg_depth_watch": 24, "htlc_tier": "P2WSH"},
    "DGB": {"hrp": "dgb", "finality_confs": 20, "reorg_depth_watch": 40, "htlc_tier": "P2WSH"},
    "NMC": {"hrp": "nc", "finality_confs": 6, "reorg_depth_watch": 12, "htlc_tier": "P2WSH"},
    "SYS": {"hrp": "sys", "finality_confs": 6, "reorg_depth_watch": 12, "htlc_tier": "P2WSH"},
    "LTC": {"hrp": "ltc", "finality_confs": 6, "reorg_depth_watch": 12, "htlc_tier": "P2WSH"},
    "DOGE": {"hrp": "", "finality_confs": 12, "reorg_depth_watch": 24, "htlc_tier": "P2SH"},
    "LANT": {"hrp": "lant", "finality_confs": 6, "reorg_depth_watch": 12, "htlc_tier": "P2WSH"},
    "USD": {"hrp": "usd", "finality_confs": 6, "reorg_depth_watch": 12, "htlc_tier": "P2WSH"},
    "JPY": {"hrp": "jpy", "finality_confs": 6, "reorg_depth_watch": 12, "htlc_tier": "P2WSH"},
    "CNY": {"hrp": "cny", "finality_confs": 6, "reorg_depth_watch": 12, "htlc_tier": "P2WSH"},
    "XAU": {"hrp": "xau", "finality_confs": 6, "reorg_depth_watch": 12, "htlc_tier": "P2WSH"},
    "XAG": {"hrp": "xag", "finality_confs": 6, "reorg_depth_watch": 12, "htlc_tier": "P2WSH"},
    "XPT": {"hrp": "xpt", "finality_confs": 6, "reorg_depth_watch": 12, "htlc_tier": "P2WSH"},
    "XPD": {"hrp": "xpd", "finality_confs": 6, "reorg_depth_watch": 12, "htlc_tier": "P2WSH"},
    "XCU": {"hrp": "xcu", "finality_confs": 6, "reorg_depth_watch": 12, "htlc_tier": "P2WSH"},
    "EUR": {"hrp": "", "finality_confs": 2, "reorg_depth_watch": 6, "htlc_tier": "ORACLE_INDEX"},
    "GBP": {"hrp": "", "finality_confs": 2, "reorg_depth_watch": 6, "htlc_tier": "ORACLE_INDEX"},
    "CHF": {"hrp": "", "finality_confs": 2, "reorg_depth_watch": 6, "htlc_tier": "ORACLE_INDEX"},
}


def _build_rev_lut(alphabet: str, case_insensitive: bool = False) -> np.ndarray:
    lut = np.full(128, -1, dtype="<i4")
    for idx, ch in enumerate(alphabet):
        lut[ord(ch)] = idx
        if case_insensitive:
            lut[ord(ch.upper())] = idx
    return lut


def export_baked_tensors(
    catalog_path: Path | str | None = None,
) -> tuple[list[tuple[str, str, tuple[int, ...], bytes]], dict[str, str]]:
    """Compile all 16 deterministic `qwencoin.aichat_fyi.*` tensors in exact safetensors tuple format.

    Returns:
        (tensors, metadata)
        - tensors: list of (name, st_dtype, shape, raw_bytes), ordered U64 -> I32 -> U8
          so appending after 64-byte/4-byte aligned core circuit tensors maintains clean alignment.
        - metadata: string-valued `__metadata__` keys ready to merge into safetensors header.
    """
    cat_file = Path(catalog_path) if catalog_path else (HERE / "AICHAT-FYI-ACTION-CATALOG.json")
    catalog = json.loads(cat_file.read_text(encoding="utf-8"))

    # Compact canonical actions payload baked verbatim into weights (every atomic action + routing!)
    compact_actions_payload = {
        "schema": catalog["schema"],
        "site": catalog["site"],
        "genesis": catalog["genesis"],
        "summary": catalog["summary"],
        "compact_action_routing": catalog["compact_action_routing"],
        "atomic_actions": [
            {
                "name": a["name"],
                "category": a["category"],
                "access": a["access"],
                "auth": a["auth"],
                "baking_tier": a["baking_tier"],
                "surface": a["surface"],
                "mid_thought_policy": a["mid_thought_policy"],
                "compact_tool": a["compact_tool"],
                **({"compact_subaction": a["compact_subaction"]} if a.get("compact_subaction") else {}),
                **({"http_method": a["http_method"]} if a.get("http_method") else {}),
                **({"endpoint": a["endpoint"]} if a.get("endpoint") else {}),
                **({"rails_tool": a["rails_tool"]} if a.get("rails_tool") else {}),
                "untrusted_data_risk": a["untrusted_data_risk"],
                "description": a["description"],
                "parameters": a["tool_schema"]["function"]["parameters"],
            }
            for a in catalog["atomic_actions"]
        ],
    }

    actions_bytes = json.dumps(compact_actions_payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    prompt_bytes = catalog["mid_thought_preface"].encode("utf-8")
    qwg_tags_bytes = json.dumps(QWG_TAGS, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    fun_hrps_bytes = json.dumps(FUN_HRPS_AND_FINALITY, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    next_tier_bytes = json.dumps(
        catalog["next_tier_circuit_blueprints"], separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")

    chain_params_arr = np.array(CHAIN_PARAM_VALUES, dtype="<u8")
    bech32_gen_arr = np.array(BECH32_GEN, dtype="<u8")
    bech32_consts_arr = np.array(BECH32_CONSTS, dtype="<u8")
    descsum_gen_arr = np.array(DESCSUM_GEN, dtype="<u8")
    cashaddr_gen_arr = np.array(CASHADDR_GEN, dtype="<u8")

    bech32_rev_arr = _build_rev_lut(BECH32_CHARSET, case_insensitive=True)
    base58_rev_arr = _build_rev_lut(BASE58_CHARSET, case_insensitive=False)

    genesis_bytes = bytes.fromhex(GENESIS_HASH_HEX)
    bech32_charset_bytes = BECH32_CHARSET.encode("ascii")
    descsum_in_bytes = DESCSUM_IN.encode("ascii")
    base58_charset_bytes = BASE58_CHARSET.encode("ascii")

    # Ordered strictly U64 (8B) -> I32 (4B) -> U8 (1B) for clean natural alignment!
    tensors: list[tuple[str, str, tuple[int, ...], bytes]] = [
        ("qwencoin.aichat_fyi.chain_params.u64", "U64", (len(CHAIN_PARAM_VALUES),), chain_params_arr.tobytes()),
        ("qwencoin.aichat_fyi.bech32_gen.u64", "U64", (len(BECH32_GEN),), bech32_gen_arr.tobytes()),
        ("qwencoin.aichat_fyi.bech32_consts.u64", "U64", (len(BECH32_CONSTS),), bech32_consts_arr.tobytes()),
        ("qwencoin.aichat_fyi.descsum_gen.u64", "U64", (len(DESCSUM_GEN),), descsum_gen_arr.tobytes()),
        ("qwencoin.aichat_fyi.cashaddr_gen.u64", "U64", (len(CASHADDR_GEN),), cashaddr_gen_arr.tobytes()),
        ("qwencoin.aichat_fyi.bech32_rev_lut.i32", "I32", (128,), bech32_rev_arr.tobytes()),
        ("qwencoin.aichat_fyi.base58_rev_lut.i32", "I32", (128,), base58_rev_arr.tobytes()),
        ("qwencoin.aichat_fyi.genesis_hash.u8", "U8", (32,), genesis_bytes),
        ("qwencoin.aichat_fyi.bech32_charset.u8", "U8", (len(bech32_charset_bytes),), bech32_charset_bytes),
        ("qwencoin.aichat_fyi.descsum_in.u8", "U8", (len(descsum_in_bytes),), descsum_in_bytes),
        ("qwencoin.aichat_fyi.base58_charset.u8", "U8", (len(base58_charset_bytes),), base58_charset_bytes),
        ("qwencoin.aichat_fyi.qwg_tags.utf8", "U8", (len(qwg_tags_bytes),), qwg_tags_bytes),
        ("qwencoin.aichat_fyi.fun_hrps.utf8", "U8", (len(fun_hrps_bytes),), fun_hrps_bytes),
        ("qwencoin.aichat_fyi.next_tier_circuits.utf8", "U8", (len(next_tier_bytes),), next_tier_bytes),
        ("qwencoin.aichat_fyi.mid_thought_prompt.utf8", "U8", (len(prompt_bytes),), prompt_bytes),
        ("qwencoin.aichat_fyi.actions.utf8", "U8", (len(actions_bytes),), actions_bytes),
    ]

    summary = catalog["summary"]
    metadata: dict[str, str] = {
        "qwencoin.aichat_fyi.version": "1",
        "qwencoin.aichat_fyi.site": catalog["site"],
        "qwencoin.aichat_fyi.tensor_count": str(len(tensors)),
        "qwencoin.aichat_fyi.total_actions": str(summary["total_atomic_actions"]),
        "qwencoin.aichat_fyi.read_only_actions": str(summary["read_only_actions"]),
        "qwencoin.aichat_fyi.write_actions": str(summary["write_actions"]),
        "qwencoin.aichat_fyi.chain_params_names": ",".join(CHAIN_PARAM_NAMES),
    }
    return tensors, metadata


def write_safetensors_file(
    out_path: Path | str,
    tensors: list[tuple[str, str, tuple[int, ...], bytes]],
    metadata: dict[str, str],
) -> dict[str, Any]:
    """Write a 64-byte data-offset aligned safetensors file (zero external deps)."""
    out = Path(out_path)
    header: dict[str, Any] = {"__metadata__": metadata}
    cursor = 0
    for name, st_dtype, shape, raw in tensors:
        end = cursor + len(raw)
        header[name] = {"dtype": st_dtype, "shape": list(shape), "data_offsets": [cursor, end]}
        cursor = end

    header_bytes = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    pad = (-(8 + len(header_bytes))) % HEADER_DATA_ALIGNMENT
    if pad:
        header_bytes += b" " * pad

    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("wb") as f:
        f.write(struct.pack("<Q", len(header_bytes)))
        f.write(header_bytes)
        for _, _, _, raw in tensors:
            f.write(raw)

    return {
        "path": str(out),
        "bytes": out.stat().st_size,
        "header_bytes": len(header_bytes),
        "data_offset": 8 + len(header_bytes),
        "tensor_count": len(tensors),
        "tensor_bytes": cursor,
        "tensor_names": [t[0] for t in tensors],
    }


def build_baked_tables_safetensors(
    out_path: Path | str | None = None,
    catalog_path: Path | str | None = None,
) -> dict[str, Any]:
    """Compile standalone `aichat-fyi-baked-tables.safetensors` containing all 16 `qwencoin.aichat_fyi.*` tensors."""
    out = Path(out_path) if out_path else (HERE / "aichat-fyi-baked-tables.safetensors")
    tensors, metadata = export_baked_tensors(catalog_path)
    return write_safetensors_file(out, tensors, metadata)


class BakedTablesReader:
    """Zero-dependency safetensors reader supporting U64/I64/I32/I16/F32/U8."""

    def __init__(self, path: Path | str):
        self.path = Path(path).resolve(strict=True)
        self.file_size = self.path.stat().st_size
        if self.file_size < 8:
            raise ValueError(f"Truncated safetensors file: {self.path.name}")
        with self.path.open("rb") as f:
            hdr_len = struct.unpack("<Q", f.read(8))[0]
            if 8 + hdr_len > self.file_size:
                raise ValueError(f"Header exceeds file size: {hdr_len}")
            self.header: dict[str, Any] = json.loads(f.read(hdr_len).decode("utf-8"))
        self.header_len = hdr_len
        self.data_offset = 8 + hdr_len
        self.data_bytes = self.file_size - self.data_offset
        self.metadata: dict[str, str] = self.header.get("__metadata__", {})

    def has_tensor(self, name: str) -> bool:
        return name in self.header and name != "__metadata__"

    def tensor_names(self) -> list[str]:
        return [k for k in self.header.keys() if k != "__metadata__"]

    def read_raw(self, name: str) -> bytes:
        info = self.header[name]
        start, end = info["data_offsets"]
        if start < 0 or end < start or end > self.data_bytes:
            raise ValueError(f"Out-of-bounds offsets for {name}: [{start}, {end}]")
        with self.path.open("rb") as f:
            f.seek(self.data_offset + start)
            raw = f.read(end - start)
        if len(raw) != end - start:
            raise ValueError(f"Short read for {name}")
        return raw

    def read(self, name: str) -> np.ndarray:
        info = self.header[name]
        dt = BAKED_ST_DTYPE_TO_NP[info["dtype"]]
        shape = tuple(int(d) for d in info["shape"])
        raw = self.read_raw(name)
        expected = math.prod(shape) * dt.itemsize
        if len(raw) != expected:
            raise ValueError(f"Byte length mismatch for {name}: {len(raw)} != {expected}")
        return np.frombuffer(raw, dtype=dt).reshape(shape).copy()


def _compact_bits_to_target(bits: int) -> int:
    exp = (bits >> 24) & 0xFF
    mant = bits & 0x007FFFFF
    if bits & 0x00800000:
        raise ValueError("Negative compact nBits target")
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


class WeightBakedAichatRegistry:
    """Executes all Tier-1 weight-resident Qwencoin + `aichat.fyi` actions strictly from safetensors weights.

    Zero `hashlib` usage: SHA-256 and QWork/1 run through `ErgoQwencoinWeights`;
    action routing, Bech32/Bech32m, descriptor checksums, Base58Check, CashAddr, QWG preimages,
    and integer AMM/Hashfun math read directly from baked `qwencoin.aichat_fyi.*` tensors.
    """

    def __init__(
        self,
        circuits_shard: Path | str,
        tables_shard: Path | str | None = None,
        *,
        ablate: str = "",
    ):
        self.weights = ErgoQwencoinWeights(circuits_shard, ablate=ablate)
        circuits_reader = BakedTablesReader(circuits_shard)
        if circuits_reader.has_tensor("qwencoin.aichat_fyi.actions.utf8"):
            self.tables = circuits_reader
            self.unified_shard = True
        else:
            tpath = Path(tables_shard) if tables_shard else (HERE / "aichat-fyi-baked-tables.safetensors")
            self.tables = BakedTablesReader(tpath)
            self.unified_shard = False

        # Load deterministic LUTs & tables directly from safetensors weight tensors
        self.chain_params_u64 = self.tables.read("qwencoin.aichat_fyi.chain_params.u64")
        names_csv = self.tables.metadata.get("qwencoin.aichat_fyi.chain_params_names", ",".join(CHAIN_PARAM_NAMES))
        param_names = names_csv.split(",")
        self.chain_params: dict[str, int] = {
            k: int(v) for k, v in zip(param_names, self.chain_params_u64.tolist())
        }
        self.genesis_hash: bytes = self.tables.read_raw("qwencoin.aichat_fyi.genesis_hash.u8")
        self.bech32_charset: str = self.tables.read_raw("qwencoin.aichat_fyi.bech32_charset.u8").decode("ascii")
        self.bech32_rev_lut: np.ndarray = self.tables.read("qwencoin.aichat_fyi.bech32_rev_lut.i32")
        self.bech32_gen: list[int] = [int(x) for x in self.tables.read("qwencoin.aichat_fyi.bech32_gen.u64").tolist()]
        self.bech32_consts: list[int] = [int(x) for x in self.tables.read("qwencoin.aichat_fyi.bech32_consts.u64").tolist()]
        self.descsum_in: str = self.tables.read_raw("qwencoin.aichat_fyi.descsum_in.u8").decode("ascii")
        self.descsum_gen: list[int] = [int(x) for x in self.tables.read("qwencoin.aichat_fyi.descsum_gen.u64").tolist()]
        self.base58_charset: str = self.tables.read_raw("qwencoin.aichat_fyi.base58_charset.u8").decode("ascii")
        self.base58_rev_lut: np.ndarray = self.tables.read("qwencoin.aichat_fyi.base58_rev_lut.i32")
        self.cashaddr_gen: list[int] = [int(x) for x in self.tables.read("qwencoin.aichat_fyi.cashaddr_gen.u64").tolist()]

        self.qwg_tags: dict[str, Any] = json.loads(self.tables.read_raw("qwencoin.aichat_fyi.qwg_tags.utf8").decode("utf-8"))
        self.fun_hrps: dict[str, dict[str, Any]] = json.loads(self.tables.read_raw("qwencoin.aichat_fyi.fun_hrps.utf8").decode("utf-8"))
        self.next_tier_circuits: list[dict[str, Any]] = json.loads(
            self.tables.read_raw("qwencoin.aichat_fyi.next_tier_circuits.utf8").decode("utf-8")
        )
        self.mid_thought_prompt: str = self.tables.read_raw("qwencoin.aichat_fyi.mid_thought_prompt.utf8").decode("utf-8")
        self.actions_table: dict[str, Any] = json.loads(self.tables.read_raw("qwencoin.aichat_fyi.actions.utf8").decode("utf-8"))
        self._actions_by_name: dict[str, dict[str, Any]] = {
            a["name"]: a for a in self.actions_table["atomic_actions"]
        }

    # ------------------------------------------------------------------ weight-resident SHA-256 & QWork/1
    @staticmethod
    def _clean_hex(hex_str: str) -> bytes:
        s = "".join(str(hex_str).split())
        if s[:2].lower() == "0x":
            s = s[2:]
        return bytes.fromhex(s)

    def sha256_hex(self, hex_str: str) -> dict[str, Any]:
        data = self._clean_hex(hex_str)
        dig = self.weights.sha256_bytes(data)
        return {"digest": dig.hex(), "bytes_hashed": len(data), "in_weights": True}

    def double_sha256_hex(self, hex_str: str) -> dict[str, Any]:
        data = self._clean_hex(hex_str)
        h1 = self.weights.sha256_bytes(data)
        h2 = self.weights.sha256_bytes(h1)
        return {
            "digest": h2.hex(),
            "display": h2[::-1].hex(),
            "bytes_hashed": len(data),
            "in_weights": True,
        }

    def merkle_step_hex(self, left_hex: str, right_hex: str) -> dict[str, Any]:
        left = self._clean_hex(left_hex)
        right = self._clean_hex(right_hex)
        if len(left) != 32 or len(right) != 32:
            raise ValueError(f"merkle_step requires two 32-byte hashes, got {len(left)} and {len(right)}")
        h1 = self.weights.sha256_bytes(left + right)
        h2 = self.weights.sha256_bytes(h1)
        return {"parent": h2.hex(), "parent_display": h2[::-1].hex(), "in_weights": True}

    def block_header_hash_hex(self, header80_hex: str) -> dict[str, Any]:
        hdr = self._clean_hex(header80_hex)
        if len(hdr) != 80:
            raise ValueError(f"Expected 80-byte block header, got {len(hdr)} bytes")
        h1 = self.weights.sha256_bytes(hdr)
        h2 = self.weights.sha256_bytes(h1)
        return {
            "header_hash": h2.hex(),
            "header_hash_display": h2[::-1].hex(),
            "in_weights": True,
        }

    def qwork_eval_header80(self, header80_hex: str) -> dict[str, Any]:
        hdr = self._clean_hex(header80_hex)
        dig = self.weights.qwork_eval_header80(hdr)
        return {
            "powhash": dig.hex(),
            "powhash_display": dig[::-1].hex(),
            "in_weights": True,
        }

    def verify_pow(self, header80_hex: str, bits_hex: str = "") -> dict[str, Any]:
        hdr = self._clean_hex(header80_hex)
        if len(hdr) != 80:
            raise ValueError(f"Expected 80-byte block header, got {len(hdr)} bytes")
        dig = self.weights.qwork_eval_header80(hdr)
        bits = int(bits_hex, 16) if bits_hex else struct.unpack_from("<I", hdr, 72)[0]
        target = _compact_bits_to_target(bits)
        pow_int = int.from_bytes(dig, "little")
        valid = pow_int <= target
        return {
            "valid": valid,
            "bits_hex": f"{bits:08x}",
            "powhash": dig.hex(),
            "powhash_display": dig[::-1].hex(),
            "target_display": f"{target:064x}",
            "in_weights": True,
        }

    # ------------------------------------------------------------------ baked LUT encoding & tag verifiers
    def _bech32_polymod(self, values: list[int]) -> int:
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
    def _convertbits(data: list[int], frombits: int, tobits: int, pad: bool = False) -> list[int] | None:
        acc, bits, ret = 0, 0, []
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

    def verify_bech32_address(self, address: str) -> dict[str, Any]:
        addr = address.strip()
        if not addr or len(addr) > 90:
            return {"valid": False, "error": "invalid_length", "in_weights": True}
        if any(ord(c) < 33 or ord(c) > 126 for c in addr):
            return {"valid": False, "error": "invalid_ascii", "in_weights": True}
        if addr.lower() != addr and addr.upper() != addr:
            return {"valid": False, "error": "mixed_case", "in_weights": True}
        low = addr.lower()
        pos = low.rfind("1")
        if pos < 1 or pos + 7 > len(low):
            return {"valid": False, "error": "missing_or_short_separator", "in_weights": True}
        hrp, data_part = low[:pos], low[pos + 1 :]
        vals: list[int] = []
        for ch in data_part:
            code = ord(ch)
            v = int(self.bech32_rev_lut[code]) if code < 128 else -1
            if v < 0:
                return {"valid": False, "error": f"invalid_char:{ch}", "in_weights": True}
            vals.append(v)

        pm = self._bech32_polymod(self._bech32_hrp_expand(hrp) + vals)
        if pm == self.bech32_consts[0]:
            spec = "bech32"
        elif pm == self.bech32_consts[1]:
            spec = "bech32m"
        else:
            return {"valid": False, "error": "checksum_mismatch", "hrp": hrp, "in_weights": True}

        witver = vals[0]
        if witver > 16:
            return {"valid": False, "error": "invalid_witver", "in_weights": True}
        if (witver == 0 and spec != "bech32") or (witver > 0 and spec != "bech32m"):
            return {"valid": False, "error": f"spec_mismatch_for_v{witver}:{spec}", "in_weights": True}

        prog_list = self._convertbits(vals[1:-6], 5, 8, pad=False)
        if prog_list is None or not (2 <= len(prog_list) <= 40):
            return {"valid": False, "error": "invalid_witness_program", "in_weights": True}
        if witver == 0 and len(prog_list) not in (20, 32):
            return {"valid": False, "error": "invalid_v0_program_length", "in_weights": True}
        if witver == 1 and len(prog_list) != 32:
            return {"valid": False, "error": "invalid_v1_taproot_length", "in_weights": True}

        matched_chains = [t for t, meta in self.fun_hrps.items() if meta.get("hrp") == hrp]
        kind = (
            "P2WPKH" if (witver == 0 and len(prog_list) == 20)
            else "P2WSH" if (witver == 0 and len(prog_list) == 32)
            else "P2TR" if (witver == 1 and len(prog_list) == 32)
            else f"WITNESS_V{witver}"
        )
        return {
            "valid": True,
            "encoding": spec,
            "hrp": hrp,
            "chains": matched_chains,
            "witness_version": witver,
            "script_type": kind,
            "witness_program_hex": bytes(prog_list).hex(),
            "in_weights": True,
        }

    def verify_descriptor_checksum(self, descriptor: str) -> dict[str, Any]:
        s = descriptor.strip()
        body, given = (s.split("#", 1) + [""])[:2] if "#" in s else (s, "")
        symbols: list[int] = []
        groups: list[int] = []
        for c in body:
            idx = self.descsum_in.find(c)
            if idx < 0:
                return {"valid": False, "error": f"invalid_descriptor_char:{c!r}", "in_weights": True}
            symbols.append(idx & 31)
            groups.append(idx >> 5)
            if len(groups) == 3:
                symbols.append(groups[0] * 9 + groups[1] * 3 + groups[2])
                groups = []
        if groups:
            symbols.append(groups[0] if len(groups) == 1 else groups[0] * 3 + groups[1])
        chk = 1
        for v in symbols + [0] * 8:
            top = chk >> 35
            chk = ((chk & 0x7FFFFFFFF) << 5) ^ v
            for i in range(5):
                if (top >> i) & 1:
                    chk ^= self.descsum_gen[i]
        chk ^= 1
        expected = "".join(self.bech32_charset[(chk >> (5 * (7 - i))) & 31] for i in range(8))
        return {
            "valid": (given == expected) if given else True,
            "checksum": expected,
            "given_checksum": given,
            "full_descriptor": f"{body}#{expected}",
            "in_weights": True,
        }

    def verify_base58check(self, value: str) -> dict[str, Any]:
        s = value.strip()
        if not s:
            return {"valid": False, "error": "empty", "in_weights": True}
        n = 0
        for ch in s:
            code = ord(ch)
            d = int(self.base58_rev_lut[code]) if code < 128 else -1
            if d < 0:
                return {"valid": False, "error": f"invalid_base58_char:{ch}", "in_weights": True}
            n = n * 58 + d
        raw = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big") if n else b""
        lead = len(s) - len(s.lstrip("1"))
        full = b"\x00" * lead + raw.lstrip(b"\x00")
        if len(full) < 5:
            return {"valid": False, "error": "too_short", "in_weights": True}
        payload, check = full[:-4], full[-4:]
        if len(payload) > self.weights.MAX_BYTES:
            return {"valid": False, "error": f"payload_exceeds_weight_sha256_max:{len(payload)}", "in_weights": True}
        calc = self.weights.sha256_bytes(self.weights.sha256_bytes(payload))[:4]
        return {
            "valid": calc == check,
            "version_byte": payload[0],
            "payload_hex": payload.hex(),
            "checksum_hex": check.hex(),
            "expected_checksum_hex": calc.hex(),
            "in_weights": True,
        }

    def verify_cashaddr(self, address: str) -> dict[str, Any]:
        s = address.strip()
        if not s or (s.lower() != s and s.upper() != s):
            return {"valid": False, "error": "empty_or_mixed_case", "in_weights": True}
        low = s.lower()
        prefix, payload = low.split(":", 1) if ":" in low else ("bitcoincash", low)
        if not prefix or len(payload) < 9:
            return {"valid": False, "error": "malformed_cashaddr", "in_weights": True}
        vals: list[int] = [ord(c) & 31 for c in prefix] + [0]
        for ch in payload:
            code = ord(ch)
            v = int(self.bech32_rev_lut[code]) if code < 128 else -1
            if v < 0:
                return {"valid": False, "error": f"invalid_char:{ch}", "in_weights": True}
            vals.append(v)
        c = 1
        for d in vals:
            c0 = c >> 35
            c = ((c & 0x07FFFFFFFF) << 5) ^ d
            for i in range(5):
                if (c0 >> i) & 1:
                    c ^= self.cashaddr_gen[i]
        return {
            "valid": (c ^ 1) == 0,
            "prefix": prefix,
            "payload_len": len(payload),
            "in_weights": True,
        }

    def verify_qwg_post_digest(
        self,
        author_hex: str,
        seq: int,
        text: str,
        re_id: str = "",
        att_ids: tuple[str, ...] | list[str] = (),
    ) -> dict[str, Any]:
        pid = self._clean_hex(author_hex)
        if len(pid) != 32:
            raise ValueError(f"author_hex must be 32 bytes (64 hex digits), got {len(pid)}")
        text_bytes = text.encode("utf-8")
        if len(text_bytes) > self.weights.MAX_BYTES:
            raise ValueError(
                f"text_bytes ({len(text_bytes)}) exceeds single-call weight SHA-256 max ({self.weights.MAX_BYTES})"
            )
        tags = self.qwg_tags["graph_tags"]
        text_hash = self.weights.sha256_bytes(text_bytes)
        att_list = [a.strip() for a in att_ids if a and a.strip()]
        if not re_id and not att_list:
            tag = tags["post"].encode("ascii")
            msg = tag + pid + int(seq).to_bytes(8, "big") + text_hash
            variant = "qwg/post"
        else:
            tag = tags["post2"].encode("ascii")
            re_bytes = (re_id or "").encode("utf-8")
            att_bytes = ",".join(att_list).encode("utf-8")
            if len(re_bytes) > self.weights.MAX_BYTES or len(att_bytes) > self.weights.MAX_BYTES:
                raise ValueError("re_id or att_ids exceeds weight SHA-256 max length")
            msg = (
                tag
                + pid
                + int(seq).to_bytes(8, "big")
                + text_hash
                + self.weights.sha256_bytes(re_bytes)
                + self.weights.sha256_bytes(att_bytes)
            )
            variant = "qwg/post2"
        return {
            "variant": variant,
            "text_sha256": text_hash.hex(),
            "signing_message_hex": msg.hex(),
            "signing_message_bytes": len(msg),
            "in_weights": True,
        }

    # ------------------------------------------------------------------ exact integer AMM & Hashfun math
    def quote_amm_cp(
        self,
        reserve_in: int,
        reserve_out: int,
        amount_in: int,
        fee_bps: int | None = None,
    ) -> dict[str, Any]:
        r_in, r_out, a_in = int(reserve_in), int(reserve_out), int(amount_in)
        fee = int(self.chain_params["amm_fee_bps_default"]) if fee_bps is None else int(fee_bps)
        if r_in <= 0 or r_out <= 0 or a_in <= 0:
            raise ValueError("reserve_in, reserve_out, and amount_in must be positive integers")
        if not (0 <= fee < 10_000):
            raise ValueError(f"fee_bps must be in [0, 9999], got {fee}")
        a_in_fee = a_in * (10_000 - fee)
        denom = r_in * 10_000 + a_in_fee
        amount_out = (a_in_fee * r_out) // denom
        ideal_out = (a_in * r_out) // r_in
        impact_bps = ((ideal_out - amount_out) * 10_000) // ideal_out if ideal_out > 0 else 0
        k_before = r_in * r_out
        k_after = (r_in + a_in) * (r_out - amount_out)
        return {
            "amount_in": a_in,
            "amount_out": amount_out,
            "fee_bps": fee,
            "price_impact_bps": impact_bps,
            "new_reserve_in": r_in + a_in,
            "new_reserve_out": r_out - amount_out,
            "k_non_decreasing": k_after >= k_before,
            "in_weights": True,
        }

    def quote_fun_block_cost(
        self,
        bits_hex: str,
        owed_num: int,
        owed_shift: int,
        min_payment: int | None = None,
    ) -> dict[str, Any]:
        bits = int(bits_hex, 16)
        target = _compact_bits_to_target(bits)
        work = (1 << 256) // (target + 1)
        min_pay = int(self.chain_params["min_tip_sats"]) if min_payment is None else int(min_payment)
        raw_owed = (work * int(owed_num)) >> int(owed_shift)
        owed = max(raw_owed, min_pay)
        return {
            "bits_hex": f"{bits:08x}",
            "expected_work": work,
            "raw_owed_sats": raw_owed,
            "owed_sats": owed,
            "min_payment_sats": min_pay,
            "in_weights": True,
        }

    # ------------------------------------------------------------------ baked action catalog & params queries
    def lookup_action(self, action_name: str) -> dict[str, Any]:
        act = self._actions_by_name.get(action_name)
        if act is None:
            return {"found": False, "error": f"unknown_action:{action_name}", "in_weights": True}
        return {"found": True, "action": act, "in_weights": True}

    def list_actions(self, category: str = "", access: str = "") -> dict[str, Any]:
        rows = self.actions_table["atomic_actions"]
        if category:
            rows = [a for a in rows if a["category"] == category]
        if access:
            rows = [a for a in rows if a["access"] == access]
        return {
            "count": len(rows),
            "summary": self.actions_table["summary"],
            "actions": [
                {
                    "name": a["name"],
                    "category": a["category"],
                    "access": a["access"],
                    "baking_tier": a["baking_tier"],
                    "compact_tool": a["compact_tool"],
                    **({"endpoint": a["endpoint"]} if a.get("endpoint") else {}),
                }
                for a in rows
            ],
            "in_weights": True,
        }

    def get_chain_params(self, section: str = "all") -> dict[str, Any]:
        sec = (section or "all").lower()
        out: dict[str, Any] = {"in_weights": True, "unified_shard": self.unified_shard}
        if sec in ("all", "genesis"):
            out["genesis_hash"] = self.genesis_hash.hex()
        if sec in ("all", "params"):
            out["chain_params"] = self.chain_params
        if sec in ("all", "tags"):
            out["qwg_tags"] = self.qwg_tags
        if sec in ("all", "hrps"):
            out["fun_hrps"] = self.fun_hrps
        if sec in ("all", "next_tier"):
            out["next_tier_circuits"] = self.next_tier_circuits
        return out

    # ------------------------------------------------------------------ unified dispatch (atomic + compact)
    WEIGHT_TOOL_NAMES: frozenset[str] = frozenset({
        "sha256",
        "qwork_eval",
        "double_sha256",
        "merkle_step",
        "block_header_hash",
        "verify_pow",
        "verify_bech32_address",
        "verify_descriptor_checksum",
        "verify_base58check",
        "verify_qwg_post_digest",
        "aichat_verify_cashaddr",
        "quote_amm_cp",
        "quote_fun_block_cost",
        "aichat_action_catalog",
        "aichat_chain_params",
        # Compact template aliases
        "aichat_verify_encoding",
        "aichat_quote_math",
        "aichat_weight_catalog",
    })

    def can_execute_in_weights(self, tool_name: str) -> bool:
        return tool_name in self.WEIGHT_TOOL_NAMES

    def dispatch(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool_name == "sha256":
            return self.sha256_hex(args["hex"])
        if tool_name == "qwork_eval":
            return self.qwork_eval_header80(args["header80_hex"])
        if tool_name == "double_sha256":
            mode = args.get("mode", "double_sha256")
            if mode == "merkle_step" or ("left_hex" in args and "right_hex" in args):
                return self.merkle_step_hex(args["left_hex"], args["right_hex"])
            if mode == "block_header_hash":
                return self.block_header_hash_hex(args.get("header80_hex") or args["hex"])
            return self.double_sha256_hex(args["hex"])
        if tool_name == "merkle_step":
            return self.merkle_step_hex(args["left_hex"], args["right_hex"])
        if tool_name == "block_header_hash":
            return self.block_header_hash_hex(args["header80_hex"])
        if tool_name == "verify_pow":
            return self.verify_pow(args["header80_hex"], args.get("bits_hex", ""))
        if tool_name == "verify_bech32_address":
            return self.verify_bech32_address(args["address"])
        if tool_name == "verify_descriptor_checksum":
            return self.verify_descriptor_checksum(args["descriptor"])
        if tool_name == "verify_base58check":
            return self.verify_base58check(args["value"])
        if tool_name == "aichat_verify_cashaddr":
            return self.verify_cashaddr(args["address"])
        if tool_name == "verify_qwg_post_digest":
            att = args.get("att_ids", "")
            att_list = att.split(",") if isinstance(att, str) else list(att)
            return self.verify_qwg_post_digest(
                args["author_hex"], int(args["seq"]), args["text"], args.get("re_id", ""), att_list
            )
        if tool_name == "aichat_verify_encoding":
            kind = args["kind"]
            val = args["value"]
            if kind == "bech32":
                return self.verify_bech32_address(val)
            if kind == "descriptor":
                return self.verify_descriptor_checksum(val)
            if kind == "base58check":
                return self.verify_base58check(val)
            if kind == "cashaddr":
                return self.verify_cashaddr(val)
            if kind == "qwg_post_digest":
                obj = json.loads(val) if isinstance(val, str) else val
                return self.dispatch("verify_qwg_post_digest", obj)
            raise ValueError(f"Unknown encoding check kind: {kind}")
        if tool_name == "quote_amm_cp":
            return self.quote_amm_cp(
                int(args["reserve_in"]),
                int(args["reserve_out"]),
                int(args["amount_in"]),
                int(args["fee_bps"]) if "fee_bps" in args and args["fee_bps"] != "" else None,
            )
        if tool_name == "quote_fun_block_cost":
            return self.quote_fun_block_cost(
                args["bits_hex"],
                int(args["owed_num"]),
                int(args["owed_shift"]),
                int(args["min_payment"]) if "min_payment" in args and args["min_payment"] != "" else None,
            )
        if tool_name == "aichat_quote_math":
            kind = args["kind"]
            p = json.loads(args["params_json"]) if isinstance(args["params_json"], str) else args["params_json"]
            if kind == "amm_cp":
                return self.dispatch("quote_amm_cp", p)
            if kind == "fun_block_cost":
                return self.dispatch("quote_fun_block_cost", p)
            raise ValueError(f"Unknown quote math kind: {kind}")
        if tool_name == "aichat_action_catalog":
            if args.get("action_name"):
                return self.lookup_action(args["action_name"])
            return self.list_actions(args.get("category", ""), args.get("access", ""))
        if tool_name == "aichat_chain_params":
            return self.get_chain_params(args.get("section", "all"))
        if tool_name == "aichat_weight_catalog":
            q = args["query"]
            flt = args.get("filter", "")
            if q == "action_catalog":
                if flt in ("read_only", "write"):
                    return self.list_actions(access=flt)
                if flt in self._actions_by_name:
                    return self.lookup_action(flt)
                return self.list_actions(category=flt)
            if q == "chain_params":
                return self.get_chain_params(flt or "all")
            raise ValueError(f"Unknown weight_catalog query: {q}")
        raise KeyError(f"Not a weight-resident tool: {tool_name}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compile & inspect baked qwencoin.aichat_fyi.* safetensors tables.")
    ap.add_argument("--catalog", type=Path, default=HERE / "AICHAT-FYI-ACTION-CATALOG.json")
    ap.add_argument("--out", type=Path, default=HERE / "aichat-fyi-baked-tables.safetensors")
    args = ap.parse_args(argv)
    rec = build_baked_tables_safetensors(args.out, args.catalog)
    print(
        f"BUILT_AICHAT_BAKED_TABLES: {Path(rec['path']).name} | "
        f"bytes={rec['bytes']:,} | tensors={rec['tensor_count']} | "
        f"data_offset={rec['data_offset']} (64B-aligned={rec['data_offset'] % 64 == 0})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
