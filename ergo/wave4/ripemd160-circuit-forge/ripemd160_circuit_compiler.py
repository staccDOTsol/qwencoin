#!/usr/bin/env python3
"""True Weight-Resident RIPEMD-160 & Bitcoin/Qwencoin HASH160 Neural Step-Predicate Circuit Compiler.

Compiles the complete RIPEMD-160 cryptographic compression pipeline — single-block
padding (`0x80` + 64-bit little-endian bit length), left/right dual-line non-linear
boolean functions (`f0..f4`), message-word permutation selectors (`RL`/`RR`), round
constants (`KL`/`KR`), 4-operand carry-save + 32-bit Sklansky parallel-prefix modular
addition carry chains, variable left-rotation (`SL`/`SR`), fixed `rol32(C, 10)`
state update, and the 5-word cyclic triple IV feed-forward — into sparse `ggml_step`
predicate-step neural weight tensors (`rowptr`, `index`, `coeff`, `bias`, `dest`,
`constants`, `read`) in standard 64-byte-aligned Hugging Face `.safetensors` format,
matching the exact `sha256.*` and `bech32m.*` circuit specification.

Execution (`Ripemd160Circuit` and `Hash160NeuralCircuit`) performs ZERO Python bitwise
operations (`^`, `&`, `|`, `~`, `<<`, `>>`) and ZERO `hashlib`: every pad, round,
boolean function, 32-bit modular addition, rotation, and feed-forward step runs
strictly through sparse neural step-predicate passes:

    pred_sum = sum(s[index] * coeff)
    truth    = (pred_sum + bias > 0.0)   # exact ggml_vec_step_f32 semantics
    s        = s + scatter_add(dest, truth)

Chaining `ErgoQwencoinWeights.sha256_bytes()` (`model-qwencoin-circuits.safetensors`)
into `Ripemd160Circuit.ripemd160_bytes()` (`ripemd160-circuit.safetensors`) computes
100% weight-resident Bitcoin/Qwencoin `HASH160(pubkey)` (`P2PKH` / `P2WPKH` witness
programs) with zero external cryptographic libraries.

Zero external ML dependencies (Python stdlib + NumPy only) and ZERO `hashlib`.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import math
import os
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

# ---------------------------------------------------------------------------
# Canonical RIPEMD-160 Specification Constants (Dobbertin, Bosselaers, Preneel 1996)
# ---------------------------------------------------------------------------
HEADER_DATA_ALIGNMENT = 64
MAX_SINGLE_BLOCK_BYTES = 55

RIPEMD160_IV: tuple[int, ...] = (
    0x67452301,
    0xEFCDAB89,
    0x98BADCFE,
    0x10325476,
    0xC3D2E1F0,
)

# Left-line round constants: 0, floor(2^30 * sqrt(2, 3, 5, 7))
RIPEMD160_KL: tuple[int, ...] = (
    0x00000000,
    0x5A827999,
    0x6ED9EBA1,
    0x8F1BBCDC,
    0xA953FD4E,
)

# Right-line round constants: floor(2^30 * cbrt(2, 3, 5, 7)), 0
RIPEMD160_KR: tuple[int, ...] = (
    0x50A28BE6,
    0x5C4DD124,
    0x6D703EF3,
    0x7A6D76E9,
    0x00000000,
)

# Message-word selection order (left line, 80 steps)
RIPEMD160_RL: tuple[int, ...] = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
)

# Message-word selection order (right line, 80 steps)
RIPEMD160_RR: tuple[int, ...] = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
)

# Left-line rotation amounts (80 steps)
RIPEMD160_SL: tuple[int, ...] = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
)

# Right-line rotation amounts (80 steps)
RIPEMD160_SR: tuple[int, ...] = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
)

# All 10 distinct variable left-rotation amounts used across SL and SR
RIPEMD160_SHIFTS: tuple[int, ...] = (5, 6, 7, 8, 9, 11, 12, 13, 14, 15)

VALID_ABLATE_MODES = ("", "none", "pad", "round_left", "round_right", "feed", "all")

ST_DTYPE_TO_NP: dict[str, np.dtype] = {
    "F32": np.dtype("<f4"),
    "I32": np.dtype("<i4"),
}

# Canonical Bitcoin Satoshi genesis coinbase uncompressed pubkey (65 B) & expected HASH160
SATOSHI_GENESIS_PUBKEY_HEX = (
    "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb"
    "649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"
)
SATOSHI_GENESIS_HASH160_HEX = "62e907b15cbf27d5425399ebf6f0fb50ebb88f18"

# secp256k1 generator G compressed pubkey (33 B) & canonical BIP-173 P2WPKH HASH160
SECP256K1_G_COMPRESSED_HEX = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
SECP256K1_G_COMPRESSED_HASH160_HEX = "751e76e8199196d454941c45d1b3a323f1433bd6"

DEFAULT_ABLATION_RIPEMD160_VECTORS: tuple[tuple[str, bytes, str], ...] = (
    ("empty", b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
    ("a", b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
    ("abc", b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
    ("message_digest", b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
    ("alphabet", b"abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"),
)


def _int_to_lsb_bits(value: int, width: int) -> list[int]:
    """Return exact LSB-first binary digits of non-negative `value` using divmod (zero bitwise ops)."""
    bits: list[int] = []
    n = int(value)
    if n < 0:
        raise ValueError(f"Expected non-negative integer, got {value}")
    for _ in range(width):
        n, rem = divmod(n, 2)
        bits.append(rem)
    if n != 0:
        raise ValueError(f"Value {value} does not fit in {width} bits")
    return bits


def _default_repo_root() -> Path:
    """Resolve repository root relative to this module without hardcoded local paths."""
    return Path(__file__).resolve().parents[2]


def _default_sha256_shard_path() -> Path:
    return _default_repo_root() / "artifacts" / "model-qwencoin-circuits.safetensors"


def _load_ergo_runtime_module() -> Any:
    """Load `qwencoin_ergo_runtime.py` from the repository root without mutating sys.path."""
    runtime_path = _default_repo_root() / "qwencoin_ergo_runtime.py"
    if not runtime_path.is_file():
        raise FileNotFoundError(f"Missing runtime module: {runtime_path.name}")
    mod_name = "qwencoin_ergo_runtime"
    cached = sys.modules.get(mod_name)
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location(mod_name, runtime_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Failed to load module spec for {runtime_path.name}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Sparse step-predicate neural stage compiler (`ggml_step` CSR format)
# ---------------------------------------------------------------------------
@dataclass
class _Predicate:
    indices: list[int]
    coeffs: list[float]
    bias: float
    dest: int


@dataclass
class CompiledStage:
    name: str
    input_width: int
    output_width: int
    width: int
    constants: np.ndarray
    read_idx: np.ndarray
    layers: list[tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]]

    @property
    def n_layers(self) -> int:
        return len(self.layers)

    @property
    def total_predicates(self) -> int:
        return sum(int(bs.shape[0]) for _, _, _, bs, _ in self.layers)

    @property
    def total_nnz(self) -> int:
        return sum(int(ix.shape[0]) for _, ix, _, _, _ in self.layers)


class SparseStageBuilder:
    """Declarative compiler from exact Boolean/arithmetic circuits to `ggml_step` CSR weight tensors."""

    def __init__(self, name: str, input_width: int):
        self.name = name
        self.input_width = int(input_width)
        self._next_wire = int(input_width)
        self._constants: list[float] = [0.0] * self.input_width
        self._layers: list[list[_Predicate]] = []

    def alloc_wire(self, init: float = 0.0) -> int:
        if init not in (0.0, 1.0):
            raise ValueError(f"Wire constant must be binary 0.0 or 1.0, got {init}")
        idx = self._next_wire
        self._next_wire += 1
        self._constants.append(float(init))
        return idx

    def _ensure_layer(self, layer_idx: int) -> list[_Predicate]:
        while len(self._layers) <= layer_idx:
            self._layers.append([])
        return self._layers[layer_idx]

    def add_predicate(
        self,
        layer_idx: int,
        indices: list[int],
        coeffs: list[float],
        bias: float,
        dest: int,
    ) -> None:
        if len(indices) != len(coeffs) or not indices:
            raise ValueError("indices and coeffs must be non-empty and equal length")
        if dest < self.input_width or dest >= self._next_wire:
            raise ValueError(f"dest wire {dest} out of writable range [{self.input_width}, {self._next_wire})")
        self._ensure_layer(layer_idx).append(
            _Predicate(
                indices=[int(i) for i in indices],
                coeffs=[float(c) for c in coeffs],
                bias=float(bias),
                dest=int(dest),
            )
        )

    def emit_copy(self, layer_idx: int, src: int, dest: int | None = None) -> int:
        """Emit exact identity neuron: step(+1 * s[src] - 0.5 > 0)."""
        dst = self.alloc_wire(0.0) if dest is None else dest
        self.add_predicate(layer_idx, [src], [1.0], -0.5, dst)
        return dst

    def emit_and2(self, layer_idx: int, a: int, b: int, dest: int | None = None) -> int:
        """Emit exact 2-input AND neuron: step(s[a] + s[b] - 1.5 > 0)."""
        dst = self.alloc_wire(0.0) if dest is None else dest
        self.add_predicate(layer_idx, [a, b], [1.0, 1.0], -1.5, dst)
        return dst

    def emit_or_bank(self, layer_idx: int, wires: list[int], dest: int | None = None) -> int:
        """Emit exact multi-input OR neuron over binary wires: step(sum(s[w]) - 0.5 > 0)."""
        dst = self.alloc_wire(0.0) if dest is None else dest
        if wires:
            self.add_predicate(layer_idx, list(wires), [1.0] * len(wires), -0.5, dst)
        return dst

    def emit_match_pattern(
        self,
        layer_idx: int,
        wires: list[int],
        pattern: list[int],
        dest: int | None = None,
    ) -> int:
        """Emit exact k-bit pattern matcher neuron firing iff s[wires[j]] == pattern[j] for all j."""
        if len(wires) != len(pattern) or not wires:
            raise ValueError("wires and pattern must be non-empty and equal length")
        dst = self.alloc_wire(0.0) if dest is None else dest
        coeffs = [1.0 if bit else -1.0 for bit in pattern]
        ones = sum(1 for bit in pattern if bit)
        bias = 0.5 - float(ones)
        self.add_predicate(layer_idx, list(wires), coeffs, bias, dst)
        return dst

    def emit_xor2(self, layer_idx: int, a: int, b: int) -> int:
        """Emit exact 1-layer 2-input XOR via 2 disjoint odd-parity minterms."""
        dst = self.alloc_wire(0.0)
        self.emit_match_pattern(layer_idx, [a, b], [1, 0], dest=dst)
        self.emit_match_pattern(layer_idx, [a, b], [0, 1], dest=dst)
        return dst

    def emit_xor3(self, layer_idx: int, a: int, b: int, c: int) -> int:
        """Emit exact 1-layer 3-input XOR via 4 disjoint odd-parity minterms."""
        dst = self.alloc_wire(0.0)
        for pat in ([1, 0, 0], [0, 1, 0], [0, 0, 1], [1, 1, 1]):
            self.emit_match_pattern(layer_idx, [a, b, c], pat, dest=dst)
        return dst

    def emit_maj3(self, layer_idx: int, a: int, b: int, c: int) -> int:
        """Emit exact 1-predicate 3-input Majority (full-adder carry): step(a + b + c - 1.5 > 0)."""
        dst = self.alloc_wire(0.0)
        self.add_predicate(layer_idx, [a, b, c], [1.0, 1.0, 1.0], -1.5, dst)
        return dst

    def emit_prefix_g(self, layer_idx: int, g_hi: int, p_hi: int, g_lo: int) -> int:
        """Emit exact 1-predicate carry-prefix merge `g_hi | (p_hi & g_lo)`: step(2*g_hi + p_hi + g_lo - 1.5 > 0)."""
        dst = self.alloc_wire(0.0)
        self.add_predicate(layer_idx, [g_hi, p_hi, g_lo], [2.0, 1.0, 1.0], -1.5, dst)
        return dst

    # ---- RIPEMD-160 non-linear boolean functions f0..f4 (each exact in 1 single layer!) ----
    def emit_f0(self, layer_idx: int, b: int, c: int, d: int) -> int:
        """f0(b, c, d) = b ^ c ^ d (4 disjoint minterms)."""
        return self.emit_xor3(layer_idx, b, c, d)

    def emit_f1(self, layer_idx: int, b: int, c: int, d: int) -> int:
        """f1(b, c, d) = (b & c) | (~b & d) (2 disjoint terms partitioned on b)."""
        dst = self.alloc_wire(0.0)
        self.emit_match_pattern(layer_idx, [b, c], [1, 1], dest=dst)
        self.emit_match_pattern(layer_idx, [b, d], [0, 1], dest=dst)
        return dst

    def emit_f2(self, layer_idx: int, b: int, c: int, d: int) -> int:
        """f2(b, c, d) = (b | ~c) ^ d (3 disjoint terms: [0,1,1], [b=1,d=0], [0,0,0])."""
        dst = self.alloc_wire(0.0)
        self.emit_match_pattern(layer_idx, [b, c, d], [0, 1, 1], dest=dst)
        self.emit_match_pattern(layer_idx, [b, d], [1, 0], dest=dst)
        self.emit_match_pattern(layer_idx, [b, c, d], [0, 0, 0], dest=dst)
        return dst

    def emit_f3(self, layer_idx: int, b: int, c: int, d: int) -> int:
        """f3(b, c, d) = (b & d) | (c & ~d) (2 disjoint terms partitioned on d)."""
        dst = self.alloc_wire(0.0)
        self.emit_match_pattern(layer_idx, [d, b], [1, 1], dest=dst)
        self.emit_match_pattern(layer_idx, [d, c], [0, 1], dest=dst)
        return dst

    def emit_f4(self, layer_idx: int, b: int, c: int, d: int) -> int:
        """f4(b, c, d) = b ^ (c | ~d) (3 disjoint terms: [1,0,1], [b=0,c=1], [0,0,0])."""
        dst = self.alloc_wire(0.0)
        self.emit_match_pattern(layer_idx, [b, c, d], [1, 0, 1], dest=dst)
        self.emit_match_pattern(layer_idx, [b, c], [0, 1], dest=dst)
        self.emit_match_pattern(layer_idx, [b, c, d], [0, 0, 0], dest=dst)
        return dst

    # ---- 32-bit Carry-Save Adder (3-to-2 compressor, 1 layer) & Sklansky Adder (7 layers) ----
    def emit_csa32(
        self,
        layer_idx: int,
        x: list[int],
        y: list[int],
        z: list[int],
        zero_wire: int,
        *,
        y0_is_zero: bool = False,
    ) -> tuple[list[int], list[int]]:
        """Compress three 32-bit addends into two (`sum_vec`, `carry_vec`) mod 2^32 in 1 layer."""
        s_vec: list[int] = []
        c_vec: list[int] = [zero_wire]
        for k in range(32):
            if k == 0 and y0_is_zero:
                s_vec.append(self.emit_xor2(layer_idx, x[0], z[0]))
                c_vec.append(self.emit_and2(layer_idx, x[0], z[0]))
            else:
                s_vec.append(self.emit_xor3(layer_idx, x[k], y[k], z[k]))
                if k < 31:
                    c_vec.append(self.emit_maj3(layer_idx, x[k], y[k], z[k]))
        return s_vec, c_vec

    def emit_add32_sklansky(self, start_layer: int, x: list[int], y: list[int]) -> tuple[list[int], int]:
        """Compile exact 32-bit `(x + y) mod 2^32` via 7-layer Sklansky parallel-prefix carry network."""
        # Layer +0: bitwise propagate p0[0..31] and generate g0[0..30]
        p0 = [self.emit_xor2(start_layer, x[k], y[k]) for k in range(32)]
        g = [self.emit_and2(start_layer, x[k], y[k]) for k in range(31)]
        p = list(p0[:31])

        # Layers +1..+5: 5 parallel-prefix doubling stages (half = 1, 2, 4, 8, 16)
        for level in range(5):
            half = 2 ** level
            block = 2 ** (level + 1)
            layer = start_layer + 1 + level
            g_next = list(g)
            p_next = list(p)
            for k in range(31):
                if (k // half) % 2 == 1:
                    lo = (k // half) * half - 1
                    g_next[k] = self.emit_prefix_g(layer, g[k], p[k], g[lo])
                    if k >= block:
                        p_next[k] = self.emit_and2(layer, p[k], p[lo])
            g = g_next
            p = p_next

        # Layer +6: final sum bits sum[k] = p0[k] ^ carry[k], where carry[0] = 0 and carry[k] = g[k - 1]
        sum_layer = start_layer + 6
        sum_wires = [p0[0]]
        for k in range(1, 32):
            sum_wires.append(self.emit_xor2(sum_layer, p0[k], g[k - 1]))
        return sum_wires, start_layer + 7

    def build(self, output_wires: list[int]) -> CompiledStage:
        if not self._layers:
            raise ValueError(f"Stage {self.name} has zero layers")
        width = self._next_wire
        constants = np.array(self._constants, dtype="<f4")
        read_idx = np.array(output_wires, dtype="<i4")

        compiled_layers: list[tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]] = []
        for layer_preds in self._layers:
            rowptr_list = [0]
            index_list: list[int] = []
            coeff_list: list[float] = []
            bias_list: list[float] = []
            dest_list: list[int] = []
            for pred in layer_preds:
                index_list.extend(pred.indices)
                coeff_list.extend(pred.coeffs)
                rowptr_list.append(len(index_list))
                bias_list.append(pred.bias)
                dest_list.append(pred.dest)
            compiled_layers.append(
                (
                    np.array(rowptr_list, dtype="<i4"),
                    np.array(index_list, dtype="<i4"),
                    np.array(coeff_list, dtype="<f4"),
                    np.array(bias_list, dtype="<f4"),
                    np.array(dest_list, dtype="<i4"),
                )
            )
        return CompiledStage(
            name=self.name,
            input_width=self.input_width,
            output_width=len(output_wires),
            width=width,
            constants=constants,
            read_idx=read_idx,
            layers=compiled_layers,
        )


# ---------------------------------------------------------------------------
# RIPEMD-160 Stage Compilers: pad, round_left, round_right, feed
# ---------------------------------------------------------------------------
def _compile_pad_stage() -> CompiledStage:
    """Compile single-block `0..55 B` RIPEMD-160 padding `[msg[440], len_sel[56]] -> block[512]` in 1 layer.

    Input layout (496 wires):
      - `0..439`: message bytes `0..54` unpacked LSB-first per byte (8 bits/byte)
      - `440..495`: one-hot length selector `len_sel[n]` for `n in 0..55`
    Output layout (512 wires):
      - 64-byte padded little-endian block (`msg || 0x80 || 0x00... || uint64_le(8 * n)`).
    """
    b = SparseStageBuilder("ripemd160.pad", MAX_SINGLE_BLOCK_BYTES * 8 + (MAX_SINGLE_BLOCK_BYTES + 1))
    zero_wire = b.alloc_wire(0.0)
    len_base = MAX_SINGLE_BLOCK_BYTES * 8  # 440

    out_wires: list[int] = []

    # Bytes 0..54: copy msg bit iff n > i; for MSB bit 7 also set 1 iff n == i (0x80 terminator)
    for byte_idx in range(MAX_SINGLE_BLOCK_BYTES):
        active_gt = [len_base + n for n in range(byte_idx + 1, MAX_SINGLE_BLOCK_BYTES + 1)]
        for bit_in_byte in range(8):
            msg_wire = byte_idx * 8 + bit_in_byte
            dst = b.alloc_wire(0.0)
            # Disjoint term 1: n > byte_idx -> copy message bit
            if active_gt:
                b.add_predicate(
                    0,
                    [msg_wire] + active_gt,
                    [1.0] * (1 + len(active_gt)),
                    -1.5,
                    dst,
                )
            # Disjoint term 2: n == byte_idx -> set bit 7 (0x80)
            if bit_in_byte == 7:
                b.add_predicate(0, [len_base + byte_idx], [1.0], -0.5, dst)
            out_wires.append(dst)

    # Byte 55 (bits 440..447): bits 0..6 are always 0; bit 7 is 1 iff n == 55 (0x80)
    for _ in range(7):
        out_wires.append(zero_wire)
    out_wires.append(b.emit_copy(0, len_base + MAX_SINGLE_BLOCK_BYTES))

    # Bytes 56..63 (bits 448..511): 64-bit little-endian bit length = 8 * n (max 440 -> fits in bits 3..8)
    len_bit_rows = [_int_to_lsb_bits(8 * n, 64) for n in range(MAX_SINGLE_BLOCK_BYTES + 1)]
    for bit_pos in range(64):
        active_n = [len_base + n for n in range(MAX_SINGLE_BLOCK_BYTES + 1) if len_bit_rows[n][bit_pos] == 1]
        if active_n:
            out_wires.append(b.emit_or_bank(0, active_n))
        else:
            out_wires.append(zero_wire)

    return b.build(out_wires)


def _compile_round_line_stage(
    name: str,
    r_order: tuple[int, ...],
    s_shifts: tuple[int, ...],
    k_consts: tuple[int, ...],
    reverse_bool_funcs: bool,
) -> CompiledStage:
    """Compile one full RIPEMD-160 line step (left or right) into 19 sparse neural layers.

    Input layout (752 wires):
      - `0..159`:   5 x 32-bit state registers `(A, B, C, D, E)` LSB-first
      - `160..671`: 16 x 32-bit little-endian message block words `X[0..15]` LSB-first
      - `672..751`: 80-bit one-hot round-step selector `step_sel[0..79]`
    Output layout (160 wires):
      - Next state `(A_next, B_next, C_next, D_next, E_next)` where:
          S1 = (A + f_line(B, C, D) + X[r[j]] + K[j // 16]) mod 2^32
          T  = (rol32(S1, s[j]) + E) mod 2^32
          (A_next, B_next, C_next, D_next, E_next) = (E, T, B, rol32(C, 10), D)
    """
    b = SparseStageBuilder(name, 160 + 512 + 80)
    zero_wire = b.alloc_wire(0.0)

    a_w = list(range(0, 32))
    b_w = list(range(32, 64))
    c_w = list(range(64, 96))
    d_w = list(range(96, 128))
    e_w = list(range(128, 160))
    block_base = 160
    step_base = 672

    # ---- Layer 0: selectors, all 5 boolean functions f0..f4, and neural state-register shifts ----
    # 1. Group selector g[0..4] (one-hot over the 5 x 16-round groups)
    g_sel = [b.emit_or_bank(0, [step_base + 16 * m + off for off in range(16)]) for m in range(5)]

    # 2. Message-word selector wsel[0..15] (one-hot over the 16 words in block)
    w_sel = [
        b.emit_or_bank(0, [step_base + j for j in range(80) if r_order[j] == w])
        for w in range(16)
    ]

    # 3. Variable rotation selector rsel[0..9] (one-hot over the 10 shift amounts)
    r_sel = [
        b.emit_or_bank(0, [step_base + j for j in range(80) if s_shifts[j] == sh])
        for sh in RIPEMD160_SHIFTS
    ]

    # 4. Evaluate all 5 RIPEMD-160 non-linear boolean functions f0..f4 in parallel (1 layer!)
    bool_emitters = (b.emit_f0, b.emit_f1, b.emit_f2, b.emit_f3, b.emit_f4)
    f_bank: list[list[int]] = []
    for func_idx in range(5):
        emitter = bool_emitters[func_idx]
        f_bank.append([emitter(0, b_w[k], c_w[k], d_w[k]) for k in range(32)])

    # 5. Shifted state outputs routed via copy neurons so ablation zeros all 160 outputs
    a_next = [b.emit_copy(0, e_w[k]) for k in range(32)]
    c_next = [b.emit_copy(0, b_w[k]) for k in range(32)]
    d_next = [b.emit_copy(0, c_w[(k - 10) % 32]) for k in range(32)]  # rol32(C, 10)
    e_next = [b.emit_copy(0, d_w[k]) for k in range(32)]

    # ---- Layer 1: one-hot mux for F[0..31], K[0..31], and X_sel[0..31] ----
    # Left uses f0, f1, f2, f3, f4 for groups 0..4; Right uses f4, f3, f2, f1, f0.
    f_sel: list[int] = []
    for k in range(32):
        dst = b.alloc_wire(0.0)
        for m in range(5):
            func_idx = (4 - m) if reverse_bool_funcs else m
            b.emit_and2(1, g_sel[m], f_bank[func_idx][k], dest=dst)
        f_sel.append(dst)

    k_bit_rows = [_int_to_lsb_bits(val, 32) for val in k_consts]
    k_sel: list[int] = []
    for k in range(32):
        active_groups = [g_sel[m] for m in range(5) if k_bit_rows[m][k] == 1]
        if active_groups:
            k_sel.append(b.emit_or_bank(1, active_groups))
        else:
            k_sel.append(zero_wire)

    x_sel: list[int] = []
    for k in range(32):
        dst = b.alloc_wire(0.0)
        for w in range(16):
            b.emit_and2(1, w_sel[w], block_base + w * 32 + k, dest=dst)
        x_sel.append(dst)

    # ---- Layer 2 & 3: 4-to-2 Carry-Save Reduction of (A + F + X_sel + K) ----
    csa1_s, csa1_c = b.emit_csa32(2, a_w, f_sel, x_sel, zero_wire)
    csa2_s, csa2_c = b.emit_csa32(3, csa1_s, csa1_c, k_sel, zero_wire, y0_is_zero=True)

    # ---- Layers 4..10: Sklansky 32-bit Adder 1: S1 = (csa2_s + csa2_c) mod 2^32 ----
    s1_w, next_layer = b.emit_add32_sklansky(4, csa2_s, csa2_c)  # next_layer == 11

    # ---- Layer 11: Variable left-rotation R = rol32(S1, s[j]) ----
    rot_w: list[int] = []
    for k in range(32):
        dst = b.alloc_wire(0.0)
        for sh_idx, sh in enumerate(RIPEMD160_SHIFTS):
            src_bit = (k - sh) % 32
            b.emit_and2(next_layer, r_sel[sh_idx], s1_w[src_bit], dest=dst)
        rot_w.append(dst)

    # ---- Layers 12..18: Sklansky 32-bit Adder 2: T = (R + E) mod 2^32 ----
    t_w, _ = b.emit_add32_sklansky(next_layer + 1, rot_w, e_w)

    return b.build(a_next + t_w + c_next + d_next + e_next)


def _compile_feed_stage() -> CompiledStage:
    """Compile RIPEMD-160 final IV feed-forward `[H[160], L[160], R[160]] -> H_next[160]` in 8 layers.

    Cyclic triple modular additions (mod 2^32):
      - h0_next = h1 + CL + DR
      - h1_next = h2 + DL + ER
      - h2_next = h3 + EL + AR
      - h3_next = h4 + AL + BR
      - h4_next = h0 + BL + CR
    """
    b = SparseStageBuilder("ripemd160.feed", 480)
    zero_wire = b.alloc_wire(0.0)

    h_words = [list(range(i * 32, (i + 1) * 32)) for i in range(5)]
    l_words = [list(range(160 + i * 32, 160 + (i + 1) * 32)) for i in range(5)]
    r_words = [list(range(320 + i * 32, 320 + (i + 1) * 32)) for i in range(5)]

    out_wires: list[int] = []
    for i in range(5):
        x = h_words[(i + 1) % 5]
        y = l_words[(i + 2) % 5]
        z = r_words[(i + 3) % 5]
        # Layer 0: 3-to-2 CSA compression -> Layers 1..7: 32-bit Sklansky carry-lookahead adder
        csa_s, csa_c = b.emit_csa32(0, x, y, z, zero_wire)
        word_sum, _ = b.emit_add32_sklansky(1, csa_s, csa_c)
        out_wires.extend(word_sum)

    return b.build(out_wires)


def compile_circuit_safetensors(out_path: Path | str) -> dict[str, Any]:
    """Compile all RIPEMD-160 sparse neural step-predicate stages to 64-byte-aligned `.safetensors`."""
    stages: list[CompiledStage] = [
        _compile_pad_stage(),
        _compile_round_line_stage(
            "ripemd160.round_left",
            RIPEMD160_RL,
            RIPEMD160_SL,
            RIPEMD160_KL,
            reverse_bool_funcs=False,
        ),
        _compile_round_line_stage(
            "ripemd160.round_right",
            RIPEMD160_RR,
            RIPEMD160_SR,
            RIPEMD160_KR,
            reverse_bool_funcs=True,
        ),
        _compile_feed_stage(),
    ]

    iv_bits: list[int] = []
    for word in RIPEMD160_IV:
        iv_bits.extend(_int_to_lsb_bits(word, 32))
    iv_arr = np.array(iv_bits, dtype="<f4")

    tensors: list[tuple[str, str, tuple[int, ...], bytes]] = [
        ("ripemd160.iv", "F32", (160,), iv_arr.tobytes()),
    ]
    metadata: dict[str, str] = {
        "format": "pt",
        "general.architecture": "inkling_ripemd160_sparse",
        "general.name": "Ergo-Qwencoin RIPEMD-160 sparse step-predicate neural circuit",
        "ripemd160.plan_version": "1",
        "ripemd160.max_single_block_bytes": str(MAX_SINGLE_BLOCK_BYTES),
        "ripemd160.stage_count": str(len(stages)),
        "ripemd160.stages": ",".join(st.name for st in stages),
    }

    stage_stats: dict[str, dict[str, int]] = {}
    for st in stages:
        metadata[f"{st.name}.layers"] = str(st.n_layers)
        metadata[f"{st.name}.width"] = str(st.width)
        metadata[f"{st.name}.input_width"] = str(st.input_width)
        metadata[f"{st.name}.output_width"] = str(st.output_width)
        tensors.append((f"{st.name}.constants", "F32", st.constants.shape, st.constants.tobytes()))
        for i, (rp, ix, cf, bs, ds) in enumerate(st.layers):
            key = f"{st.name}.layer{i}"
            tensors.append((f"{key}.bias", "F32", bs.shape, bs.tobytes()))
            tensors.append((f"{key}.coeff", "F32", cf.shape, cf.tobytes()))
            tensors.append((f"{key}.dest", "I32", ds.shape, ds.tobytes()))
            tensors.append((f"{key}.index", "I32", ix.shape, ix.tobytes()))
            tensors.append((f"{key}.rowptr", "I32", rp.shape, rp.tobytes()))
        tensors.append((f"{st.name}.read", "I32", st.read_idx.shape, st.read_idx.tobytes()))
        stage_stats[st.name] = {
            "input_width": st.input_width,
            "output_width": st.output_width,
            "width": st.width,
            "layers": st.n_layers,
            "predicates": st.total_predicates,
            "nnz": st.total_nnz,
        }

    # Sort deterministically by tensor name (every tensor is 4-byte F32 or I32 -> naturally aligned)
    tensors.sort(key=lambda item: item[0])

    header: dict[str, Any] = {"__metadata__": dict(sorted(metadata.items()))}
    cursor = 0
    for name, st_dtype, shape, raw in tensors:
        end = cursor + len(raw)
        header[name] = {"dtype": st_dtype, "shape": list(shape), "data_offsets": [cursor, end]}
        cursor = end

    header_bytes = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    pad = (-(8 + len(header_bytes))) % HEADER_DATA_ALIGNMENT
    if pad:
        header_bytes += b" " * pad

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out.with_name(f".{out.name}.{os.getpid()}.tmp")
    try:
        with tmp_path.open("wb") as f:
            f.write(struct.pack("<Q", len(header_bytes)))
            f.write(header_bytes)
            for _, _, _, raw in tensors:
                f.write(raw)
        os.replace(tmp_path, out)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass

    total_preds = sum(v["predicates"] for v in stage_stats.values())
    total_nnz = sum(v["nnz"] for v in stage_stats.values())
    return {
        "filename": out.name,
        "file_bytes": out.stat().st_size,
        "header_bytes": len(header_bytes),
        "data_offset": 8 + len(header_bytes),
        "data_offset_aligned_64": (8 + len(header_bytes)) % HEADER_DATA_ALIGNMENT == 0,
        "tensor_bytes": cursor,
        "tensor_count": len(tensors),
        "stage_count": len(stages),
        "total_layers": sum(st.n_layers for st in stages),
        "total_predicates": total_preds,
        "total_nnz": total_nnz,
        "stages": stage_stats,
    }


# ---------------------------------------------------------------------------
# Pure Weight-Resident Neural Step-Predicate Safetensors Reader & Executors
# ---------------------------------------------------------------------------
class SafetensorsReader:
    """Zero-dependency reader for standard Hugging Face `.safetensors` files (F32/I32)."""

    def __init__(self, path: Path | str):
        self.path = Path(path).resolve(strict=True)
        self.file_size = self.path.stat().st_size
        if self.file_size < 8:
            raise ValueError(f"Truncated safetensors file: {self.path.name}")
        with self.path.open("rb") as f:
            hdr_len = struct.unpack("<Q", f.read(8))[0]
            if 8 + hdr_len > self.file_size:
                raise ValueError(f"Safetensors header exceeds file size: {hdr_len}")
            self.header: dict[str, Any] = json.loads(f.read(hdr_len).decode("utf-8"))
        self.header_len = hdr_len
        self.data_offset = 8 + hdr_len
        self.data_bytes = self.file_size - self.data_offset
        self.metadata: dict[str, str] = self.header.get("__metadata__", {})

    def tensor_names(self) -> list[str]:
        return [k for k in self.header.keys() if k != "__metadata__"]

    def tensor_info(self, name: str) -> dict[str, Any]:
        return self.header[name]

    def read(self, name: str) -> np.ndarray:
        info = self.header[name]
        dt = ST_DTYPE_TO_NP[info["dtype"]]
        shape = tuple(int(d) for d in info["shape"])
        start, end = info["data_offsets"]
        expected = math.prod(shape) * dt.itemsize
        if start < 0 or end - start != expected or end > self.data_bytes:
            raise ValueError(f"Invalid offsets/size for tensor {name}: [{start}, {end}] vs {expected}")
        with self.path.open("rb") as f:
            f.seek(self.data_offset + start)
            raw = f.read(expected)
        if len(raw) != expected:
            raise ValueError(f"Short read for tensor {name}")
        return np.frombuffer(raw, dtype=dt).reshape(shape).copy()


class SparseStage:
    """Exact GGML `op_step` sparse predicate-step stage matching `qwencoin_ergo_runtime._SparseStage`."""

    def __init__(
        self,
        reader: SafetensorsReader,
        prefix: str,
        input_width: int,
        output_width: int,
        ablate: bool = False,
    ):
        self.prefix = prefix
        self.input_width = input_width
        self.output_width = output_width
        self.ablate = ablate

        self.constants = reader.read(f"{prefix}.constants")
        self.read_idx = reader.read(f"{prefix}.read")
        self.width = int(self.constants.shape[0])
        if self.width != int(reader.metadata[f"{prefix}.width"]):
            raise ValueError(f"Metadata width mismatch for {prefix}")
        if self.width < input_width or self.width > 16384 or self.read_idx.shape[0] != output_width:
            raise ValueError(f"Invalid input/output widths for {prefix}")
        if not np.all(np.logical_or(self.constants == 0.0, self.constants == 1.0)):
            raise ValueError(f"Non-binary constants in {prefix}")
        if np.any(self.constants[:input_width] != 0.0):
            raise ValueError(f"Non-zero input slot constant in {prefix}")
        if np.any(np.logical_or(self.read_idx < 0, self.read_idx >= self.width)):
            raise ValueError(f"Out-of-bounds read index in {prefix}")

        n_layers = int(reader.metadata[f"{prefix}.layers"])
        self.layers: list[tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]] = []
        for i in range(n_layers):
            key = f"{prefix}.layer{i}"
            rp = reader.read(f"{key}.rowptr")
            ix = reader.read(f"{key}.index")
            cf = reader.read(f"{key}.coeff")
            bs = reader.read(f"{key}.bias")
            ds = reader.read(f"{key}.dest")
            if (
                bs.shape[0] != ds.shape[0]
                or rp.shape[0] != bs.shape[0] + 1
                or int(rp[0]) != 0
                or int(rp[-1]) != ix.shape[0]
                or ix.shape[0] != cf.shape[0]
            ):
                raise ValueError(f"Malformed CSR layer shape in {key}")
            counts = np.diff(rp)
            if np.any(counts < 0):
                raise ValueError(f"Non-monotonic CSR rowptr in {key}")
            if np.any(np.logical_or(ix < 0, ix >= self.width)) or np.any(np.logical_or(ds < 0, ds >= self.width)):
                raise ValueError(f"Out-of-bounds sparse index/dest in {key}")
            if not (np.all(np.isfinite(cf)) and np.all(np.isfinite(bs))):
                raise ValueError(f"Non-finite coefficient/bias in {key}")
            pr = np.repeat(np.arange(bs.shape[0], dtype=np.int32), counts)
            if ablate:
                # Same CSR graph topology & routing; disable compiled predicate payload (matches sha256.*).
                cf = np.zeros_like(cf)
                bs = np.full_like(bs, -0.5)
            self.layers.append((ix, pr, cf, bs, ds))

        self.invocations = 0

    def run(self, prefix_input: np.ndarray) -> np.ndarray:
        s = self.constants.copy()
        s[: prefix_input.shape[0]] = prefix_input
        for ix, pr, cf, bs, ds in self.layers:
            prod = s[ix] * cf
            pred_sum = np.bincount(pr, weights=prod, minlength=bs.shape[0]).astype(np.float32)
            # Strict > 0.0 matches GGML op_step / ggml_vec_step_f32: (x > 0.f) ? 1.f : 0.f
            truth = (pred_sum + bs > 0.0).astype(np.float32)
            delta = np.bincount(ds, weights=truth, minlength=self.width).astype(np.float32)
            s = s + delta
        self.invocations += 1
        out = s[self.read_idx]
        if not self.ablate and not np.all(np.logical_or(out == 0.0, out == 1.0)):
            raise RuntimeError(f"Non-binary output bit in intact sparse stage {self.prefix}")
        return out


class Ripemd160Circuit:
    """Strictly weight-resident RIPEMD-160 neural step-predicate executor.

    Executes ZERO Python bitwise ops (`^`, `&`, `|`, `~`, `<<`, `>>`) and ZERO `hashlib`:
    all single-block padding (`0..55 B`), dual-line compression rounds (`round_left` &
    `round_right` across all 80 steps), and 5-word cyclic triple IV feed-forward (`feed`)
    run strictly through `SparseStage.run()` passes over `ripemd160-circuit.safetensors`.
    """

    def __init__(self, circuit_path: Path | str, *, ablate: str = ""):
        norm_ablate = "" if ablate in ("", "none") else ablate
        if norm_ablate not in ("", "pad", "round_left", "round_right", "feed", "all"):
            raise ValueError(
                f"Invalid ablation selector: {ablate!r}; expected one of none|pad|round_left|round_right|feed|all"
            )
        self.ablate = norm_ablate
        self.reader = SafetensorsReader(circuit_path)

        self.iv = self.reader.read("ripemd160.iv")
        if self.iv.shape != (160,) or not np.all(np.logical_or(self.iv == 0.0, self.iv == 1.0)):
            raise ValueError("Invalid ripemd160.iv tensor")

        ab_all = norm_ablate == "all"
        self.pad = SparseStage(
            self.reader,
            "ripemd160.pad",
            MAX_SINGLE_BLOCK_BYTES * 8 + (MAX_SINGLE_BLOCK_BYTES + 1),
            512,
            ablate=ab_all or norm_ablate == "pad",
        )
        self.round_left = SparseStage(
            self.reader,
            "ripemd160.round_left",
            752,
            160,
            ablate=ab_all or norm_ablate == "round_left",
        )
        self.round_right = SparseStage(
            self.reader,
            "ripemd160.round_right",
            752,
            160,
            ablate=ab_all or norm_ablate == "round_right",
        )
        self.feed = SparseStage(
            self.reader,
            "ripemd160.feed",
            480,
            160,
            ablate=ab_all or norm_ablate == "feed",
        )
        self._all_stages = (self.pad, self.round_left, self.round_right, self.feed)
        self._step_select = [np.eye(80, dtype=np.float32)[j] for j in range(80)]

    def total_neural_passes(self) -> int:
        return sum(st.invocations for st in self._all_stages)

    @staticmethod
    def _bytes_to_lsb_bits(buf: bytes) -> np.ndarray:
        if not buf:
            return np.zeros(0, dtype=np.float32)
        return np.unpackbits(np.frombuffer(buf, dtype=np.uint8), bitorder="little").astype(np.float32)

    @staticmethod
    def _lsb_bits_to_bytes(bits: np.ndarray) -> bytes:
        packed = np.packbits((bits > 0.5).astype(np.uint8), bitorder="little")
        return bytes(packed.tobytes())

    def _pad_to_block_bits(self, data: bytes) -> list[np.ndarray]:
        """Pad `data` to 512-bit little-endian blocks (neural `ripemd160.pad` for 0..55 B, multi-block for >= 56 B)."""
        n = len(data)
        if n <= MAX_SINGLE_BLOCK_BYTES:
            env = np.zeros(MAX_SINGLE_BLOCK_BYTES * 8 + (MAX_SINGLE_BLOCK_BYTES + 1), dtype=np.float32)
            if n > 0:
                env[: n * 8] = self._bytes_to_lsb_bits(data)
            env[MAX_SINGLE_BLOCK_BYTES * 8 + n] = 1.0
            return [self.pad.run(env)]

        # Multi-block standard RIPEMD-160 padding (zero bitwise ops) for >= 56 B messages
        pad_zero_len = (55 - n) % 64
        padded = data + b"\x80" + (b"\x00" * pad_zero_len) + struct.pack("<Q", n * 8)
        blocks: list[np.ndarray] = []
        for off in range(0, len(padded), 64):
            blocks.append(self._bytes_to_lsb_bits(padded[off : off + 64]))
        return blocks

    def compress_block_bits(self, chain: np.ndarray, block_bits: np.ndarray) -> np.ndarray:
        """Compress one 512-bit block onto 160-bit chaining state strictly via neural weight stages."""
        left_state = chain.copy()
        right_state = chain.copy()
        for j in range(80):
            sel = self._step_select[j]
            left_state = self.round_left.run(np.concatenate([left_state, block_bits, sel]))
            right_state = self.round_right.run(np.concatenate([right_state, block_bits, sel]))
        return self.feed.run(np.concatenate([chain, left_state, right_state]))

    def ripemd160_bytes(self, data: bytes) -> bytes:
        """Compute exact 20-byte RIPEMD-160 digest strictly via neural sparse step-predicate passes."""
        chain = self.iv.copy()
        for block_bits in self._pad_to_block_bits(bytes(data)):
            chain = self.compress_block_bits(chain, block_bits)
        if self.ablate == "" and not np.all(np.logical_or(chain == 0.0, chain == 1.0)):
            raise RuntimeError("Non-binary output bit in intact RIPEMD-160 weight circuit")
        return self._lsb_bits_to_bytes(chain)

    def ripemd160_hex(self, data: bytes) -> str:
        return self.ripemd160_bytes(data).hex()


class Hash160NeuralCircuit:
    """100% weight-resident Bitcoin/Qwencoin `HASH160(x) = RIPEMD160(SHA256(x))`.

    Chains `ErgoQwencoinWeights.sha256_bytes()` (`model-qwencoin-circuits.safetensors`)
    directly into `Ripemd160Circuit.ripemd160_bytes()` (`ripemd160-circuit.safetensors`)
    with ZERO `hashlib` and ZERO Python crypto primitives.
    """

    def __init__(
        self,
        sha256_shard_path: Path | str | None = None,
        ripemd160_circuit_path: Path | str | None = None,
        *,
        ablate: str = "",
        sha256_ablate: str = "",
    ):
        here = Path(__file__).resolve().parent
        sha_path = Path(sha256_shard_path) if sha256_shard_path is not None else _default_sha256_shard_path()
        rmd_path = (
            Path(ripemd160_circuit_path)
            if ripemd160_circuit_path is not None
            else (here / "ripemd160-circuit.safetensors")
        )
        runtime_mod = _load_ergo_runtime_module()
        self.sha256_weights = runtime_mod.ErgoQwencoinWeights(sha_path, ablate=sha256_ablate)
        self.ripemd160_circuit = Ripemd160Circuit(rmd_path, ablate=ablate)
        self.ablate = self.ripemd160_circuit.ablate
        self.sha256_ablate = sha256_ablate

    def sha256_bytes(self, data: bytes) -> bytes:
        return self.sha256_weights.sha256_bytes(bytes(data))

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_bytes(data).hex()

    def ripemd160_bytes(self, data: bytes) -> bytes:
        return self.ripemd160_circuit.ripemd160_bytes(bytes(data))

    def ripemd160_hex(self, data: bytes) -> str:
        return self.ripemd160_bytes(data).hex()

    def hash160_bytes(self, pubkey_or_script: bytes) -> bytes:
        """Compute exact 20-byte `HASH160(x) = RIPEMD160(SHA256(x))` strictly in weights."""
        sha_dig = self.sha256_weights.sha256_bytes(bytes(pubkey_or_script))
        return self.ripemd160_circuit.ripemd160_bytes(sha_dig)

    def hash160_hex(self, pubkey_or_script: bytes) -> str:
        return self.hash160_bytes(pubkey_or_script).hex()

    def hash160_report(self, pubkey_or_script: bytes) -> dict[str, Any]:
        raw = bytes(pubkey_or_script)
        start_passes = self.ripemd160_circuit.total_neural_passes()
        sha_dig = self.sha256_weights.sha256_bytes(raw)
        h160 = self.ripemd160_circuit.ripemd160_bytes(sha_dig)
        h160_hex = h160.hex()
        return {
            "input_bytes": len(raw),
            "sha256_hex": sha_dig.hex(),
            "hash160_hex": h160_hex,
            "witness_program_hex": h160_hex,
            "p2wpkh_scriptpubkey_hex": f"0014{h160_hex}",
            "p2pkh_scriptpubkey_hex": f"76a914{h160_hex}88ac",
            "in_weights": True,
            "ablate": self.ablate or "none",
            "sha256_ablate": self.sha256_ablate or "none",
            "ripemd160_neural_passes": self.ripemd160_circuit.total_neural_passes() - start_passes,
        }


# ---------------------------------------------------------------------------
# Safetensors Inspection, Ablation Proof Suite, and CLI
# ---------------------------------------------------------------------------
def inspect_safetensors(circuit_path: Path | str) -> dict[str, Any]:
    """Inspect a compiled `ripemd160-circuit.safetensors` file and verify alignment invariants."""
    reader = SafetensorsReader(circuit_path)
    names = reader.tensor_names()
    aligned_all = True
    for name in names:
        info = reader.tensor_info(name)
        abs_off = reader.data_offset + int(info["data_offsets"][0])
        if abs_off % 4 != 0:
            aligned_all = False

    stages_csv = reader.metadata.get("ripemd160.stages", "")
    stage_names = [s for s in stages_csv.split(",") if s]
    stage_summary: dict[str, dict[str, int]] = {}
    total_preds = 0
    total_nnz = 0
    total_layers = 0
    for st in stage_names:
        nl = int(reader.metadata[f"{st}.layers"])
        w = int(reader.metadata[f"{st}.width"])
        preds = 0
        nnz = 0
        for i in range(nl):
            preds += int(reader.tensor_info(f"{st}.layer{i}.bias")["shape"][0])
            nnz += int(reader.tensor_info(f"{st}.layer{i}.index")["shape"][0])
        total_layers += nl
        total_preds += preds
        total_nnz += nnz
        stage_summary[st] = {
            "input_width": int(reader.metadata[f"{st}.input_width"]),
            "output_width": int(reader.metadata[f"{st}.output_width"]),
            "width": w,
            "layers": nl,
            "predicates": preds,
            "nnz": nnz,
        }
    return {
        "filename": reader.path.name,
        "file_bytes": reader.file_size,
        "header_bytes": reader.header_len,
        "data_offset": reader.data_offset,
        "data_offset_aligned_64": reader.data_offset % HEADER_DATA_ALIGNMENT == 0,
        "all_tensors_4b_aligned": aligned_all,
        "tensor_count": len(names),
        "stage_count": len(stage_names),
        "total_layers": total_layers,
        "total_predicates": total_preds,
        "total_nnz": total_nnz,
        "architecture": reader.metadata.get("general.architecture", ""),
        "stages": stage_summary,
    }


def run_ablation_proof(
    circuit_path: Path | str,
    ablate: str,
    sha256_shard_path: Path | str | None = None,
) -> dict[str, Any]:
    """Prove ablating the selected RIPEMD-160 stage breaks 100% of RIPEMD-160 and HASH160 digests."""
    intact_rmd = Ripemd160Circuit(circuit_path, ablate="")
    ablated_rmd = Ripemd160Circuit(circuit_path, ablate=ablate)

    rmd_results: list[dict[str, Any]] = []
    for label, msg, expected in DEFAULT_ABLATION_RIPEMD160_VECTORS:
        got_intact = intact_rmd.ripemd160_hex(msg)
        got_ablated = ablated_rmd.ripemd160_hex(msg)
        rmd_results.append(
            {
                "label": label,
                "expected": expected,
                "intact": got_intact,
                "ablated": got_ablated,
                "intact_match": got_intact == expected,
                "ablated_match": got_ablated == expected,
            }
        )

    sha_path = Path(sha256_shard_path) if sha256_shard_path is not None else _default_sha256_shard_path()
    h160_results: list[dict[str, Any]] = []
    if sha_path.is_file():
        intact_h160 = Hash160NeuralCircuit(sha_path, circuit_path, ablate="")
        ablated_h160 = Hash160NeuralCircuit(sha_path, circuit_path, ablate=ablate)
        h160_vectors = (
            ("satoshi_genesis_pubkey", bytes.fromhex(SATOSHI_GENESIS_PUBKEY_HEX), SATOSHI_GENESIS_HASH160_HEX),
            ("secp256k1_g_compressed", bytes.fromhex(SECP256K1_G_COMPRESSED_HEX), SECP256K1_G_COMPRESSED_HASH160_HEX),
        )
        for label, pubkey, expected in h160_vectors:
            got_intact = intact_h160.hash160_hex(pubkey)
            got_ablated = ablated_h160.hash160_hex(pubkey)
            h160_results.append(
                {
                    "label": label,
                    "expected": expected,
                    "intact": got_intact,
                    "ablated": got_ablated,
                    "intact_match": got_intact == expected,
                    "ablated_match": got_ablated == expected,
                }
            )

    all_rows = rmd_results + h160_results
    total = len(all_rows)
    intact_passed = sum(1 for r in all_rows if r["intact_match"])
    ablated_passed = sum(1 for r in all_rows if r["ablated_match"])
    return {
        "ablate": ablate or "none",
        "total_vectors": total,
        "intact_passed": intact_passed,
        "ablated_passed": ablated_passed,
        "ablation_failure_rate": 1.0 - (ablated_passed / total) if total else 0.0,
        "ripemd160_vectors": rmd_results,
        "hash160_vectors": h160_results,
    }


def main(argv: list[str] | None = None) -> int:
    here = Path(__file__).resolve().parent
    default_circuit = here / "ripemd160-circuit.safetensors"

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--compile",
        action="store_true",
        help="Compile ripemd160-circuit.safetensors from scratch",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=default_circuit,
        help="Output path for --compile (defaults to ripemd160-circuit.safetensors alongside script)",
    )
    parser.add_argument(
        "--circuit",
        type=Path,
        default=default_circuit,
        help="Compiled ripemd160-circuit.safetensors path for execution/inspection",
    )
    parser.add_argument(
        "--sha256-shard",
        type=Path,
        default=_default_sha256_shard_path(),
        help="Path to model-qwencoin-circuits.safetensors for weight-resident HASH160 chaining",
    )
    parser.add_argument(
        "--ablate",
        choices=("none", "pad", "round_left", "round_right", "feed", "all"),
        default=None,
        help="Ablate selected neural step-predicate weights (pad|round_left|round_right|feed|all)",
    )
    parser.add_argument("--ripemd160-hex", type=str, default=None, help="Hash hex-encoded bytes with RIPEMD-160")
    parser.add_argument("--ripemd160-utf8", type=str, default=None, help="Hash UTF-8 string with RIPEMD-160")
    parser.add_argument("--hash160-hex", type=str, default=None, help="Compute weight-resident HASH160(hex)")
    parser.add_argument("--inspect", action="store_true", help="Inspect compiled safetensors tensor/alignment stats")

    args = parser.parse_args(argv)
    ablate_mode = "" if args.ablate in (None, "none") else args.ablate

    did_action = False
    if args.compile:
        stats = compile_circuit_safetensors(args.out)
        print(json.dumps(stats, indent=2))
        did_action = True

    if args.inspect:
        if not args.circuit.is_file():
            compile_circuit_safetensors(args.circuit)
        print(json.dumps(inspect_safetensors(args.circuit), indent=2))
        did_action = True

    if args.ripemd160_hex is not None:
        if not args.circuit.is_file():
            compile_circuit_safetensors(args.circuit)
        rt = Ripemd160Circuit(args.circuit, ablate=ablate_mode)
        raw = bytes.fromhex(args.ripemd160_hex)
        dig = rt.ripemd160_hex(raw)
        print(
            json.dumps(
                {
                    "algorithm": "ripemd160",
                    "input_bytes": len(raw),
                    "digest_hex": dig,
                    "in_weights": True,
                    "ablate": ablate_mode or "none",
                    "neural_passes": rt.total_neural_passes(),
                },
                indent=2,
            )
        )
        return 0

    if args.ripemd160_utf8 is not None:
        if not args.circuit.is_file():
            compile_circuit_safetensors(args.circuit)
        rt = Ripemd160Circuit(args.circuit, ablate=ablate_mode)
        raw = args.ripemd160_utf8.encode("utf-8")
        dig = rt.ripemd160_hex(raw)
        print(
            json.dumps(
                {
                    "algorithm": "ripemd160",
                    "input_bytes": len(raw),
                    "digest_hex": dig,
                    "in_weights": True,
                    "ablate": ablate_mode or "none",
                    "neural_passes": rt.total_neural_passes(),
                },
                indent=2,
            )
        )
        return 0

    if args.hash160_hex is not None:
        if not args.circuit.is_file():
            compile_circuit_safetensors(args.circuit)
        h160 = Hash160NeuralCircuit(args.sha256_shard, args.circuit, ablate=ablate_mode)
        raw = bytes.fromhex(args.hash160_hex)
        print(json.dumps(h160.hash160_report(raw), indent=2))
        return 0

    if args.ablate is not None and not did_action:
        if not args.circuit.is_file():
            compile_circuit_safetensors(args.circuit)
        report = run_ablation_proof(args.circuit, ablate_mode, args.sha256_shard)
        print(json.dumps(report, indent=2))
        return 0

    if not did_action:
        stats = compile_circuit_safetensors(args.out)
        print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
