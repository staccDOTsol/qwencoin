#!/usr/bin/env python3
"""True Weight-Resident GF(32) Bech32/Bech32m & BIP-380 Neural Step-Predicate Circuit Compiler.

Compiles the complete GF(32) Bech32 (BIP-173), Bech32m (BIP-350), and BIP-380
descriptor checksum pipelines — including shift-in register, GF(32) generator
polynomial expansion, bitwise XOR, ASCII character-table lookup (forward &
reverse), HRP expansion/normalization, BIP-380 trit-group packing, checksum
constant verification, and encoding finalization — into sparse step-predicate
neural weight tensors (`rowptr`, `index`, `coeff`, `bias`, `dest`, `constants`,
`read`) matching the exact `sha256.*` GGML `op_step` safetensors specification.

Execution (`Bech32mNeuralCircuit`) performs ZERO Python bitwise polymod logic
(`^`, `<<`, `>>`): every polymod step, table lookup, constant check, and
finalization runs strictly via sparse neural step-predicate passes:

    pred_sum = sum(s[index] * coeff)
    truth    = (pred_sum + bias > 0.0)   # exact ggml_vec_step_f32 semantics
    s        = s + scatter_add(dest, truth)

Zero external ML dependencies (Python stdlib + NumPy only) and ZERO `hashlib`.
"""
from __future__ import annotations

import argparse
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
# Canonical BIP-173 / BIP-350 / BIP-380 & Qwencoin ecosystem specifications
# ---------------------------------------------------------------------------
HEADER_DATA_ALIGNMENT = 64

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
BECH32_CONST = 0x00000001
BECH32M_CONST = 0x2BC830A3

BIP380_INPUT_CHARSET = (
    "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
    "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
)
BIP380_GEN = (0xF5DEE51989, 0xA9FDCA3312, 0x1BAB10E32D, 0x3706B1677A, 0x644D626FFD)
BIP380_CONST = 1

QWENCOIN_HRP_CHAINS: dict[str, tuple[str, ...]] = {
    "bc": ("QWEN", "BTC", "FB"),
    "tb": ("QWEN-TESTNET", "BTC-TESTNET"),
    "bcrt": ("QWEN-REGTEST", "BTC-REGTEST"),
    "usd": ("USD",),
    "cny": ("CNY",),
    "jpy": ("JPY",),
    "lant": ("LANT",),
    "ltc": ("LTC",),
    "dgb": ("DGB",),
    "nc": ("NMC",),
    "sys": ("SYS",),
    "xau": ("XAU",),
    "xag": ("XAG",),
    "xpt": ("XPT",),
    "xpd": ("XPD",),
    "xcu": ("XCU",),
    "qleg2": ("QLEG2",),
}

VALID_ABLATE_MODES = ("", "none", "polymod", "xor", "shift", "all")

ST_DTYPE_TO_NP: dict[str, np.dtype] = {
    "F32": np.dtype("<f4"),
    "I32": np.dtype("<i4"),
}

_POW2_5 = np.array([1, 2, 4, 8, 16], dtype=np.float32)
_POW2_7 = np.array([1, 2, 4, 8, 16, 32, 64], dtype=np.float32)
_ZERO5 = np.zeros(5, dtype=np.float32)


def _int_to_lsb_bits(value: int, width: int) -> list[int]:
    """Return exact LSB-first binary digits of non-negative `value` using divmod."""
    bits: list[int] = []
    n = int(value)
    for _ in range(width):
        n, rem = divmod(n, 2)
        bits.append(rem)
    if n != 0:
        raise ValueError(f"Value {value} does not fit in {width} bits")
    return bits


# ---------------------------------------------------------------------------
# Sparse step-predicate neural stage compiler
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
    """Declarative compiler from exact Boolean/GF(32) circuits to `ggml_step` CSR weight tensors."""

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
        if len(indices) != len(coeffs):
            raise ValueError("indices and coeffs length mismatch")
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

    def emit_copy(self, layer_idx: int, src: int) -> int:
        """Emit exact identity threshold neuron: step(+1*s[src] - 0.5 > 0)."""
        dst = self.alloc_wire(0.0)
        self.add_predicate(layer_idx, [src], [1.0], -0.5, dst)
        return dst

    def emit_not(self, layer_idx: int, src: int) -> int:
        """Emit exact negation threshold neuron: step(-1*s[src] + 0.5 > 0)."""
        dst = self.alloc_wire(0.0)
        self.add_predicate(layer_idx, [src], [-1.0], 0.5, dst)
        return dst

    def emit_match_pattern(self, layer_idx: int, wires: list[int], pattern: list[int], dest: int | None = None) -> int:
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

    def emit_xnor2(self, layer_idx: int, a: int, b: int) -> int:
        """Emit exact 1-layer 2-input XNOR via 2 disjoint even-parity minterms."""
        dst = self.alloc_wire(0.0)
        self.emit_match_pattern(layer_idx, [a, b], [0, 0], dest=dst)
        self.emit_match_pattern(layer_idx, [a, b], [1, 1], dest=dst)
        return dst

    def emit_xor3(self, layer_idx: int, a: int, b: int, c: int) -> int:
        """Emit exact 1-layer 3-input XOR via 4 disjoint odd-parity minterms (matches sha256.*)."""
        dst = self.alloc_wire(0.0)
        for pat in ([1, 0, 0], [0, 1, 0], [0, 0, 1], [1, 1, 1]):
            self.emit_match_pattern(layer_idx, [a, b, c], pat, dest=dst)
        return dst

    def emit_xor_tree(self, wires: list[int]) -> int:
        """Compile exact k-input parity (k <= 9) into a minimal-depth 2/3-input XOR tree."""
        if not wires:
            return self.alloc_wire(0.0)
        if len(wires) == 1:
            return self.emit_copy(0, wires[0])
        if len(wires) == 2:
            return self.emit_xor2(0, wires[0], wires[1])
        if len(wires) == 3:
            return self.emit_xor3(0, wires[0], wires[1], wires[2])

        cur = list(wires)
        layer_idx = 0
        while len(cur) > 1:
            nxt: list[int] = []
            i = 0
            while i < len(cur):
                rem = len(cur) - i
                if rem == 4 or rem == 2:
                    nxt.append(self.emit_xor2(layer_idx, cur[i], cur[i + 1]))
                    i += 2
                elif rem >= 3:
                    nxt.append(self.emit_xor3(layer_idx, cur[i], cur[i + 1], cur[i + 2]))
                    i += 3
                else:
                    nxt.append(cur[i])
                    i += 1
            cur = nxt
            layer_idx += 1
        return cur[0]

    def emit_or_bank(self, layer_idx: int, wires: list[int]) -> int:
        """Emit exact multi-input OR neuron over binary (e.g. one-hot) wires."""
        dst = self.alloc_wire(0.0)
        if wires:
            self.add_predicate(layer_idx, list(wires), [1.0] * len(wires), -0.5, dst)
        return dst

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
            for p in layer_preds:
                index_list.extend(p.indices)
                coeff_list.extend(p.coeffs)
                rowptr_list.append(len(index_list))
                bias_list.append(p.bias)
                dest_list.append(p.dest)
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
# Stage compilers for Bech32/Bech32m (30-bit GF(32)) & BIP-380 (40-bit GF(32))
# ---------------------------------------------------------------------------
def _compile_shift_stage(name: str, state_bits: int) -> CompiledStage:
    """Compile `[chk[0..state_bits-1], v[0..4]] -> [shift_in[0..state_bits-1], top[0..4]]`."""
    b = SparseStageBuilder(name, state_bits + 5)
    shift_in: list[int] = []
    # Low 5 bits receive incoming 5-bit symbol v[0..4]
    for k in range(5):
        shift_in.append(b.emit_copy(0, state_bits + k))
    # Upper (state_bits - 5) bits receive chk[0..state_bits-6] shifted left by 5
    for k in range(state_bits - 5):
        shift_in.append(b.emit_copy(0, k))
    # Top 5 bits shifted out for GF(32) generator polynomial reduction
    top = [b.emit_copy(0, state_bits - 5 + k) for k in range(5)]
    return b.build(shift_in + top)


def _compile_polymod_gen_stage(name: str, generators: tuple[int, ...], state_bits: int) -> CompiledStage:
    """Compile `top[0..4] -> gen_bits[0..state_bits-1] = XOR_{i: top[i]=1} generators[i]`."""
    b = SparseStageBuilder(name, 5)
    gen_bit_rows = [_int_to_lsb_bits(g, state_bits) for g in generators]
    out_wires: list[int] = []
    for bit_pos in range(state_bits):
        active_inputs = [i for i in range(5) if gen_bit_rows[i][bit_pos] == 1]
        out_wires.append(b.emit_xor_tree(active_inputs))
    return b.build(out_wires)


def _compile_xor_stage(name: str, state_bits: int) -> CompiledStage:
    """Compile `[shift_in[0..state_bits-1], gen_bits[0..state_bits-1]] -> chk_next[0..state_bits-1]`."""
    b = SparseStageBuilder(name, state_bits * 2)
    out_wires = [b.emit_xor2(0, k, state_bits + k) for k in range(state_bits)]
    return b.build(out_wires)


def _compile_bech32m_hrp_char_stage() -> CompiledStage:
    """Compile 8-bit ASCII HRP char -> [hi[0..4], lo[0..4], valid_hrp, is_lower, is_upper]."""
    b = SparseStageBuilder("bech32m.hrp_char", 8)
    in_wires = list(range(8))
    hi_buckets: list[list[int]] = [[] for _ in range(5)]
    lo_buckets: list[list[int]] = [[] for _ in range(5)]
    valid_wires: list[int] = []
    lower_wires: list[int] = []
    upper_wires: list[int] = []

    for code in range(33, 127):
        pat = _int_to_lsb_bits(code, 8)
        hit = b.emit_match_pattern(0, in_wires, pat)
        valid_wires.append(hit)
        is_upper = 65 <= code <= 90
        is_lower = 97 <= code <= 122
        if is_upper:
            upper_wires.append(hit)
            norm_code = code + 32
        else:
            if is_lower:
                lower_wires.append(hit)
            norm_code = code
        hi_val, lo_val = divmod(norm_code, 32)
        hi_bits = _int_to_lsb_bits(hi_val, 5)
        lo_bits = _int_to_lsb_bits(lo_val, 5)
        for k in range(5):
            if hi_bits[k]:
                hi_buckets[k].append(hit)
            if lo_bits[k]:
                lo_buckets[k].append(hit)

    out_wires: list[int] = []
    for k in range(5):
        out_wires.append(b.emit_or_bank(1, hi_buckets[k]))
    for k in range(5):
        out_wires.append(b.emit_or_bank(1, lo_buckets[k]))
    out_wires.append(b.emit_or_bank(1, valid_wires))
    out_wires.append(b.emit_or_bank(1, lower_wires))
    out_wires.append(b.emit_or_bank(1, upper_wires))
    return b.build(out_wires)


def _compile_bech32m_char_decode_stage() -> CompiledStage:
    """Compile 8-bit ASCII data char -> [val[0..4], valid, is_lower, is_upper]."""
    b = SparseStageBuilder("bech32m.char_decode", 8)
    in_wires = list(range(8))
    val_buckets: list[list[int]] = [[] for _ in range(5)]
    valid_wires: list[int] = []
    lower_wires: list[int] = []
    upper_wires: list[int] = []

    seen_codes: set[int] = set()
    for sym_val, ch in enumerate(BECH32_CHARSET):
        sym_bits = _int_to_lsb_bits(sym_val, 5)
        for variant, is_lo, is_hi in (
            (ch, ch.islower(), False),
            (ch.upper(), False, ch.upper().isupper()),
        ):
            code = ord(variant)
            if code in seen_codes:
                continue
            seen_codes.add(code)
            hit = b.emit_match_pattern(0, in_wires, _int_to_lsb_bits(code, 8))
            valid_wires.append(hit)
            if is_lo:
                lower_wires.append(hit)
            if is_hi:
                upper_wires.append(hit)
            for k in range(5):
                if sym_bits[k]:
                    val_buckets[k].append(hit)

    out_wires = [b.emit_or_bank(1, val_buckets[k]) for k in range(5)]
    out_wires.append(b.emit_or_bank(1, valid_wires))
    out_wires.append(b.emit_or_bank(1, lower_wires))
    out_wires.append(b.emit_or_bank(1, upper_wires))
    return b.build(out_wires)


def _compile_bech32m_char_encode_stage() -> CompiledStage:
    """Compile 5-bit GF(32) symbol -> 7-bit LSB-first ASCII code of BECH32_CHARSET[v]."""
    b = SparseStageBuilder("bech32m.char_encode", 5)
    in_wires = list(range(5))
    ascii_buckets: list[list[int]] = [[] for _ in range(7)]

    for sym_val, ch in enumerate(BECH32_CHARSET):
        hit = b.emit_match_pattern(0, in_wires, _int_to_lsb_bits(sym_val, 5))
        ascii_bits = _int_to_lsb_bits(ord(ch), 7)
        for k in range(7):
            if ascii_bits[k]:
                ascii_buckets[k].append(hit)

    out_wires = [b.emit_or_bank(1, ascii_buckets[k]) for k in range(7)]
    return b.build(out_wires)


def _compile_bech32m_verify_const_stage() -> CompiledStage:
    """Compile 30-bit `chk` -> `[is_bech32 (chk == 1), is_bech32m (chk == 0x2BC830A3)]`."""
    b = SparseStageBuilder("bech32m.verify_const", 30)
    wires = list(range(30))
    is_b32 = b.emit_match_pattern(0, wires, _int_to_lsb_bits(BECH32_CONST, 30))
    is_b32m = b.emit_match_pattern(0, wires, _int_to_lsb_bits(BECH32M_CONST, 30))
    return b.build([is_b32, is_b32m])


def _compile_bech32m_finalize_stage() -> CompiledStage:
    """Compile `[chk[0..29], is_bech32m]` -> `chk ^ (BECH32M_CONST if is_bech32m else BECH32_CONST)`."""
    b = SparseStageBuilder("bech32m.finalize", 31)
    c0 = _int_to_lsb_bits(BECH32_CONST, 30)
    c1 = _int_to_lsb_bits(BECH32M_CONST, 30)
    sel = 30
    out_wires: list[int] = []
    for k in range(30):
        b0, b1 = c0[k], c1[k]
        if b0 == 0 and b1 == 0:
            out_wires.append(b.emit_copy(0, k))
        elif b0 == 1 and b1 == 1:
            out_wires.append(b.emit_not(0, k))
        elif b0 == 0 and b1 == 1:
            out_wires.append(b.emit_xor2(0, k, sel))
        else:
            out_wires.append(b.emit_xnor2(0, k, sel))
    return b.build(out_wires)


def _compile_bip380_char_decode_stage() -> CompiledStage:
    """Compile 8-bit ASCII char -> `[sym[0..4], grp[0..1], valid]` for BIP-380 INPUT_CHARSET."""
    b = SparseStageBuilder("bip380.char_decode", 8)
    in_wires = list(range(8))
    sym_buckets: list[list[int]] = [[] for _ in range(5)]
    grp_buckets: list[list[int]] = [[] for _ in range(2)]
    valid_wires: list[int] = []

    for idx, ch in enumerate(BIP380_INPUT_CHARSET):
        hit = b.emit_match_pattern(0, in_wires, _int_to_lsb_bits(ord(ch), 8))
        valid_wires.append(hit)
        grp_val, sym_val = divmod(idx, 32)
        sym_bits = _int_to_lsb_bits(sym_val, 5)
        grp_bits = _int_to_lsb_bits(grp_val, 2)
        for k in range(5):
            if sym_bits[k]:
                sym_buckets[k].append(hit)
        for k in range(2):
            if grp_bits[k]:
                grp_buckets[k].append(hit)

    out_wires = [b.emit_or_bank(1, sym_buckets[k]) for k in range(5)]
    out_wires.extend(b.emit_or_bank(1, grp_buckets[k]) for k in range(2))
    out_wires.append(b.emit_or_bank(1, valid_wires))
    return b.build(out_wires)


def _compile_bip380_group_pack_stage() -> CompiledStage:
    """Compile `[g0[0..1], g1[0..1], g2[0..1], count[0..1]] -> 5-bit base-3 packed group symbol`."""
    b = SparseStageBuilder("bip380.group_pack", 8)
    in_wires = list(range(8))
    out_buckets: list[list[int]] = [[] for _ in range(5)]

    # count == 1: g0 in {0,1,2}, g1=0, g2=0 -> val = g0
    for g0 in range(3):
        pat = _int_to_lsb_bits(g0, 2) + [0, 0, 0, 0] + _int_to_lsb_bits(1, 2)
        hit = b.emit_match_pattern(0, in_wires, pat)
        val_bits = _int_to_lsb_bits(g0, 5)
        for k in range(5):
            if val_bits[k]:
                out_buckets[k].append(hit)

    # count == 2: g0, g1 in {0,1,2}, g2=0 -> val = 3*g0 + g1
    for g0 in range(3):
        for g1 in range(3):
            pat = _int_to_lsb_bits(g0, 2) + _int_to_lsb_bits(g1, 2) + [0, 0] + _int_to_lsb_bits(2, 2)
            hit = b.emit_match_pattern(0, in_wires, pat)
            val_bits = _int_to_lsb_bits(3 * g0 + g1, 5)
            for k in range(5):
                if val_bits[k]:
                    out_buckets[k].append(hit)

    # count == 3: g0, g1, g2 in {0,1,2} -> val = 9*g0 + 3*g1 + g2
    for g0 in range(3):
        for g1 in range(3):
            for g2 in range(3):
                pat = (
                    _int_to_lsb_bits(g0, 2)
                    + _int_to_lsb_bits(g1, 2)
                    + _int_to_lsb_bits(g2, 2)
                    + _int_to_lsb_bits(3, 2)
                )
                hit = b.emit_match_pattern(0, in_wires, pat)
                val_bits = _int_to_lsb_bits(9 * g0 + 3 * g1 + g2, 5)
                for k in range(5):
                    if val_bits[k]:
                        out_buckets[k].append(hit)

    return b.build([b.emit_or_bank(1, out_buckets[k]) for k in range(5)])


def _compile_bip380_verify_const_stage() -> CompiledStage:
    """Compile 40-bit `chk` -> `[is_valid (chk == 1)]`."""
    b = SparseStageBuilder("bip380.verify_const", 40)
    is_valid = b.emit_match_pattern(0, list(range(40)), _int_to_lsb_bits(BIP380_CONST, 40))
    return b.build([is_valid])


def _compile_bip380_finalize_stage() -> CompiledStage:
    """Compile 40-bit `chk` -> `chk ^ 1`."""
    b = SparseStageBuilder("bip380.finalize", 40)
    out_wires = [b.emit_not(0, 0)] + [b.emit_copy(0, k) for k in range(1, 40)]
    return b.build(out_wires)


def compile_circuit_safetensors(out_path: Path | str) -> dict[str, Any]:
    """Compile all Bech32/Bech32m and BIP-380 sparse neural step-predicate stages to safetensors."""
    stages: list[CompiledStage] = [
        _compile_bech32m_hrp_char_stage(),
        _compile_bech32m_char_decode_stage(),
        _compile_bech32m_char_encode_stage(),
        _compile_shift_stage("bech32m.shift", 30),
        _compile_polymod_gen_stage("bech32m.polymod", BECH32_GEN, 30),
        _compile_xor_stage("bech32m.xor", 30),
        _compile_bech32m_verify_const_stage(),
        _compile_bech32m_finalize_stage(),
        _compile_bip380_char_decode_stage(),
        _compile_bip380_group_pack_stage(),
        _compile_shift_stage("bip380.shift", 40),
        _compile_polymod_gen_stage("bip380.polymod", BIP380_GEN, 40),
        _compile_xor_stage("bip380.xor", 40),
        _compile_bip380_verify_const_stage(),
        _compile_bip380_finalize_stage(),
    ]

    bech32m_iv = np.array(_int_to_lsb_bits(1, 30), dtype="<f4")
    bip380_iv = np.array(_int_to_lsb_bits(1, 40), dtype="<f4")

    tensors: list[tuple[str, str, tuple[int, ...], bytes]] = [
        ("bech32m.iv", "F32", (30,), bech32m_iv.tobytes()),
        ("bip380.iv", "F32", (40,), bip380_iv.tobytes()),
    ]
    metadata: dict[str, str] = {
        "format": "pt",
        "general.architecture": "inkling_bech32m_sparse",
        "general.name": "Ergo-Qwencoin GF(32) Bech32/Bech32m & BIP-380 neural step-predicate circuit",
        "bech32m.plan_version": "1",
        "bech32m.stage_count": str(len(stages)),
        "bech32m.stages": ",".join(st.name for st in stages),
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

    # Sort tensors deterministically by name (every tensor is 4-byte F32 or I32 -> naturally aligned)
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
# Pure Weight-Resident Neural Step-Predicate Safetensors Reader & Executor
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


class Bech32mNeuralCircuit:
    """Strictly weight-resident GF(32) Bech32/Bech32m & BIP-380 neural step-predicate executor.

    Contains ZERO Python bitwise polymod logic (`^`, `<<`, `>>`): every shift,
    GF(32) generator polynomial reduction, XOR, ASCII character decode/encode,
    HRP expansion/normalization, BIP-380 group packing, constant check, and
    checksum finalization runs strictly through `SparseStage.run()` passes over
    weight tensors loaded from `bech32m-circuit.safetensors`.
    """

    def __init__(self, circuit_path: Path | str, *, ablate: str = ""):
        norm_ablate = "" if ablate in ("", "none") else ablate
        if norm_ablate not in ("", "polymod", "xor", "shift", "all"):
            raise ValueError(f"Invalid ablation selector: {ablate!r}; expected one of none|polymod|xor|shift|all")
        self.ablate = norm_ablate
        self.reader = SafetensorsReader(circuit_path)

        self.bech32m_iv = self.reader.read("bech32m.iv")
        self.bip380_iv = self.reader.read("bip380.iv")
        if self.bech32m_iv.shape != (30,) or not np.all(np.logical_or(self.bech32m_iv == 0.0, self.bech32m_iv == 1.0)):
            raise ValueError("Invalid bech32m.iv tensor")
        if self.bip380_iv.shape != (40,) or not np.all(np.logical_or(self.bip380_iv == 0.0, self.bip380_iv == 1.0)):
            raise ValueError("Invalid bip380.iv tensor")

        ab_all = norm_ablate == "all"
        ab_shift = ab_all or norm_ablate == "shift"
        ab_poly = ab_all or norm_ablate == "polymod"
        ab_xor = ab_all or norm_ablate == "xor"

        # Bech32 / Bech32m neural stages
        self.bech32m_hrp_char = SparseStage(self.reader, "bech32m.hrp_char", 8, 13, ablate=ab_all)
        self.bech32m_char_decode = SparseStage(self.reader, "bech32m.char_decode", 8, 8, ablate=ab_all)
        self.bech32m_char_encode = SparseStage(self.reader, "bech32m.char_encode", 5, 7, ablate=ab_all)
        self.bech32m_shift = SparseStage(self.reader, "bech32m.shift", 35, 35, ablate=ab_shift)
        self.bech32m_polymod = SparseStage(self.reader, "bech32m.polymod", 5, 30, ablate=ab_poly)
        self.bech32m_xor = SparseStage(self.reader, "bech32m.xor", 60, 30, ablate=ab_xor)
        self.bech32m_verify_const = SparseStage(self.reader, "bech32m.verify_const", 30, 2, ablate=ab_all)
        self.bech32m_finalize = SparseStage(self.reader, "bech32m.finalize", 31, 30, ablate=ab_xor)

        # BIP-380 descriptor checksum neural stages
        self.bip380_char_decode = SparseStage(self.reader, "bip380.char_decode", 8, 8, ablate=ab_all)
        self.bip380_group_pack = SparseStage(self.reader, "bip380.group_pack", 8, 5, ablate=ab_all)
        self.bip380_shift = SparseStage(self.reader, "bip380.shift", 45, 45, ablate=ab_shift)
        self.bip380_polymod = SparseStage(self.reader, "bip380.polymod", 5, 40, ablate=ab_poly)
        self.bip380_xor = SparseStage(self.reader, "bip380.xor", 80, 40, ablate=ab_xor)
        self.bip380_verify_const = SparseStage(self.reader, "bip380.verify_const", 40, 1, ablate=ab_all)
        self.bip380_finalize = SparseStage(self.reader, "bip380.finalize", 40, 40, ablate=ab_xor)

        self._all_stages = (
            self.bech32m_hrp_char,
            self.bech32m_char_decode,
            self.bech32m_char_encode,
            self.bech32m_shift,
            self.bech32m_polymod,
            self.bech32m_xor,
            self.bech32m_verify_const,
            self.bech32m_finalize,
            self.bip380_char_decode,
            self.bip380_group_pack,
            self.bip380_shift,
            self.bip380_polymod,
            self.bip380_xor,
            self.bip380_verify_const,
            self.bip380_finalize,
        )

    def total_neural_passes(self) -> int:
        return sum(st.invocations for st in self._all_stages)

    # ------------------------------------------------------------------ bit-vector marshaling (zero bitwise ops)
    @staticmethod
    def _char_to_bits8(ch: str) -> np.ndarray:
        code = ord(ch)
        byte_val = code if code <= 255 else 255
        return np.unpackbits(np.array([byte_val], dtype=np.uint8), bitorder="little").astype(np.float32)

    @staticmethod
    def _uint_to_bits(value: int, width: int) -> np.ndarray:
        return np.unpackbits(np.array([value], dtype=np.uint8), bitorder="little")[:width].astype(np.float32)

    @staticmethod
    def _bits5_to_int(bits5: np.ndarray) -> int:
        return int(round(float(np.dot(bits5, _POW2_5))))

    @staticmethod
    def _bits7_to_char(bits7: np.ndarray) -> str:
        return chr(int(round(float(np.dot(bits7, _POW2_7)))))

    @staticmethod
    def _symbols5_to_bytes(sym_bits_list: list[np.ndarray]) -> bytes | None:
        """Convert 5-bit LSB-first symbol vectors to 8-bit witness program bytes (strict BIP-173 padding)."""
        if not sym_bits_list:
            return b""
        msb_chunks = [b[::-1] for b in sym_bits_list]
        stream = np.concatenate(msb_chunks)
        rem = int(stream.shape[0]) % 8
        if rem >= 5:
            return None
        if rem > 0 and bool(np.any(stream[stream.shape[0] - rem :] > 0.5)):
            return None
        usable = stream[: stream.shape[0] - rem]
        if usable.shape[0] == 0:
            return b""
        packed = np.packbits((usable > 0.5).astype(np.uint8), bitorder="big")
        return bytes(packed.tobytes())

    @staticmethod
    def _bytes_to_symbols5(prog: bytes) -> list[np.ndarray]:
        """Convert 8-bit witness program bytes to 5-bit LSB-first symbol vectors (zero-padded)."""
        if not prog:
            return []
        stream = np.unpackbits(np.frombuffer(prog, dtype=np.uint8), bitorder="big").astype(np.float32)
        pad_len = (-int(stream.shape[0])) % 5
        if pad_len:
            stream = np.concatenate([stream, np.zeros(pad_len, dtype=np.float32)])
        rows = stream.reshape(-1, 5)
        return [row[::-1].copy() for row in rows]

    # ------------------------------------------------------------------ neural GF(32) polymod passes
    def _bech32m_polymod_step(self, chk: np.ndarray, v_bits: np.ndarray) -> np.ndarray:
        """Single GF(32) Bech32/Bech32m polymod step strictly via shift -> polymod -> xor neural stages."""
        shift_out = self.bech32m_shift.run(np.concatenate([chk, v_bits]))
        shift_in = shift_out[:30]
        top = shift_out[30:35]
        gen_bits = self.bech32m_polymod.run(top)
        return self.bech32m_xor.run(np.concatenate([shift_in, gen_bits]))

    def _bech32m_polymod_run(self, symbol_bits_seq: list[np.ndarray]) -> np.ndarray:
        chk = self.bech32m_iv.copy()
        for v_bits in symbol_bits_seq:
            chk = self._bech32m_polymod_step(chk, v_bits)
        return chk

    def _bip380_polymod_step(self, chk: np.ndarray, v_bits: np.ndarray) -> np.ndarray:
        """Single GF(32) BIP-380 40-bit polymod step strictly via shift -> polymod -> xor neural stages."""
        shift_out = self.bip380_shift.run(np.concatenate([chk, v_bits]))
        shift_in = shift_out[:40]
        top = shift_out[40:45]
        gen_bits = self.bip380_polymod.run(top)
        return self.bip380_xor.run(np.concatenate([shift_in, gen_bits]))

    # ------------------------------------------------------------------ Bech32 / Bech32m decode & encode
    def decode_bech32(self, raw_str: str) -> dict[str, Any]:
        """Decode and checksum-verify a generic BIP-173 / BIP-350 string strictly via neural weight tensors."""
        start_passes = self.total_neural_passes()
        s = raw_str
        if not s or len(s) > 90:
            return {
                "valid": False,
                "error": "invalid_length",
                "in_weights": True,
                "ablate": self.ablate or "none",
                "neural_passes": self.total_neural_passes() - start_passes,
            }

        pos = s.rfind("1")
        if pos < 1 or pos + 7 > len(s):
            return {
                "valid": False,
                "error": "invalid_separator_position",
                "in_weights": True,
                "ablate": self.ablate or "none",
                "neural_passes": self.total_neural_passes() - start_passes,
            }

        hrp_raw = s[:pos]
        data_raw = s[pos + 1 :]

        saw_lower = False
        saw_upper = False
        hrp_hi: list[np.ndarray] = []
        hrp_lo: list[np.ndarray] = []
        hrp_norm_chars: list[str] = []

        for ch in hrp_raw:
            out = self.bech32m_hrp_char.run(self._char_to_bits8(ch))
            if float(out[10]) < 0.5:
                return {
                    "valid": False,
                    "error": "invalid_hrp_char",
                    "in_weights": True,
                    "ablate": self.ablate or "none",
                    "neural_passes": self.total_neural_passes() - start_passes,
                }
            if float(out[11]) > 0.5:
                saw_lower = True
            if float(out[12]) > 0.5:
                saw_upper = True
            hi_bits = out[0:5]
            lo_bits = out[5:10]
            hrp_hi.append(hi_bits)
            hrp_lo.append(lo_bits)
            # Reconstruct lowercase ASCII character directly from neural [lo[0..4], hi[0..1]]
            hrp_norm_chars.append(self._bits7_to_char(np.concatenate([lo_bits, hi_bits[0:2]])))

        data_bits: list[np.ndarray] = []
        for ch in data_raw:
            out = self.bech32m_char_decode.run(self._char_to_bits8(ch))
            if float(out[5]) < 0.5:
                return {
                    "valid": False,
                    "error": f"invalid_data_char:{ch}",
                    "in_weights": True,
                    "ablate": self.ablate or "none",
                    "neural_passes": self.total_neural_passes() - start_passes,
                }
            if float(out[6]) > 0.5:
                saw_lower = True
            if float(out[7]) > 0.5:
                saw_upper = True
            data_bits.append(out[0:5])

        if saw_lower and saw_upper:
            return {
                "valid": False,
                "error": "mixed_case",
                "in_weights": True,
                "ablate": self.ablate or "none",
                "neural_passes": self.total_neural_passes() - start_passes,
            }

        hrp_norm = "".join(hrp_norm_chars)
        chk = self._bech32m_polymod_run(hrp_hi + [_ZERO5] + hrp_lo + data_bits)
        flags = self.bech32m_verify_const.run(chk)
        is_bech32 = float(flags[0]) > 0.5
        is_bech32m = float(flags[1]) > 0.5

        if is_bech32 and not is_bech32m:
            spec = "bech32"
        elif is_bech32m and not is_bech32:
            spec = "bech32m"
        else:
            return {
                "valid": False,
                "error": "checksum_mismatch",
                "hrp": hrp_norm,
                "in_weights": True,
                "ablate": self.ablate or "none",
                "neural_passes": self.total_neural_passes() - start_passes,
            }

        payload_bits = data_bits[:-6]
        return {
            "valid": True,
            "spec": spec,
            "hrp": hrp_norm,
            "data": [self._bits5_to_int(b) for b in payload_bits],
            "data_bits": payload_bits,
            "in_weights": True,
            "ablate": self.ablate or "none",
            "neural_passes": self.total_neural_passes() - start_passes,
        }

    def encode_bech32(self, hrp: str, data_values: list[int], spec: str = "bech32") -> dict[str, Any]:
        """Encode HRP + 5-bit data values into Bech32 or Bech32m strictly via neural weight tensors."""
        start_passes = self.total_neural_passes()
        if spec not in ("bech32", "bech32m"):
            raise ValueError(f"Unsupported spec: {spec!r}")
        if not hrp:
            raise ValueError("HRP must be non-empty")

        hrp_hi: list[np.ndarray] = []
        hrp_lo: list[np.ndarray] = []
        hrp_norm_chars: list[str] = []
        for ch in hrp:
            out = self.bech32m_hrp_char.run(self._char_to_bits8(ch))
            if float(out[10]) < 0.5:
                raise ValueError(f"Invalid HRP character: {ch!r}")
            hi_bits = out[0:5]
            lo_bits = out[5:10]
            hrp_hi.append(hi_bits)
            hrp_lo.append(lo_bits)
            hrp_norm_chars.append(self._bits7_to_char(np.concatenate([lo_bits, hi_bits[0:2]])))

        data_bits: list[np.ndarray] = []
        for v in data_values:
            if not (0 <= int(v) <= 31):
                raise ValueError(f"5-bit value out of range: {v}")
            data_bits.append(self._uint_to_bits(int(v), 5))

        chk = self._bech32m_polymod_run(hrp_hi + [_ZERO5] + hrp_lo + data_bits + [_ZERO5] * 6)
        sel = np.array([1.0 if spec == "bech32m" else 0.0], dtype=np.float32)
        final_cs = self.bech32m_finalize.run(np.concatenate([chk, sel]))

        # Slice 30-bit finalized checksum into six 5-bit symbols MSB-first
        cs_symbols = [final_cs[25 - 5 * i : 30 - 5 * i] for i in range(6)]
        encoded_chars: list[str] = []
        for sym_bits in data_bits + cs_symbols:
            ascii_bits = self.bech32m_char_encode.run(sym_bits)
            encoded_chars.append(self._bits7_to_char(ascii_bits))

        hrp_norm = "".join(hrp_norm_chars)
        encoded = f"{hrp_norm}1{''.join(encoded_chars)}"
        if len(encoded) > 90:
            raise ValueError(f"Encoded Bech32 string exceeds 90 chars ({len(encoded)})")

        return {
            "encoded": encoded,
            "hrp": hrp_norm,
            "spec": spec,
            "in_weights": True,
            "ablate": self.ablate or "none",
            "neural_passes": self.total_neural_passes() - start_passes,
        }

    # ------------------------------------------------------------------ SegWit v0..v16 address verify & encode
    def verify_address(
        self,
        address: str,
        *,
        expected_hrp: str | None = None,
    ) -> dict[str, Any]:
        """Verify a SegWit v0 (Bech32) or v1..v16 (Bech32m) address strictly via neural weights."""
        start_passes = self.total_neural_passes()
        decoded = self.decode_bech32(address)
        if not decoded["valid"]:
            decoded["neural_passes"] = self.total_neural_passes() - start_passes
            return decoded

        hrp = decoded["hrp"]
        spec = decoded["spec"]
        data_bits: list[np.ndarray] = decoded["data_bits"]

        if expected_hrp is not None and hrp != expected_hrp.lower():
            return {
                "valid": False,
                "error": f"hrp_mismatch:{hrp}!={expected_hrp.lower()}",
                "hrp": hrp,
                "in_weights": True,
                "ablate": self.ablate or "none",
                "neural_passes": self.total_neural_passes() - start_passes,
            }

        if not data_bits:
            return {
                "valid": False,
                "error": "empty_witness_data",
                "hrp": hrp,
                "in_weights": True,
                "ablate": self.ablate or "none",
                "neural_passes": self.total_neural_passes() - start_passes,
            }

        witver = self._bits5_to_int(data_bits[0])
        if witver > 16:
            return {
                "valid": False,
                "error": f"invalid_witness_version:{witver}",
                "hrp": hrp,
                "in_weights": True,
                "ablate": self.ablate or "none",
                "neural_passes": self.total_neural_passes() - start_passes,
            }
        if (witver == 0 and spec != "bech32") or (witver > 0 and spec != "bech32m"):
            return {
                "valid": False,
                "error": f"spec_mismatch_for_v{witver}:{spec}",
                "hrp": hrp,
                "in_weights": True,
                "ablate": self.ablate or "none",
                "neural_passes": self.total_neural_passes() - start_passes,
            }

        prog = self._symbols5_to_bytes(data_bits[1:])
        if prog is None or not (2 <= len(prog) <= 40):
            return {
                "valid": False,
                "error": "invalid_witness_program",
                "hrp": hrp,
                "in_weights": True,
                "ablate": self.ablate or "none",
                "neural_passes": self.total_neural_passes() - start_passes,
            }
        if witver == 0 and len(prog) not in (20, 32):
            return {
                "valid": False,
                "error": "invalid_v0_program_length",
                "hrp": hrp,
                "in_weights": True,
                "ablate": self.ablate or "none",
                "neural_passes": self.total_neural_passes() - start_passes,
            }

        script_type = (
            "P2WPKH"
            if (witver == 0 and len(prog) == 20)
            else "P2WSH"
            if (witver == 0 and len(prog) == 32)
            else "P2TR"
            if (witver == 1 and len(prog) == 32)
            else f"WITNESS_V{witver}"
        )
        return {
            "valid": True,
            "spec": spec,
            "encoding": spec,
            "hrp": hrp,
            "chains": list(QWENCOIN_HRP_CHAINS.get(hrp, ())),
            "witness_version": witver,
            "witness_program_hex": prog.hex(),
            "script_type": script_type,
            "in_weights": True,
            "ablate": self.ablate or "none",
            "neural_passes": self.total_neural_passes() - start_passes,
        }

    def encode_address(self, hrp: str, witness_version: int, program: bytes | str) -> dict[str, Any]:
        """Encode a SegWit v0 (Bech32) or v1..v16 (Bech32m) address strictly via neural weights."""
        prog = bytes.fromhex(program) if isinstance(program, str) else bytes(program)
        if not (0 <= witness_version <= 16):
            raise ValueError(f"Invalid witness version: {witness_version}")
        if not (2 <= len(prog) <= 40):
            raise ValueError(f"Invalid witness program length: {len(prog)}")
        if witness_version == 0 and len(prog) not in (20, 32):
            raise ValueError(f"Witness v0 requires 20 or 32 byte program, got {len(prog)}")
        spec = "bech32" if witness_version == 0 else "bech32m"
        data_vals = [witness_version] + [self._bits5_to_int(b) for b in self._bytes_to_symbols5(prog)]
        res = self.encode_bech32(hrp, data_vals, spec=spec)
        return {
            "address": res["encoded"],
            "hrp": res["hrp"],
            "spec": spec,
            "witness_version": witness_version,
            "witness_program_hex": prog.hex(),
            "in_weights": True,
            "ablate": self.ablate or "none",
            "neural_passes": res["neural_passes"],
        }

    # ------------------------------------------------------------------ BIP-380 descriptor checksum verify & encode
    def _bip380_body_symbols(self, body: str) -> list[np.ndarray] | None:
        """Convert BIP-380 descriptor body to 5-bit symbol stream via neural char_decode & group_pack."""
        symbols: list[np.ndarray] = []
        grp_buf: list[np.ndarray] = []
        zero2 = np.zeros(2, dtype=np.float32)

        for ch in body:
            out = self.bip380_char_decode.run(self._char_to_bits8(ch))
            if float(out[7]) < 0.5:
                return None
            symbols.append(out[0:5])
            grp_buf.append(out[5:7])
            if len(grp_buf) == 3:
                pack_in = np.concatenate([grp_buf[0], grp_buf[1], grp_buf[2], self._uint_to_bits(3, 2)])
                symbols.append(self.bip380_group_pack.run(pack_in))
                grp_buf = []

        if len(grp_buf) == 1:
            pack_in = np.concatenate([grp_buf[0], zero2, zero2, self._uint_to_bits(1, 2)])
            symbols.append(self.bip380_group_pack.run(pack_in))
        elif len(grp_buf) == 2:
            pack_in = np.concatenate([grp_buf[0], grp_buf[1], zero2, self._uint_to_bits(2, 2)])
            symbols.append(self.bip380_group_pack.run(pack_in))

        return symbols

    def encode_descriptor(self, descriptor_body: str) -> dict[str, Any]:
        """Compute BIP-380 8-character descriptor checksum strictly via neural 40-bit GF(32) weights."""
        start_passes = self.total_neural_passes()
        body = descriptor_body.split("#", 1)[0]
        symbols = self._bip380_body_symbols(body)
        if symbols is None:
            return {
                "valid": False,
                "error": "invalid_descriptor_char",
                "in_weights": True,
                "ablate": self.ablate or "none",
                "neural_passes": self.total_neural_passes() - start_passes,
            }

        chk = self.bip380_iv.copy()
        for sym in symbols + [_ZERO5] * 8:
            chk = self._bip380_polymod_step(chk, sym)
        final_cs = self.bip380_finalize.run(chk)

        cs_chars: list[str] = []
        for i in range(8):
            sym5 = final_cs[35 - 5 * i : 40 - 5 * i]
            ascii7 = self.bech32m_char_encode.run(sym5)
            cs_chars.append(self._bits7_to_char(ascii7))
        checksum = "".join(cs_chars)
        return {
            "valid": True,
            "checksum": checksum,
            "descriptor": f"{body}#{checksum}",
            "in_weights": True,
            "ablate": self.ablate or "none",
            "neural_passes": self.total_neural_passes() - start_passes,
        }

    def verify_descriptor(self, descriptor: str) -> dict[str, Any]:
        """Verify a BIP-380 `body#checksum` descriptor strictly via neural 40-bit GF(32) weights."""
        start_passes = self.total_neural_passes()
        if "#" not in descriptor:
            return {
                "valid": False,
                "error": "missing_checksum_separator",
                "in_weights": True,
                "ablate": self.ablate or "none",
                "neural_passes": self.total_neural_passes() - start_passes,
            }
        parts = descriptor.split("#")
        if len(parts) != 2:
            return {
                "valid": False,
                "error": "multiple_hash_separators",
                "in_weights": True,
                "ablate": self.ablate or "none",
                "neural_passes": self.total_neural_passes() - start_passes,
            }
        body, given = parts
        if len(given) != 8:
            return {
                "valid": False,
                "error": "invalid_checksum_length",
                "in_weights": True,
                "ablate": self.ablate or "none",
                "neural_passes": self.total_neural_passes() - start_passes,
            }

        symbols = self._bip380_body_symbols(body)
        if symbols is None:
            return {
                "valid": False,
                "error": "invalid_descriptor_char",
                "in_weights": True,
                "ablate": self.ablate or "none",
                "neural_passes": self.total_neural_passes() - start_passes,
            }

        cs_symbols: list[np.ndarray] = []
        for ch in given:
            out = self.bech32m_char_decode.run(self._char_to_bits8(ch))
            # BIP-380 checksum alphabet is strictly lowercase bech32 charset
            if float(out[5]) < 0.5 or float(out[7]) > 0.5:
                return {
                    "valid": False,
                    "error": f"invalid_checksum_char:{ch}",
                    "in_weights": True,
                    "ablate": self.ablate or "none",
                    "neural_passes": self.total_neural_passes() - start_passes,
                }
            cs_symbols.append(out[0:5])

        chk = self.bip380_iv.copy()
        for sym in symbols + cs_symbols:
            chk = self._bip380_polymod_step(chk, sym)
        is_valid = float(self.bip380_verify_const.run(chk)[0]) > 0.5
        return {
            "valid": is_valid,
            "given_checksum": given,
            "error": "" if is_valid else "checksum_mismatch",
            "in_weights": True,
            "ablate": self.ablate or "none",
            "neural_passes": self.total_neural_passes() - start_passes,
        }


# ---------------------------------------------------------------------------
# Built-in ablation proof suite & CLI
# ---------------------------------------------------------------------------
DEFAULT_ABLATION_ADDRESSES: tuple[str, ...] = (
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
    "bc1ql7wmgrc4qnlcmuqvyg8nzg32wrj2dnh60u39hv",
    "bc1pzs38yjcf5t0p4j3l93fpwxl3hcru50hgv4kar27rx0wjrjpjj5zq690smc",
    "usd1ql7wmgrc4qnlcmuqvyg8nzg32wrj2dnh6s5xg5e",
    "cny1ql7wmgrc4qnlcmuqvyg8nzg32wrj2dnh6dhdu0a",
    "qleg21q676flud2rj5yayhnrzcea2n0jztfkjd0m9zlwy",
)

DEFAULT_ABLATION_DESCRIPTORS: tuple[str, ...] = (
    "pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)#gn28ywm7",
    "wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)#8zl0zxma",
)


def inspect_safetensors(circuit_path: Path | str) -> dict[str, Any]:
    """Inspect a compiled `bech32m-circuit.safetensors` file and verify alignment invariants."""
    reader = SafetensorsReader(circuit_path)
    names = reader.tensor_names()
    aligned_all = True
    for name in names:
        info = reader.tensor_info(name)
        abs_off = reader.data_offset + int(info["data_offsets"][0])
        if abs_off % 4 != 0:
            aligned_all = False
    stages_csv = reader.metadata.get("bech32m.stages", "")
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
        stage_summary[st] = {"width": w, "layers": nl, "predicates": preds, "nnz": nnz}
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


def run_ablation_proof(circuit_path: Path | str, ablate: str) -> dict[str, Any]:
    """Compare intact vs ablated neural circuit verification on canonical addresses & descriptors."""
    intact = Bech32mNeuralCircuit(circuit_path, ablate="")
    ablated = Bech32mNeuralCircuit(circuit_path, ablate=ablate)

    # Also synthesize jpy1q and lant1q from Qwencoin's canonical P2WPKH program strictly in intact weights
    qwen_p2wpkh = intact.verify_address("bc1ql7wmgrc4qnlcmuqvyg8nzg32wrj2dnh60u39hv")
    prog_hex = qwen_p2wpkh["witness_program_hex"]
    jpy_addr = intact.encode_address("jpy", 0, prog_hex)["address"]
    lant_addr = intact.encode_address("lant", 0, prog_hex)["address"]
    addresses = list(DEFAULT_ABLATION_ADDRESSES) + [jpy_addr, lant_addr]

    addr_results = []
    for addr in addresses:
        ok_intact = intact.verify_address(addr)["valid"]
        ok_ablated = ablated.verify_address(addr)["valid"]
        addr_results.append({"address": addr, "intact_valid": ok_intact, "ablated_valid": ok_ablated})

    desc_results = []
    for desc in DEFAULT_ABLATION_DESCRIPTORS:
        ok_intact = intact.verify_descriptor(desc)["valid"]
        ok_ablated = ablated.verify_descriptor(desc)["valid"]
        desc_results.append({"descriptor": desc, "intact_valid": ok_intact, "ablated_valid": ok_ablated})

    intact_passed = sum(1 for r in addr_results if r["intact_valid"]) + sum(
        1 for r in desc_results if r["intact_valid"]
    )
    ablated_passed = sum(1 for r in addr_results if r["ablated_valid"]) + sum(
        1 for r in desc_results if r["ablated_valid"]
    )
    total = len(addr_results) + len(desc_results)
    return {
        "ablate": ablate,
        "total_vectors": total,
        "intact_passed": intact_passed,
        "ablated_passed": ablated_passed,
        "ablation_failure_rate": 1.0 - (ablated_passed / total) if total else 0.0,
        "addresses": addr_results,
        "descriptors": desc_results,
    }


def main(argv: list[str] | None = None) -> int:
    here = Path(__file__).resolve().parent
    default_circuit = here / "bech32m-circuit.safetensors"

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--compile",
        action="store_true",
        help="Compile bech32m-circuit.safetensors from scratch",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=default_circuit,
        help="Output path for --compile (defaults to bech32m-circuit.safetensors alongside script)",
    )
    parser.add_argument(
        "--circuit",
        type=Path,
        default=default_circuit,
        help="Compiled safetensors circuit path for execution/inspection",
    )
    parser.add_argument(
        "--ablate",
        choices=("none", "polymod", "xor", "shift", "all"),
        default=None,
        help="Ablate selected neural step-predicate circuit weights (polymod|xor|shift|all)",
    )
    parser.add_argument("--verify", type=str, default=None, help="Verify a Bech32/Bech32m SegWit address")
    parser.add_argument("--decode", type=str, default=None, help="Decode a generic BIP-173/BIP-350 Bech32(m) string")
    parser.add_argument(
        "--encode-segwit",
        nargs=3,
        metavar=("HRP", "WITVER", "PROG_HEX"),
        default=None,
        help="Encode a SegWit address strictly via neural weight passes",
    )
    parser.add_argument("--verify-descriptor", type=str, default=None, help="Verify a BIP-380 descriptor#checksum")
    parser.add_argument("--encode-descriptor", type=str, default=None, help="Compute BIP-380 checksum for descriptor")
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

    if args.verify is not None:
        if not args.circuit.is_file():
            compile_circuit_safetensors(args.circuit)
        rt = Bech32mNeuralCircuit(args.circuit, ablate=ablate_mode)
        res = rt.verify_address(args.verify)
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 1

    if args.decode is not None:
        if not args.circuit.is_file():
            compile_circuit_safetensors(args.circuit)
        rt = Bech32mNeuralCircuit(args.circuit, ablate=ablate_mode)
        res = rt.decode_bech32(args.decode)
        res_pub = {k: v for k, v in res.items() if k != "data_bits"}
        print(json.dumps(res_pub, indent=2))
        return 0 if res["valid"] else 1

    if args.encode_segwit is not None:
        if not args.circuit.is_file():
            compile_circuit_safetensors(args.circuit)
        hrp, witver_s, prog_hex = args.encode_segwit
        rt = Bech32mNeuralCircuit(args.circuit, ablate=ablate_mode)
        res = rt.encode_address(hrp, int(witver_s), prog_hex)
        print(json.dumps(res, indent=2))
        return 0

    if args.verify_descriptor is not None:
        if not args.circuit.is_file():
            compile_circuit_safetensors(args.circuit)
        rt = Bech32mNeuralCircuit(args.circuit, ablate=ablate_mode)
        res = rt.verify_descriptor(args.verify_descriptor)
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 1

    if args.encode_descriptor is not None:
        if not args.circuit.is_file():
            compile_circuit_safetensors(args.circuit)
        rt = Bech32mNeuralCircuit(args.circuit, ablate=ablate_mode)
        res = rt.encode_descriptor(args.encode_descriptor)
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 1

    if args.ablate is not None and not did_action:
        if not args.circuit.is_file():
            compile_circuit_safetensors(args.circuit)
        report = run_ablation_proof(args.circuit, ablate_mode)
        print(json.dumps(report, indent=2))
        return 0

    if not did_action:
        stats = compile_circuit_safetensors(args.out)
        print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
