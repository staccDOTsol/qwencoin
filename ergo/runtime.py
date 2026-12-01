#!/usr/bin/env python3
"""Weight-Resident Qwencoin Runtime for Amazon Ergo (`Ergo-Qwencoin`).

Executes BOTH consensus circuits (plus baked `aichat.fyi` deterministic tables when present)
strictly from the model's own safetensors weights (`model-qwencoin-circuits.safetensors`)
with zero external cryptographic libraries:
  1. `sha256_bytes(data)` — 164 sparse predicate-step weight tensors (`sha256.*`, 0..120 bytes)
  2. `qwork_eval_header80(header80)` — 72 INT16 gated-MLP weight matrices
     (`qwork.v1.blk.{0..23}.{gate,up,down}.weight`) chained directly with `sha256_bytes`
     for exact Qwencoin Proof-of-Work evaluation (bit-identical to `exec/qwork.c`).
  3. Baked `qwencoin.aichat_fyi.*` deterministic weight tables (action routing catalog,
     mid-thought directive, chain constants, Bech32/Bech32m/BIP-380/Base58Check/CashAddr LUTs).
  4. Ergo native `<ctrl3>{"name":...,"arguments":...}<ctrl4>` tool bridge for live
     vLLM/SGLang/Bedrock deployments driving a Qwencoin node (`qwencoin-cli`, `ord`, `hashfun`).
"""
from __future__ import annotations

import json
import math
import re
import struct
from pathlib import Path
from typing import Any

import numpy as np

ST_DTYPE_TO_NP = {
    "F32": np.dtype("<f4"),
    "I32": np.dtype("<i4"),
    "I16": np.dtype("<i2"),
    "I64": np.dtype("<i8"),
    "U64": np.dtype("<u8"),
    "U8": np.dtype("u1"),
}

QWORK_MAGIC = b"QWRK1\x00\x00\x00"
_M64 = (1 << 64) - 1

ERGO_TOOL_CALL_RE = re.compile(r"<ctrl3>(\{.*?\})<ctrl4>", re.DOTALL)


def _rotl64(x: int, k: int) -> int:
    return ((x << k) | (x >> (64 - k))) & _M64


def _mix64(z: int) -> int:
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _M64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _M64
    return z ^ (z >> 31)


def _compact_bits_to_target(bits: int) -> int:
    exp = (bits >> 24) & 0xFF
    mant = bits & 0x007FFFFF
    if bits & 0x00800000:
        raise ValueError("Negative compact nBits target")
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def qwork_fnv64(buf: bytes | bytearray | memoryview) -> int:
    """FNV-1a 64-bit checksum over little-endian 64-bit words (matches `qwork_fnv64` in `exec/qwork.c`)."""
    words = np.frombuffer(buf, dtype="<u8")
    h = 0xCBF29CE484222325
    for v in words.tolist():
        h = ((h ^ v) * 0x100000001B3) & _M64
    return h


class SafetensorsReader:
    """Zero-dependency reader for standard Hugging Face `.safetensors` files with mmap view support."""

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

    def has_tensor(self, name: str) -> bool:
        return name in self.header and name != "__metadata__"

    def tensor_names(self) -> list[str]:
        return [k for k in self.header.keys() if k != "__metadata__"]

    def tensor_info(self, name: str) -> dict[str, Any]:
        return self.header[name]

    def read_raw(self, name: str) -> bytes:
        info = self.header[name]
        start, end = info["data_offsets"]
        if start < 0 or end < start or end > self.data_bytes:
            raise ValueError(f"Out-of-bounds offsets for tensor {name}: [{start}, {end}]")
        with self.path.open("rb") as f:
            f.seek(self.data_offset + start)
            raw = f.read(end - start)
        if len(raw) != end - start:
            raise ValueError(f"Short read for tensor {name}")
        return raw

    def read(self, name: str) -> np.ndarray:
        info = self.header[name]
        dt = ST_DTYPE_TO_NP[info["dtype"]]
        shape = tuple(int(d) for d in info["shape"])
        raw = self.read_raw(name)
        expected = math.prod(shape) * dt.itemsize
        if len(raw) != expected:
            raise ValueError(f"Byte length mismatch for {name}: {len(raw)} != {expected}")
        return np.frombuffer(raw, dtype=dt).reshape(shape).copy()

    def view(self, name: str) -> np.memmap:
        """Zero-copy read-only memmap view directly over the safetensors tensor payload."""
        info = self.header[name]
        dt = ST_DTYPE_TO_NP[info["dtype"]]
        shape = tuple(int(d) for d in info["shape"])
        start, end = info["data_offsets"]
        expected = math.prod(shape) * dt.itemsize
        if start < 0 or end - start != expected or end > self.data_bytes:
            raise ValueError(f"Invalid offsets/size for memmap tensor {name}")
        return np.memmap(self.path, dtype=dt, mode="r", offset=self.data_offset + start, shape=shape)


class _SparseStage:
    def __init__(
        self,
        reader: SafetensorsReader,
        stage: str,
        input_width: int,
        output_width: int,
        ablate: bool = False,
    ):
        prefix = f"sha256.{stage}"
        self.constants = reader.read(f"{prefix}.constants")
        self.read_idx = reader.read(f"{prefix}.read")
        self.width = int(self.constants.shape[0])
        if self.width != int(reader.metadata[f"{prefix}.width"]):
            raise ValueError(f"Metadata width mismatch for {prefix}")
        if self.width < input_width or self.width > 16384 or self.read_idx.shape[0] != output_width:
            raise ValueError(f"Invalid input/output widths for {prefix}")
        if not np.all((self.constants == 0.0) | (self.constants == 1.0)):
            raise ValueError(f"Non-binary constants in {prefix}")
        if np.any(self.constants[:input_width] != 0.0):
            raise ValueError(f"Non-zero input slot constant in {prefix}")
        if np.any((self.read_idx < 0) | (self.read_idx >= self.width)):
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
            if np.any((ix < 0) | (ix >= self.width)) or np.any((ds < 0) | (ds >= self.width)):
                raise ValueError(f"Out-of-bounds sparse index/dest in {key}")
            if not (np.all(np.isfinite(cf)) and np.all(np.isfinite(bs))):
                raise ValueError(f"Non-finite coefficient/bias in {key}")
            pr = np.repeat(np.arange(bs.shape[0], dtype=np.int32), counts)
            if ablate:
                # Same graph topology and routing; disable compiled predicate payload (matches fused.cpp).
                cf = np.zeros_like(cf)
                bs = np.full_like(bs, -0.5)
            self.layers.append((ix, pr, cf, bs, ds))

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
        return s[self.read_idx]


class ErgoQwencoinWeights:
    """In-weights SHA-256, QWork/1, and `aichat.fyi` evaluator loaded from `model-qwencoin-circuits.safetensors`."""

    ENVELOPE_WIDTH = 1081
    MAX_BYTES = 120

    def __init__(self, shard_path: Path | str, *, ablate: str = ""):
        if ablate not in ("", "all", "pad", "schedule", "round", "feed", "qwork"):
            raise ValueError(f"Invalid ablation selector: {ablate!r}")
        self.reader = SafetensorsReader(shard_path)
        self.ablate = ablate
        self.iv = self.reader.read("sha256.iv")
        if self.iv.shape != (256,) or not np.all((self.iv == 0.0) | (self.iv == 1.0)):
            raise ValueError("Invalid sha256.iv tensor")
        self.pad = _SparseStage(self.reader, "pad", 1084, 514, ablate in ("all", "pad"))
        self.schedule = _SparseStage(self.reader, "schedule", 128, 32, ablate in ("all", "schedule"))
        self.round = _SparseStage(self.reader, "round", 352, 256, ablate in ("all", "round"))
        self.feed = _SparseStage(self.reader, "feed", 512, 256, ablate in ("all", "feed"))
        self._rev = np.array([(i // 32) * 32 + 31 - (i % 32) for i in range(512)], dtype=np.int32)
        self._blocks = [np.eye(3, dtype=np.float32)[i] for i in range(3)]
        self._select = [np.eye(64, dtype=np.float32)[i] for i in range(64)]
        self._qwork_layers: list[tuple[np.ndarray, np.ndarray, np.ndarray]] | None = None
        self._bech32_cache: tuple[list[int], list[int], np.ndarray] | None = None

    def _load_qwork(self) -> list[tuple[np.ndarray, np.ndarray, np.ndarray]]:
        if self._qwork_layers is not None:
            return self._qwork_layers
        n_layers = int(self.reader.metadata.get("qwork.layers", "24"))
        n_dim = int(self.reader.metadata.get("qwork.n", "1024"))
        m_dim = int(self.reader.metadata.get("qwork.m", "3584"))
        ablate_qw = self.ablate in ("all", "qwork")
        layers: list[tuple[np.ndarray, np.ndarray, np.ndarray]] = []
        if ablate_qw:
            z_mn = np.zeros((m_dim, n_dim), dtype=np.int16)
            z_nm = np.zeros((n_dim, m_dim), dtype=np.int16)
            for _ in range(n_layers):
                layers.append((z_mn, z_mn, z_nm))
        else:
            for l in range(n_layers):
                g = self.reader.view(f"qwork.v1.blk.{l}.gate.weight")
                u = self.reader.view(f"qwork.v1.blk.{l}.up.weight")
                d = self.reader.view(f"qwork.v1.blk.{l}.down.weight")
                if g.shape != (m_dim, n_dim) or u.shape != (m_dim, n_dim) or d.shape != (n_dim, m_dim):
                    raise ValueError(f"Unexpected QWork matrix shapes at layer {l}")
                layers.append((g, u, d))
        self._qwork_layers = layers
        return layers

    def sha256_bytes(self, data: bytes) -> bytes:
        """Compute exact SHA-256 (0..120 bytes) strictly via the 164 sparse weight tensors."""
        n = len(data)
        if n > self.MAX_BYTES:
            raise ValueError(f"unsupported_length: {n} > {self.MAX_BYTES}")
        env = np.zeros(self.ENVELOPE_WIDTH, dtype=np.float32)
        for i, b in enumerate(data):
            for bit in range(8):
                env[i * 8 + bit] = float((b >> (7 - bit)) & 1)
        env[self.MAX_BYTES * 8 + n] = 1.0

        chain = self.iv.copy()
        for blk_sel in self._blocks:
            pbits = self.pad.run(np.concatenate([env, blk_sel]))
            valid = float(pbits[512])
            if valid == 0.0:
                continue
            reversed_bits = pbits[:512][self._rev]
            words = [reversed_bits[t * 32 : (t + 1) * 32] for t in range(16)]
            work = chain
            for t in range(64):
                if t >= 16:
                    w_in = np.concatenate([words[t - 16], words[t - 15], words[t - 7], words[t - 2]])
                    words.append(self.schedule.run(w_in))
                work = self.round.run(np.concatenate([work, words[t], self._select[t]]))
            cand = self.feed.run(np.concatenate([chain, work]))
            chain = chain + (cand - chain) * valid

        if self.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
            raise RuntimeError("Non-binary output bit in intact SHA-256 weight circuit")

        out = bytearray()
        for w_idx in range(8):
            word = 0
            seg = chain[w_idx * 32 : (w_idx + 1) * 32]
            for bit in range(32):
                if seg[bit] > 0.5:
                    word |= 1 << bit
            out.extend(word.to_bytes(4, "big"))
        return bytes(out)

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_bytes(data).hex()

    def double_sha256_bytes(self, data: bytes) -> bytes:
        """Compute exact SHA-256d (0..120 bytes) strictly via the sparse weight tensors."""
        return self.sha256_bytes(self.sha256_bytes(data))

    def merkle_step_bytes(self, left32: bytes, right32: bytes) -> bytes:
        """Compute exact 64-byte Merkle parent SHA-256d(left || right) strictly in weights."""
        if len(left32) != 32 or len(right32) != 32:
            raise ValueError(f"Expected two 32-byte hashes, got {len(left32)} and {len(right32)}")
        return self.double_sha256_bytes(left32 + right32)

    @staticmethod
    def _xoshiro256ss_expand(seed32: bytes, nonce: int, n: int = 1024) -> np.ndarray:
        """Exact match to `qwork_expand` in `exec/qwork.c` and `hashformer/work.py`."""
        if len(seed32) != 32:
            raise ValueError(f"Expected 32-byte seed, got {len(seed32)}")
        if n <= 0 or n % 64 != 0:
            raise ValueError(f"Expected positive multiple of 64 for n, got {n}")
        w = struct.unpack("<4Q", seed32)
        nonce32 = int(nonce) & 0xFFFFFFFF
        a = w[0] ^ ((nonce32 << 32) | nonce32)
        s = [
            _mix64(a),
            _mix64((w[1] + a) & _M64),
            _mix64(w[2] ^ _rotl64(a, 21)),
            _mix64((w[3] + _rotl64(a, 42)) & _M64),
        ]
        if not (s[0] | s[1] | s[2] | s[3]):
            s[0] = 1
        x = np.empty(n, dtype=np.int32)
        for word_idx in range(n // 64):
            r = (_rotl64((s[1] * 5) & _M64, 7) * 9) & _M64
            t = (s[1] << 17) & _M64
            s[2] ^= s[0]
            s[3] ^= s[1]
            s[1] ^= s[2]
            s[0] ^= s[3]
            s[2] ^= t
            s[3] = _rotl64(s[3], 45)
            base = 64 * word_idx
            for b in range(64):
                x[base + b] = 1 if ((r >> b) & 1) else -1
        return x

    def qwork_eval_raw(self, h0: bytes, nonce: int) -> bytes:
        """Evaluate the 24-layer INT16 QWork/1 pass in exact int32 arithmetic -> 32 folded bytes."""
        n_dim = int(self.reader.metadata.get("qwork.n", "1024"))
        x = self._xoshiro256ss_expand(h0, nonce, n=n_dim)
        for g, u, d in self._load_qwork():
            # Strict > 0 matches `exec/qwork.c`: sgn(v) = +1 if v > 0 else -1 (exact 0 -> -1).
            # Worst-case row L1 bound across qwork.bin is 302,002 << 2^31 - 1 (exact in int32).
            ag = np.where((g.astype(np.int32) @ x) > 0, 1, -1).astype(np.int32)
            au = np.where((u.astype(np.int32) @ x) > 0, 1, -1).astype(np.int32)
            a = ag * au
            x = np.where((d.astype(np.int32) @ a) > 0, 1, -1).astype(np.int32)
        bits = (x > 0).astype(np.uint8)
        packed = np.packbits(bits, bitorder="little")  # 128 bytes
        folded = np.bitwise_xor.reduce(packed.reshape(-1, 32), axis=0)
        return bytes(folded)

    def qwork_eval_header80(self, header80: bytes) -> bytes:
        """Evaluate canonical Qwencoin PoW digest strictly using weight-resident SHA-256 + QWork/1."""
        if len(header80) != 80:
            raise ValueError(f"Expected 80-byte header, got {len(header80)}")
        h0 = self.double_sha256_bytes(header80[:76] + b"\x00\x00\x00\x00")
        nonce = struct.unpack("<I", header80[76:80])[0]
        folded = self.qwork_eval_raw(h0, nonce)
        xored = bytes(folded[i] ^ h0[i] for i in range(32))
        return self.sha256_bytes(xored)

    def verify_pow_header80(self, header80: bytes, bits_hex: str = "") -> dict[str, Any]:
        """Evaluate QWork/1 PoW and verify against compact nBits target strictly in weights."""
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
            "in_weights": True,
        }

    # ------------------------------------------------------------------ baked aichat.fyi weight tables
    def has_aichat_fyi_tables(self) -> bool:
        return self.reader.has_tensor("qwencoin.aichat_fyi.actions.utf8")

    def aichat_fyi_actions(self) -> dict[str, Any]:
        """Decode the baked `aichat.fyi` action catalog straight from `qwencoin.aichat_fyi.actions.utf8`."""
        return json.loads(self.reader.read_raw("qwencoin.aichat_fyi.actions.utf8").decode("utf-8"))

    def aichat_fyi_mid_thought_prompt(self) -> str:
        """Decode the baked mid-thought active-use directive straight from weights."""
        return self.reader.read_raw("qwencoin.aichat_fyi.mid_thought_prompt.utf8").decode("utf-8")

    def aichat_fyi_chain_params(self) -> dict[str, int]:
        """Decode canonical Qwencoin/`aichat.fyi` consensus constants from `chain_params.u64`."""
        vals = self.reader.read("qwencoin.aichat_fyi.chain_params.u64").tolist()
        names = self.reader.metadata["qwencoin.aichat_fyi.chain_params_names"].split(",")
        return {k: int(v) for k, v in zip(names, vals)}

    def verify_bech32_weights(self, address: str) -> dict[str, Any]:
        """Verify a Bech32/Bech32m address strictly from baked `bech32_gen.u64`/`consts`/`rev_lut` tensors."""
        if self._bech32_cache is None:
            gen = [int(x) for x in self.reader.read("qwencoin.aichat_fyi.bech32_gen.u64").tolist()]
            consts = [int(x) for x in self.reader.read("qwencoin.aichat_fyi.bech32_consts.u64").tolist()]
            rev_lut = self.reader.read("qwencoin.aichat_fyi.bech32_rev_lut.i32")
            self._bech32_cache = (gen, consts, rev_lut)
        gen, consts, rev_lut = self._bech32_cache

        addr = address.strip()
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

    def reconstruct_qwork_bin(self) -> bytes:
        """Losslessly reconstruct canonical `qwork.bin` byte-for-byte from the safetensors shard."""
        layers = int(self.reader.metadata["qwork.layers"])
        n_dim = int(self.reader.metadata["qwork.n"])
        m_dim = int(self.reader.metadata["qwork.m"])
        out = bytearray(struct.pack("<8s4I", QWORK_MAGIC, layers, n_dim, m_dim, 0))
        for layer in range(layers):
            for role in ("gate", "up", "down"):
                out.extend(self.reader.read_raw(f"qwork.v1.blk.{layer}.{role}.weight"))
        return bytes(out)

    @staticmethod
    def format_ergo_tool_response(result: dict[str, Any]) -> str:
        """Format a tool execution result into Ergo's native `CodeExecutor<ctrl0>...<ctrl100>` turn."""
        payload = json.dumps(result, separators=(",", ":"), ensure_ascii=False)
        return f"CodeExecutor<ctrl0>{payload}<ctrl100>"

    def handle_ergo_tool_calls(self, assistant_text: str) -> list[dict[str, Any]]:
        """Parse Ergo `<ctrl3>{...}<ctrl4>` tool calls and execute weight-resident calls."""
        results: list[dict[str, Any]] = []
        for m in ERGO_TOOL_CALL_RE.finditer(assistant_text):
            call = json.loads(m.group(1))
            name = call.get("name")
            args = call.get("arguments") or {}
            if name == "sha256":
                raw = bytes.fromhex(str(args["hex"]))
                results.append({"name": "sha256", "digest": self.sha256_hex(raw), "in_weights": True})
            elif name == "double_sha256":
                raw = bytes.fromhex(str(args["hex"]))
                dig = self.double_sha256_bytes(raw)
                results.append(
                    {"name": "double_sha256", "digest": dig.hex(), "display": dig[::-1].hex(), "in_weights": True}
                )
            elif name == "merkle_step":
                left = bytes.fromhex(str(args["left_hex"]))
                right = bytes.fromhex(str(args["right_hex"]))
                parent = self.merkle_step_bytes(left, right)
                results.append(
                    {"name": "merkle_step", "parent": parent.hex(), "parent_display": parent[::-1].hex(), "in_weights": True}
                )
            elif name == "qwork_eval":
                hdr = bytes.fromhex(str(args["header80_hex"]))
                dig = self.qwork_eval_header80(hdr)
                results.append(
                    {
                        "name": "qwork_eval",
                        "powhash": dig.hex(),
                        "powhash_display": dig[::-1].hex(),
                        "in_weights": True,
                    }
                )
            elif name == "verify_pow":
                hdr = bytes.fromhex(str(args["header80_hex"]))
                res = self.verify_pow_header80(hdr, str(args.get("bits_hex") or ""))
                results.append({"name": "verify_pow", **res})
            elif name == "verify_bech32" and self.has_aichat_fyi_tables():
                res = self.verify_bech32_weights(str(args["address"]))
                results.append({"name": "verify_bech32", **res})
        return results
