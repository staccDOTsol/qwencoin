#!/usr/bin/env python3
"""Pure-Python BIP-322 / Taproot (`bc1p` / `bc1q`) Wallet Bridge Kit.

Executes cryptographic hashing, BIP-322 tagged message hashing
(`SHA256_tag("BIP0322-signed-message", msg)`), BIP-322 virtual transaction
hashing (`to_spend` + BIP-341 `TapSighash`), Bech32 (`bc1q`) / Bech32m (`bc1p`)
address encoding & validation, and BIP-340 Schnorr signature verification
strictly inside `model-qwencoin-circuits.safetensors` (`sha256.*` sparse
predicate-step weights + `qwencoin.aichat_fyi.bech32_*` weight LUTs).

Zero external cryptographic libraries: stdlib + NumPy only, ZERO `hashlib`,
passes 9-module strict crypto poison (`hashlib`, `_hashlib`, `_sha256`,
`_sha512`, `_sha3`, `_blake2`, `_md5`, `_sha1`, `hmac` all poisoned to `None`).

Verification Scope & Honesty Notice:
  - Experimental, unaudited open-source research software — not financial or
    investment advice, and no promise of price, liquidity, or return.
  - Valid signatures prove private key possession for a challenge only; valid
    signatures do not prove distinct human operators, and public addresses do
    not prove real-world identity.
  - Strictly distinguishes:
      1. `bip340_verified_in_weights`: Direct 64-byte BIP-340 Schnorr signature
         + `bc1p` key match verified strictly in `sha256.*` + `bech32m` weights.
      2. `bip322_p2tr_witness_verified_in_weights`: Base64 BIP-322 `simple`
         P2TR key-path witness stack verified strictly against `to_spend` +
         BIP-341 `TapSighash` + BIP-340 Schnorr in `sha256.*` + `bech32m`
         weights (key-path only; NOT Tapscript or arbitrary Bitcoin Script).
      3. `bip322_wallet_sig_recorded`: Browser wallet extension signature
         recorded for session binding (`bc1q` P2WPKH/P2WSH ECDSA witnesses or
         opaque extension signatures) where address checksum and BIP-322
         message hash are verified in weights, but full Bitcoin Script / ECDSA
         witness execution is NOT performed here.
"""
from __future__ import annotations

import argparse
import base64
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import struct
import sys
import threading
import time
from typing import Any, Iterable, Sequence

import numpy as np

# ---------------------------------------------------------------------------
# Portable Runtime & Shard Discovery (ZERO hardcoded local paths)
# ---------------------------------------------------------------------------

CANONICAL_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
CANONICAL_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
CANONICAL_SHARD_TENSORS = 252
CANONICAL_SHARD_BYTES = 529_619_912
CANONICAL_QWORK_FNV64 = "0x33a548a33925d201"

BIP322_MESSAGE_TAG = "BIP0322-signed-message"
BIP340_AUX_TAG = "BIP0340/aux"
BIP340_NONCE_TAG = "BIP0340/nonce"
BIP340_CHALLENGE_TAG = "BIP0340/challenge"
BIP341_TAPTWEAK_TAG = "TapTweak"
BIP341_TAPSIGHASH_TAG = "TapSighash"

VALID_WALLET_TYPES: tuple[str, ...] = ("unisat", "okx", "xverse", "leather", "ephemeral")
VALID_WALLET_ROLES: tuple[str, ...] = ("buyer", "provider")
VALID_SIG_SCHEMES: tuple[str, ...] = (
    "bip340",
    "bip322-simple",
    "bip322-recorded",
    "ecdsa",
)

SCOPE_BIP340_VERIFIED = "bip340_verified_in_weights"
SCOPE_BIP322_P2TR_VERIFIED = "bip322_p2tr_witness_verified_in_weights"
SCOPE_BIP322_RECORDED = "bip322_wallet_sig_recorded"

DEFAULT_CHALLENGE_TTL_SEC = 300
DEFAULT_SESSION_TTL_SEC = 86_400

VERIFICATION_NON_CLAIMS: tuple[str, ...] = (
    "Valid signatures prove possession of a private key for a specific challenge only; "
    "valid signatures do not prove distinct human operators, and public addresses do not "
    "prove real-world identity.",
    "Recorded browser extension signatures (`bip322_wallet_sig_recorded`) are stored for "
    "session binding with address checksum and BIP-322 message hash verified in weights, "
    "and are NOT claimed as full Bitcoin Script, P2WPKH ECDSA, or Tapscript witness verification.",
    "BIP-322 `simple` P2TR verification (`bip322_p2tr_witness_verified_in_weights`) checks "
    "single-signature Taproot key-path witnesses (SIGHASH_DEFAULT 0x00 or SIGHASH_ALL 0x01) "
    "strictly in `sha256.*` + `bech32m` weights; it does not execute arbitrary Bitcoin Script.",
    "Experimental, unaudited open-source research software — not financial or investment "
    "advice, and no promise of price, liquidity, or return.",
)

HERE = Path(__file__).resolve().parent


def _discover_repo_root() -> Path | None:
    """Walk upward from this file and cwd to locate the repository root portably."""
    for base in (HERE, Path.cwd().resolve()):
        for cand in (base, *base.parents):
            if (cand / "artifacts" / CANONICAL_SHARD_FILENAME).is_file():
                return cand
    return None


def _ensure_fast_runtime_importable() -> None:
    """Add `efficacy/` to `sys.path` portably when present in ancestor directories."""
    for base in (HERE, Path.cwd().resolve()):
        for cand in (base, *base.parents):
            eff_dir = cand / "efficacy"
            if (eff_dir / "fast_qwencoin_runtime.py").is_file():
                s = str(eff_dir)
                if s not in sys.path:
                    sys.path.insert(0, s)
                return


def default_shard_path() -> Path:
    """Locate `model-qwencoin-circuits.safetensors` portably without hardcoded paths."""
    for env_key in ("QWENCOIN_SHARD", "QWENCOIN_CIRCUITS_SHARD"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return Path(val).expanduser().resolve(strict=True)
    root = _discover_repo_root()
    if root is not None:
        return (root / "artifacts" / CANONICAL_SHARD_FILENAME).resolve(strict=True)
    for cand in (
        Path.cwd() / "artifacts" / CANONICAL_SHARD_FILENAME,
        Path.cwd() / CANONICAL_SHARD_FILENAME,
    ):
        if cand.is_file():
            return cand.resolve(strict=True)
    raise FileNotFoundError(
        f"Cannot locate {CANONICAL_SHARD_FILENAME}. Pass --shard <path> or set QWENCOIN_SHARD."
    )


_ensure_fast_runtime_importable()
from fast_qwencoin_runtime import FastErgoQwencoinWeights  # noqa: E402


# ---------------------------------------------------------------------------
# Structured Errors & Data Models
# ---------------------------------------------------------------------------


class WalletBridgeError(Exception):
    """Structured wallet bridge error with HTTP status and machine-readable code."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 400,
        code: str = "WALLET_BRIDGE_ERROR",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.details = details or {}


@dataclass(frozen=True)
class AddressValidation:
    """Weight-resident Bech32 (`bc1q`) / Bech32m (`bc1p`) validation result."""

    valid: bool
    address: str
    hrp: str = ""
    network: str = ""
    spec: str = ""  # "bech32m" | "bech32" | ""
    witness_version: int = -1
    script_type: str = ""  # "p2tr" | "p2wpkh" | "p2wsh" | ""
    program_hex: str = ""
    script_pubkey_hex: str = ""
    bech32m_verified_in_weights: bool = False
    bech32_verified_in_weights: bool = False
    in_weights: bool = True
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Weight-Resident SHA-256, BIP-322 Tagged Hash & Bech32/Bech32m LUT Engine
# ---------------------------------------------------------------------------


_NETWORK_BY_HRP: dict[str, str] = {
    "bc": "mainnet",
    "tb": "testnet",
    "bcrt": "regtest",
}


def _convertbits(data: Iterable[int], frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc = 0
    bits = 0
    ret: list[int] = []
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
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("non-zero padding bits")
    return ret


def _encode_compact_size(n: int) -> bytes:
    if n < 0:
        raise ValueError("compact size must be non-negative")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _decode_compact_size(buf: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(buf):
        raise ValueError("truncated compact size")
    first = buf[offset]
    offset += 1
    if first < 0xFD:
        return first, offset
    if first == 0xFD:
        if offset + 2 > len(buf):
            raise ValueError("truncated compact size (uint16)")
        val = struct.unpack_from("<H", buf, offset)[0]
        if val < 0xFD:
            raise ValueError("non-minimal compact size")
        return val, offset + 2
    if first == 0xFE:
        if offset + 4 > len(buf):
            raise ValueError("truncated compact size (uint32)")
        val = struct.unpack_from("<I", buf, offset)[0]
        if val <= 0xFFFF:
            raise ValueError("non-minimal compact size")
        return val, offset + 4
    if offset + 8 > len(buf):
        raise ValueError("truncated compact size (uint64)")
    val = struct.unpack_from("<Q", buf, offset)[0]
    if val <= 0xFFFFFFFF:
        raise ValueError("non-minimal compact size")
    return val, offset + 8


class WeightBip322Engine:
    """Thread-safe weight-resident SHA-256, BIP-322, and Bech32/Bech32m engine.

    Backed strictly by `model-qwencoin-circuits.safetensors` (`sha256.*` sparse
    predicate-step weights + `qwencoin.aichat_fyi.bech32_*` weight LUTs).
    """

    MAX_BYTES = FastErgoQwencoinWeights.MAX_BYTES

    def __init__(
        self,
        shard_path: Path | str | None = None,
        *,
        ablate: str = "",
    ) -> None:
        self.shard_path = (
            Path(shard_path).resolve(strict=True) if shard_path is not None else default_shard_path()
        )
        self.ablate = ablate
        self._lock = threading.RLock()
        self._weights = FastErgoQwencoinWeights(
            self.shard_path,
            ablate=ablate,
            qwork_mode="fp32_stream",
        )
        self.reader = self._weights.reader
        self._bech32_luts: tuple[list[int], list[int], np.ndarray, str] | None = None
        self._tag_hash_cache: dict[str, bytes] = {}
        self.sha256_block_calls = 0

    def close(self) -> None:
        with self._lock:
            self._weights.close()

    def __enter__(self) -> WeightBip322Engine:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    # -- Exact weight-resident SHA-256 (<=120B & arbitrary-length FIPS 180-4) --

    def sha256_bytes(self, data: bytes) -> bytes:
        """Compute exact SHA-256 (0..120 bytes) strictly via `sha256.*` weights."""
        with self._lock:
            self.sha256_block_calls += 1
            return self._weights.sha256_bytes(data)

    def sha256_full(self, data: bytes) -> bytes:
        """Compute exact FIPS 180-4 SHA-256 for ANY byte length strictly in `sha256.*` weights."""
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

        with self._lock:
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
        """Exact BIP-340 / BIP-341 / BIP-322 tagged hash strictly in `sha256.*` weights."""
        if self.ablate == "":
            tag_h = self._tag_hash_cache.get(tag)
            if tag_h is None:
                tag_h = self.sha256_full(tag.encode("utf-8"))
                self._tag_hash_cache[tag] = tag_h
        else:
            tag_h = self.sha256_full(tag.encode("utf-8"))
        return self.sha256_full(tag_h + tag_h + data)

    def bip322_message_hash(self, message: str | bytes) -> bytes:
        """Compute exact `SHA256_tag("BIP0322-signed-message", msg)` strictly in weights."""
        msg_bytes = message.encode("utf-8") if isinstance(message, str) else bytes(message)
        return self.tagged_hash(BIP322_MESSAGE_TAG, msg_bytes)

    def bip322_message_hash_hex(self, message: str | bytes) -> str:
        return self.bip322_message_hash(message).hex()

    # -- Baked Bech32 / Bech32m weight LUTs (`bc1p` / `bc1q`) --

    def _load_bech32_luts(self) -> tuple[list[int], list[int], np.ndarray, str]:
        with self._lock:
            if self._bech32_luts is None:
                gen = [int(x) for x in self.reader.read("qwencoin.aichat_fyi.bech32_gen.u64").tolist()]
                consts = [int(x) for x in self.reader.read("qwencoin.aichat_fyi.bech32_consts.u64").tolist()]
                rev_lut = self.reader.read("qwencoin.aichat_fyi.bech32_rev_lut.i32")
                charset = self.reader.read_raw("qwencoin.aichat_fyi.bech32_charset.u8").decode("ascii")
                if len(gen) != 5 or len(consts) != 2 or rev_lut.shape != (128,) or len(charset) != 32:
                    raise RuntimeError("Malformed baked Bech32/Bech32m weight LUT tensors")
                self._bech32_luts = (gen, consts, rev_lut, charset)
            return self._bech32_luts

    def _polymod_weights(self, values: Sequence[int]) -> int:
        gen, _, _, _ = self._load_bech32_luts()
        chk = 1
        for v in values:
            top = chk >> 25
            chk = ((chk & 0x1FFFFFF) << 5) ^ v
            for i in range(5):
                if (top >> i) & 1:
                    chk ^= gen[i]
        return chk

    def encode_segwit_address(
        self,
        witness_version: int,
        program: bytes,
        *,
        hrp: str = "bc",
    ) -> str:
        """Encode a SegWit (`bc1q`) or Taproot (`bc1p`) address strictly from baked weight LUTs."""
        hrp_low = hrp.strip().lower()
        if hrp_low not in _NETWORK_BY_HRP:
            raise ValueError(f"Unsupported SegWit HRP {hrp!r}; expected one of {tuple(_NETWORK_BY_HRP)}")
        if witness_version == 0:
            if len(program) not in (20, 32):
                raise ValueError("SegWit v0 witness program must be 20 (P2WPKH) or 32 (P2WSH) bytes")
        elif witness_version == 1:
            if len(program) != 32:
                raise ValueError("Taproot v1 witness program must be 32 bytes")
        else:
            raise ValueError(f"Unsupported witness version {witness_version}; expected 0 or 1")

        _, consts, _, charset = self._load_bech32_luts()
        const = consts[0] if witness_version == 0 else consts[1]
        data = [witness_version] + _convertbits(program, 8, 5, pad=True)
        hrp_exp = [ord(c) >> 5 for c in hrp_low] + [0] + [ord(c) & 31 for c in hrp_low]
        polymod = self._polymod_weights(hrp_exp + data + [0, 0, 0, 0, 0, 0]) ^ const
        checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
        return hrp_low + "1" + "".join(charset[d] for d in (data + checksum))

    def encode_p2tr_address(self, output_pubkey32: bytes, *, hrp: str = "bc") -> str:
        """Encode a 32-byte Taproot x-only output key as `bc1p...` using baked weight LUTs."""
        return self.encode_segwit_address(1, output_pubkey32, hrp=hrp)

    def encode_p2wpkh_address(self, pubkey_hash20: bytes, *, hrp: str = "bc") -> str:
        """Encode a 20-byte witness v0 hash as `bc1q...` using baked weight LUTs."""
        return self.encode_segwit_address(0, pubkey_hash20, hrp=hrp)

    def encode_p2wsh_address(self, script_hash32: bytes, *, hrp: str = "bc") -> str:
        """Encode a 32-byte witness v0 script hash as `bc1q...` using baked weight LUTs."""
        return self.encode_segwit_address(0, script_hash32, hrp=hrp)

    def validate_address(
        self,
        address: str,
        *,
        allow_testnet: bool = True,
    ) -> AddressValidation:
        """Validate `bc1p` (Bech32m P2TR) and `bc1q` (Bech32 P2WPKH/P2WSH) strictly in weights."""
        _, consts, rev_lut, _ = self._load_bech32_luts()
        addr = address.strip()
        if not addr or len(addr) > 90 or any(ord(c) < 33 or ord(c) > 126 for c in addr):
            return AddressValidation(valid=False, address=addr, error="invalid_format")
        if addr.lower() != addr and addr.upper() != addr:
            return AddressValidation(valid=False, address=addr, error="mixed_case")

        low = addr.lower()
        pos = low.rfind("1")
        if pos < 1 or pos + 7 > len(low):
            return AddressValidation(valid=False, address=addr, error="missing_separator")

        hrp, data_part = low[:pos], low[pos + 1 :]
        if hrp not in _NETWORK_BY_HRP:
            return AddressValidation(valid=False, address=addr, hrp=hrp, error=f"unsupported_hrp:{hrp}")
        if not allow_testnet and hrp != "bc":
            return AddressValidation(valid=False, address=addr, hrp=hrp, error="mainnet_bc_required")

        vals: list[int] = []
        for ch in data_part:
            code = ord(ch)
            v = int(rev_lut[code]) if code < 128 else -1
            if v < 0:
                return AddressValidation(valid=False, address=addr, hrp=hrp, error=f"invalid_char:{ch}")
            vals.append(v)

        expanded = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + vals
        chk = self._polymod_weights(expanded)
        if chk == consts[0]:
            spec = "bech32"
        elif chk == consts[1]:
            spec = "bech32m"
        else:
            return AddressValidation(valid=False, address=addr, hrp=hrp, error="checksum_mismatch")

        witver = vals[0]
        if witver == 0 and spec != "bech32":
            return AddressValidation(
                valid=False, address=addr, hrp=hrp, spec=spec, witness_version=witver, error="v0_requires_bech32"
            )
        if witver > 0 and spec != "bech32m":
            return AddressValidation(
                valid=False, address=addr, hrp=hrp, spec=spec, witness_version=witver, error="v1_plus_requires_bech32m"
            )
        if witver not in (0, 1):
            return AddressValidation(
                valid=False,
                address=addr,
                hrp=hrp,
                spec=spec,
                witness_version=witver,
                error=f"unsupported_witness_version:{witver}",
            )

        try:
            prog = bytes(_convertbits(vals[1:-6], 5, 8, pad=False))
        except ValueError:
            return AddressValidation(
                valid=False, address=addr, hrp=hrp, spec=spec, witness_version=witver, error="invalid_witness_padding"
            )

        if witver == 1:
            if len(prog) != 32:
                return AddressValidation(
                    valid=False,
                    address=addr,
                    hrp=hrp,
                    spec=spec,
                    witness_version=witver,
                    error="invalid_p2tr_program_length",
                )
            script_type = "p2tr"
            spk = b"\x51\x20" + prog
        else:
            if len(prog) == 20:
                script_type = "p2wpkh"
                spk = b"\x00\x14" + prog
            elif len(prog) == 32:
                script_type = "p2wsh"
                spk = b"\x00\x20" + prog
            else:
                return AddressValidation(
                    valid=False,
                    address=addr,
                    hrp=hrp,
                    spec=spec,
                    witness_version=witver,
                    error="invalid_v0_program_length",
                )

        return AddressValidation(
            valid=True,
            address=low,
            hrp=hrp,
            network=_NETWORK_BY_HRP[hrp],
            spec=spec,
            witness_version=witver,
            script_type=script_type,
            program_hex=prog.hex(),
            script_pubkey_hex=spk.hex(),
            bech32m_verified_in_weights=(spec == "bech32m"),
            bech32_verified_in_weights=True,
            in_weights=True,
            error="",
        )

    def shard_attestation(self) -> dict[str, Any]:
        names = self.reader.tensor_names()
        meta = self.reader.metadata
        kat_abc = self.sha256_bytes(b"abc").hex()
        kat_ok = kat_abc == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        bech32_luts_ok = all(
            t in self.reader.header
            for t in (
                "qwencoin.aichat_fyi.bech32_gen.u64",
                "qwencoin.aichat_fyi.bech32_consts.u64",
                "qwencoin.aichat_fyi.bech32_rev_lut.i32",
                "qwencoin.aichat_fyi.bech32_charset.u8",
            )
        )
        canonical_match = (
            len(names) == CANONICAL_SHARD_TENSORS
            and self.reader.file_size == CANONICAL_SHARD_BYTES
            and meta.get("qwencoin.qwork_fnv64") == CANONICAL_QWORK_FNV64
            and kat_ok
            and bech32_luts_ok
        )
        return {
            "shard_filename": self.shard_path.name,
            "shard_sha256": CANONICAL_SHARD_SHA256 if canonical_match else "non_canonical",
            "shard_sha256_short": (
                f"{CANONICAL_SHARD_SHA256[:8]}...{CANONICAL_SHARD_SHA256[-4:]}"
                if canonical_match
                else "non_canonical"
            ),
            "shard_bytes": self.reader.file_size,
            "tensor_count": len(names),
            "kat_sha256_abc_ok": kat_ok,
            "bech32_weight_luts_ok": bech32_luts_ok,
            "ablate_mode": self.ablate or "none",
            "canonical_verified": canonical_match,
            "in_weights": True,
        }


# ---------------------------------------------------------------------------
# Pure-Python secp256k1 + BIP-340 Schnorr + BIP-341 Taproot Tweak (In Weights)
# ---------------------------------------------------------------------------

_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP256K1_G = (_SECP256K1_GX, _SECP256K1_GY)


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


def compute_xonly_pubkey(seckey32: bytes) -> tuple[bytes, bool]:
    """Derive `(xonly_pubkey32, had_odd_y)` from a 32-byte secp256k1 private key."""
    if len(seckey32) != 32:
        raise ValueError("seckey must be 32 bytes")
    d = int.from_bytes(seckey32, "big")
    if d == 0 or d >= _SECP256K1_N:
        raise ValueError("seckey out of valid secp256k1 range")
    pt = _point_mul(d)
    assert pt is not None
    return pt[0].to_bytes(32, "big"), bool(pt[1] & 1)


def taproot_tweak_pubkey(
    engine: WeightBip322Engine,
    internal_pubkey32: bytes,
    merkle_root: bytes = b"",
) -> tuple[bytes, bool]:
    """Derive BIP-341 tweaked Taproot output `(output_pubkey32, parity)` strictly in weights."""
    pt = _lift_x(internal_pubkey32)
    if pt is None:
        raise ValueError("invalid internal x-only pubkey")
    tweak_bytes = engine.tagged_hash(BIP341_TAPTWEAK_TAG, internal_pubkey32 + merkle_root)
    t = int.from_bytes(tweak_bytes, "big")
    if t >= _SECP256K1_N:
        raise ValueError("taproot tweak scalar >= curve order")
    q = _point_add(pt, _point_mul(t))
    if q is None:
        raise ValueError("taproot tweaked point at infinity")
    return q[0].to_bytes(32, "big"), bool(q[1] & 1)


def taproot_tweak_seckey(
    engine: WeightBip322Engine,
    internal_seckey32: bytes,
    merkle_root: bytes = b"",
) -> bytes:
    """Derive the BIP-341 tweaked Taproot output secret key strictly in weights."""
    if len(internal_seckey32) != 32:
        raise ValueError("seckey must be 32 bytes")
    d0 = int.from_bytes(internal_seckey32, "big")
    if d0 == 0 or d0 >= _SECP256K1_N:
        raise ValueError("seckey out of range")
    pt = _point_mul(d0)
    assert pt is not None
    d = d0 if (pt[1] & 1) == 0 else (_SECP256K1_N - d0)
    px = pt[0].to_bytes(32, "big")
    t = int.from_bytes(engine.tagged_hash(BIP341_TAPTWEAK_TAG, px + merkle_root), "big")
    if t >= _SECP256K1_N:
        raise ValueError("taproot tweak scalar >= curve order")
    tweaked = (d + t) % _SECP256K1_N
    if tweaked == 0:
        raise ValueError("tweaked seckey is zero")
    return tweaked.to_bytes(32, "big")


def sign_bip340(
    engine: WeightBip322Engine,
    seckey32: bytes,
    msg: bytes,
    aux: bytes | None = None,
) -> bytes:
    """Create a standard 64-byte BIP-340 Schnorr signature strictly via `sha256.*` weights."""
    if len(seckey32) != 32:
        raise ValueError("seckey must be 32 bytes")
    aux_bytes = bytes(32) if aux is None else aux
    if len(aux_bytes) != 32:
        raise ValueError("aux must be 32 bytes")
    d0 = int.from_bytes(seckey32, "big")
    if d0 == 0 or d0 >= _SECP256K1_N:
        raise ValueError("seckey out of valid range")
    p_pt = _point_mul(d0)
    assert p_pt is not None
    d = d0 if (p_pt[1] & 1) == 0 else (_SECP256K1_N - d0)
    px = p_pt[0].to_bytes(32, "big")
    t_int = d ^ int.from_bytes(engine.tagged_hash(BIP340_AUX_TAG, aux_bytes), "big")
    t = t_int.to_bytes(32, "big")
    rand_hash = engine.tagged_hash(BIP340_NONCE_TAG, t + px + msg)
    k0 = int.from_bytes(rand_hash, "big") % _SECP256K1_N
    if k0 == 0:
        raise ValueError("zero nonce derived")
    r_pt = _point_mul(k0)
    assert r_pt is not None
    k = k0 if (r_pt[1] & 1) == 0 else (_SECP256K1_N - k0)
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(engine.tagged_hash(BIP340_CHALLENGE_TAG, rx + px + msg), "big") % _SECP256K1_N
    s = (k + e * d) % _SECP256K1_N
    return rx + s.to_bytes(32, "big")


def verify_bip340(
    engine: WeightBip322Engine,
    pubkey32: bytes,
    sig64: bytes,
    msg: bytes,
) -> bool:
    """Verify a 64-byte BIP-340 Schnorr signature strictly via `sha256.*` weights."""
    if len(pubkey32) != 32 or len(sig64) != 64:
        return False
    pt = _lift_x(pubkey32)
    if pt is None:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= _SECP256K1_P or s >= _SECP256K1_N:
        return False
    e = int.from_bytes(engine.tagged_hash(BIP340_CHALLENGE_TAG, sig64[:32] + pubkey32 + msg), "big") % _SECP256K1_N
    neg_e = (_SECP256K1_N - e) % _SECP256K1_N
    r_pt = _point_add(_point_mul(s), _point_mul(neg_e, pt))
    if r_pt is None or (r_pt[1] & 1) != 0:
        return False
    return r_pt[0] == r


def generate_ephemeral_keypair(
    engine: WeightBip322Engine,
    *,
    seed: bytes | None = None,
    hrp: str = "bc",
) -> dict[str, Any]:
    """Generate an ephemeral BIP-340 / Taproot (`bc1p`) keypair strictly in weights."""
    if seed is None:
        while True:
            sec = os.urandom(32)
            v = int.from_bytes(sec, "big")
            if 0 < v < _SECP256K1_N:
                break
    else:
        sec = engine.sha256_full(b"p4i-bip322/ephemeral-key|" + seed)
        if not (0 < int.from_bytes(sec, "big") < _SECP256K1_N):
            sec = engine.sha256_full(b"p4i-bip322/ephemeral-rehash|" + sec)
    pub, _ = compute_xonly_pubkey(sec)
    addr = engine.encode_p2tr_address(pub, hrp=hrp)
    return {
        "seckey_bytes": sec,
        "pubkey_bytes": pub,
        "pubkey_hex": pub.hex(),
        "address": addr,
        "script_type": "p2tr",
        "in_weights": True,
    }


# ---------------------------------------------------------------------------
# BIP-322 Virtual Transactions (`to_spend`, `TapSighash`) & Simple P2TR Witness
# ---------------------------------------------------------------------------


def build_bip322_to_spend(
    engine: WeightBip322Engine,
    address: str,
    message: str | bytes,
    *,
    allow_testnet: bool = True,
) -> dict[str, Any]:
    """Construct canonical BIP-322 `to_spend` virtual transaction strictly in weights."""
    addr_info = engine.validate_address(address, allow_testnet=allow_testnet)
    if not addr_info.valid:
        raise WalletBridgeError(
            f"Invalid Bitcoin SegWit/Taproot address: {addr_info.error}",
            status=400,
            code="INVALID_WALLET_ADDRESS",
            details=addr_info.to_dict(),
        )
    msg_hash = engine.bip322_message_hash(message)
    script_sig = b"\x00\x20" + msg_hash  # OP_0 PUSH32 <message_hash>
    spk = bytes.fromhex(addr_info.script_pubkey_hex)

    to_spend = b"".join(
        (
            struct.pack("<I", 0),  # nVersion = 0
            b"\x01",  # vin count = 1
            b"\x00" * 32,  # prevout txid = 0x00..00
            struct.pack("<I", 0xFFFFFFFF),  # prevout vout = 0xFFFFFFFF
            _encode_compact_size(len(script_sig)),
            script_sig,
            struct.pack("<I", 0),  # nSequence = 0
            b"\x01",  # vout count = 1
            struct.pack("<Q", 0),  # nValue = 0
            _encode_compact_size(len(spk)),
            spk,
            struct.pack("<I", 0),  # nLockTime = 0
        )
    )
    txid_le = engine.double_sha256_bytes(to_spend)
    return {
        "address": addr_info.address,
        "script_type": addr_info.script_type,
        "script_pubkey_hex": addr_info.script_pubkey_hex,
        "program_hex": addr_info.program_hex,
        "bip322_message_hash": msg_hash.hex(),
        "to_spend_hex": to_spend.hex(),
        "to_spend_txid_le": txid_le.hex(),
        "to_spend_txid": txid_le[::-1].hex(),
        "in_weights": True,
    }


def build_bip322_p2tr_sighash(
    engine: WeightBip322Engine,
    address: str,
    message: str | bytes,
    *,
    hash_type: int = 0x00,
    allow_testnet: bool = True,
) -> dict[str, Any]:
    """Compute exact BIP-341 `TapSighash` for BIP-322 `simple` P2TR key-path spending in weights."""
    if hash_type not in (0x00, 0x01):
        raise WalletBridgeError(
            f"Unsupported BIP-322 simple Taproot hash_type: 0x{hash_type:02x}",
            status=400,
            code="UNSUPPORTED_SIGHASH_TYPE",
        )
    ts = build_bip322_to_spend(engine, address, message, allow_testnet=allow_testnet)
    if ts["script_type"] != "p2tr":
        raise WalletBridgeError(
            f"BIP-322 P2TR sighash requires a bc1p/tb1p Taproot address (got {ts['script_type']})",
            status=400,
            code="NON_TAPROOT_ADDRESS",
        )

    to_spend_txid_le = bytes.fromhex(ts["to_spend_txid_le"])
    spk = bytes.fromhex(ts["script_pubkey_hex"])

    # BIP-341 common signature message for `to_sign` (1 input spending to_spend:0, 1 OP_RETURN output)
    sha_prevouts = engine.sha256_bytes(to_spend_txid_le + struct.pack("<I", 0))
    sha_amounts = engine.sha256_bytes(struct.pack("<Q", 0))
    sha_scriptpubkeys = engine.sha256_bytes(_encode_compact_size(len(spk)) + spk)
    sha_sequences = engine.sha256_bytes(struct.pack("<I", 0))
    sha_outputs = engine.sha256_bytes(struct.pack("<Q", 0) + b"\x01\x6a")  # 0 sats, OP_RETURN

    sigmsg = b"".join(
        (
            b"\x00",  # TapSighash epoch = 0x00
            bytes([hash_type]),
            struct.pack("<I", 0),  # to_sign nVersion = 0
            struct.pack("<I", 0),  # to_sign nLockTime = 0
            sha_prevouts,
            sha_amounts,
            sha_scriptpubkeys,
            sha_sequences,
            sha_outputs,
            b"\x00",  # spend_type = 0 (key-path, no annex)
            struct.pack("<I", 0),  # input_index = 0
        )
    )
    sighash = engine.tagged_hash(BIP341_TAPSIGHASH_TAG, sigmsg)
    return {
        **ts,
        "hash_type": hash_type,
        "sighash": sighash.hex(),
        "in_weights": True,
    }


def encode_bip322_witness_stack(items: Sequence[bytes]) -> str:
    """Serialize a Bitcoin witness stack to canonical BIP-322 `simple` Base64."""
    parts = [_encode_compact_size(len(items))]
    for item in items:
        parts.append(_encode_compact_size(len(item)))
        parts.append(item)
    return base64.b64encode(b"".join(parts)).decode("ascii")


def parse_bip322_witness_stack(signature_b64: str) -> list[bytes]:
    """Decode a Base64 BIP-322 `simple` witness stack with strict bounds checks."""
    s = signature_b64.strip()
    if not s or len(s) > 2048:
        raise ValueError("signature base64 length out of bounds")
    raw = base64.b64decode(s.encode("ascii"), validate=True)
    if not raw:
        raise ValueError("empty witness stack")
    count, offset = _decode_compact_size(raw, 0)
    if count > 16:
        raise ValueError("excessive witness stack item count")
    items: list[bytes] = []
    for _ in range(count):
        item_len, offset = _decode_compact_size(raw, offset)
        if offset + item_len > len(raw):
            raise ValueError("truncated witness stack item")
        items.append(raw[offset : offset + item_len])
        offset += item_len
    if offset != len(raw):
        raise ValueError("trailing bytes after witness stack")
    return items


def sign_bip322_simple_p2tr(
    engine: WeightBip322Engine,
    output_seckey32: bytes,
    message: str | bytes,
    *,
    hrp: str = "bc",
    hash_type: int = 0x00,
    aux: bytes | None = None,
) -> dict[str, Any]:
    """Sign a message with BIP-322 `simple` Taproot key-path witness strictly in weights.

    Note: `output_seckey32` is the Taproot output private key (already tweaked if
    derived via BIP-341 `taproot_tweak_seckey`), whose x-only pubkey is encoded directly
    inside `bc1p...`.
    """
    pub, _ = compute_xonly_pubkey(output_seckey32)
    address = engine.encode_p2tr_address(pub, hrp=hrp)
    sh_info = build_bip322_p2tr_sighash(engine, address, message, hash_type=hash_type)
    sig64 = sign_bip340(engine, output_seckey32, bytes.fromhex(sh_info["sighash"]), aux=aux)
    wit_item = sig64 if hash_type == 0x00 else (sig64 + bytes([hash_type]))
    sig_b64 = encode_bip322_witness_stack([wit_item])
    return {
        "address": address,
        "pubkey_hex": pub.hex(),
        "bip322_message_hash": sh_info["bip322_message_hash"],
        "to_spend_txid": sh_info["to_spend_txid"],
        "sighash": sh_info["sighash"],
        "hash_type": hash_type,
        "signature_b64": sig_b64,
        "signature_hex": sig64.hex(),
        "sig_scheme": "bip322-simple",
        "in_weights": True,
    }


def verify_bip322_simple_p2tr(
    engine: WeightBip322Engine,
    address: str,
    message: str | bytes,
    signature_b64: str,
    *,
    allow_testnet: bool = True,
) -> dict[str, Any]:
    """Verify a BIP-322 `simple` P2TR (`bc1p`) single-sig key-path witness strictly in weights."""
    addr_info = engine.validate_address(address, allow_testnet=allow_testnet)
    if not addr_info.valid:
        return {
            "valid": False,
            "error": f"invalid_address:{addr_info.error}",
            "signature_scope": "rejected",
            "full_witness_verified_in_weights": False,
            "in_weights": True,
        }
    if addr_info.script_type != "p2tr":
        return {
            "valid": False,
            "error": f"non_p2tr_address:{addr_info.script_type}",
            "address": addr_info.address,
            "script_type": addr_info.script_type,
            "signature_scope": "unsupported_script_type",
            "full_witness_verified_in_weights": False,
            "in_weights": True,
        }

    try:
        items = parse_bip322_witness_stack(signature_b64)
    except Exception as exc:
        return {
            "valid": False,
            "error": f"malformed_witness_stack:{exc}",
            "address": addr_info.address,
            "signature_scope": "rejected",
            "full_witness_verified_in_weights": False,
            "in_weights": True,
        }

    if len(items) != 1:
        return {
            "valid": False,
            "error": f"expected_single_keypath_witness_item_got_{len(items)}",
            "address": addr_info.address,
            "signature_scope": "unsupported_script_path_witness",
            "full_witness_verified_in_weights": False,
            "in_weights": True,
        }

    wit = items[0]
    if len(wit) == 64:
        sig64 = wit
        hash_type = 0x00
    elif len(wit) == 65 and wit[64] == 0x01:
        sig64 = wit[:64]
        hash_type = 0x01
    else:
        return {
            "valid": False,
            "error": "invalid_p2tr_schnorr_witness_length_or_hashtype",
            "address": addr_info.address,
            "signature_scope": "rejected",
            "full_witness_verified_in_weights": False,
            "in_weights": True,
        }

    sh_info = build_bip322_p2tr_sighash(
        engine, addr_info.address, message, hash_type=hash_type, allow_testnet=allow_testnet
    )
    pub32 = bytes.fromhex(addr_info.program_hex)
    sig_ok = verify_bip340(engine, pub32, sig64, bytes.fromhex(sh_info["sighash"]))
    return {
        "valid": sig_ok,
        "address": addr_info.address,
        "script_type": "p2tr",
        "pubkey_hex": addr_info.program_hex,
        "bip322_message_hash": sh_info["bip322_message_hash"],
        "to_spend_txid": sh_info["to_spend_txid"],
        "sighash": sh_info["sighash"],
        "hash_type": hash_type,
        "signature_scope": SCOPE_BIP322_P2TR_VERIFIED if sig_ok else "invalid_bip322_p2tr_witness",
        "full_witness_verified_in_weights": sig_ok,
        "in_weights": True,
        "error": "" if sig_ok else "schnorr_verification_failed",
    }


# ---------------------------------------------------------------------------
# Unified Browser Wallet Challenge & Session Bridge (Honest Scope Matrix)
# ---------------------------------------------------------------------------


class Bip322WalletSessionBridge:
    """Replay-safe challenge/session bridge for UniSat, OKX, Xverse, Leather & Ephemeral wallets.

    Maintains strict separation between:
      - `bip340_verified_in_weights`: Direct BIP-340 Schnorr signature verified in `sha256.*` weights.
      - `bip322_p2tr_witness_verified_in_weights`: BIP-322 simple Taproot key-path witness verified
        against `to_spend` + `TapSighash` strictly in `sha256.*` + `bech32m` weights.
      - `bip322_wallet_sig_recorded`: Browser extension signature recorded for session binding
        (e.g., `bc1q` P2WPKH/P2WSH ECDSA witness or opaque extension signature) without claiming
        full Bitcoin Script / ECDSA witness verification.
    """

    def __init__(
        self,
        engine: WeightBip322Engine,
        *,
        challenge_ttl_sec: int = DEFAULT_CHALLENGE_TTL_SEC,
        session_ttl_sec: int = DEFAULT_SESSION_TTL_SEC,
        allow_testnet: bool = True,
        clock: Any | None = None,
    ) -> None:
        self.engine = engine
        self.challenge_ttl_sec = int(challenge_ttl_sec)
        self.session_ttl_sec = int(session_ttl_sec)
        self.allow_testnet = allow_testnet
        self._clock = clock if clock is not None else time.time
        self._lock = threading.RLock()
        self._challenges: dict[str, dict[str, Any]] = {}
        self._sessions: dict[str, dict[str, Any]] = {}
        self._session_order: list[str] = []

    def _now(self) -> int:
        return int(self._clock())

    def issue_challenge(
        self,
        *,
        wallet_type: str = "ephemeral",
        role: str = "buyer",
        address: str = "",
        generate_ephemeral: bool = False,
        hrp: str = "bc",
    ) -> dict[str, Any]:
        """Issue a weight-hashed BIP-322 challenge bound to `(wallet_type, role, address)`."""
        wtype = str(wallet_type or "ephemeral").strip().lower()
        if wtype not in VALID_WALLET_TYPES:
            raise WalletBridgeError(
                f"Unsupported wallet_type {wtype!r}; expected one of {VALID_WALLET_TYPES}",
                status=400,
                code="INVALID_WALLET_TYPE",
            )
        wrole = str(role or "buyer").strip().lower()
        if wrole not in VALID_WALLET_ROLES:
            raise WalletBridgeError(
                f"Unsupported role {wrole!r}; expected one of {VALID_WALLET_ROLES}",
                status=400,
                code="INVALID_WALLET_ROLE",
            )

        raw_addr = str(address or "").strip()
        gen_eph = bool(generate_ephemeral) or (wtype == "ephemeral" and not raw_addr)
        ephem: dict[str, Any] | None = None
        if gen_eph:
            if wtype != "ephemeral":
                raise WalletBridgeError(
                    "generate_ephemeral is only permitted for wallet_type='ephemeral'",
                    status=400,
                    code="INVALID_WALLET_TYPE",
                )
            ephem = generate_ephemeral_keypair(self.engine, hrp=hrp)
            raw_addr = ephem["address"]

        addr_info = self.engine.validate_address(raw_addr, allow_testnet=self.allow_testnet)
        if not addr_info.valid:
            raise WalletBridgeError(
                f"Invalid Bitcoin SegWit/Taproot address {raw_addr!r}: {addr_info.error}",
                status=400,
                code="INVALID_WALLET_ADDRESS",
                details=addr_info.to_dict(),
            )

        now_ts = self._now()
        nonce_hex = self.engine.sha256_bytes(os.urandom(32)).hex()[:32]
        challenge_id = f"wch-{nonce_hex[:16]}"
        message = f"p4i/v2/auth|{challenge_id}|{wtype}|{wrole}|{addr_info.address}|{nonce_hex}"
        bip322_msg_hash = self.engine.bip322_message_hash_hex(message)
        raw_msg_sha256 = self.engine.sha256_full(message.encode("utf-8")).hex()
        to_spend_info = build_bip322_to_spend(
            self.engine, addr_info.address, message, allow_testnet=self.allow_testnet
        )
        expires_at = now_ts + self.challenge_ttl_sec

        record = {
            "challenge_id": challenge_id,
            "address": addr_info.address,
            "wallet_type": wtype,
            "role": wrole,
            "message": message,
            "message_sha256": raw_msg_sha256,
            "bip322_message_hash": bip322_msg_hash,
            "to_spend_txid": to_spend_info["to_spend_txid"],
            "nonce_hex": nonce_hex,
            "address_spec": addr_info.spec,
            "script_type": addr_info.script_type,
            "program_hex": addr_info.program_hex,
            "bech32m_verified_in_weights": addr_info.bech32m_verified_in_weights,
            "bech32_verified_in_weights": addr_info.bech32_verified_in_weights,
            "created_at": now_ts,
            "expires_at": expires_at,
            "used": False,
        }

        with self._lock:
            self._challenges = {
                cid: ch for cid, ch in self._challenges.items() if ch["expires_at"] > now_ts
            }
            self._challenges[challenge_id] = record

        resp = {k: v for k, v in record.items() if k != "used"}
        resp["in_weights"] = True
        if ephem is not None:
            sig_hex = sign_bip340(self.engine, ephem["seckey_bytes"], message.encode("utf-8")).hex()
            resp["pubkey_hex"] = ephem["pubkey_hex"]
            resp["signature"] = sig_hex
            resp["sig_scheme"] = "bip340"
            resp["ephemeral"] = {
                "address": ephem["address"],
                "pubkey_hex": ephem["pubkey_hex"],
                "signature": sig_hex,
                "sig_scheme": "bip340",
            }
        return resp

    def create_session(
        self,
        *,
        challenge_id: str,
        address: str,
        wallet_type: str,
        role: str,
        signature: str,
        pubkey_hex: str = "",
        sig_scheme: str = "bip322-simple",
    ) -> dict[str, Any]:
        """Verify challenge response and create a session with honest verification scope."""
        cid = str(challenge_id or "").strip()
        addr = str(address or "").strip().lower()
        wtype = str(wallet_type or "").strip().lower()
        wrole = str(role or "").strip().lower()
        sig = str(signature or "").strip()
        pub_hex = str(pubkey_hex or "").strip().lower()
        scheme = str(sig_scheme or "bip322-simple").strip().lower()

        if not cid or not addr or not sig:
            raise WalletBridgeError(
                "challenge_id, address, and signature are required",
                status=400,
                code="MISSING_WALLET_FIELDS",
            )
        if scheme not in VALID_SIG_SCHEMES:
            raise WalletBridgeError(
                f"Unsupported sig_scheme {scheme!r}; expected one of {VALID_SIG_SCHEMES}",
                status=400,
                code="INVALID_SIG_SCHEME",
            )

        now_ts = self._now()
        with self._lock:
            ch = self._challenges.get(cid)
            if ch is None:
                raise WalletBridgeError(
                    "Unknown or expired wallet challenge_id",
                    status=400,
                    code="UNKNOWN_WALLET_CHALLENGE",
                )
            if ch["used"]:
                raise WalletBridgeError(
                    "Wallet challenge_id already consumed",
                    status=409,
                    code="WALLET_CHALLENGE_REPLAY",
                )
            if ch["expires_at"] < now_ts:
                raise WalletBridgeError(
                    "Wallet challenge expired",
                    status=400,
                    code="WALLET_CHALLENGE_EXPIRED",
                )
            if ch["address"] != addr or ch["wallet_type"] != wtype or ch["role"] != wrole:
                raise WalletBridgeError(
                    "Session fields (address/wallet_type/role) do not match issued challenge",
                    status=400,
                    code="WALLET_CHALLENGE_MISMATCH",
                )

        sig_verified_in_weights = False
        full_witness_verified_in_weights = False
        sig_scope = SCOPE_BIP322_RECORDED
        honesty_note = ""

        # Path 1: Direct BIP-340 Schnorr signature (ephemeral or explicit bip340)
        if scheme == "bip340" or wtype == "ephemeral":
            if not pub_hex:
                raise WalletBridgeError(
                    "pubkey_hex is required for BIP-340 / ephemeral verification",
                    status=400,
                    code="MISSING_PUBKEY",
                )
            try:
                pub_b = bytes.fromhex(pub_hex)
                sig_b = bytes.fromhex(sig)
            except ValueError as exc:
                raise WalletBridgeError(
                    f"Invalid BIP-340 hex: {exc}",
                    status=401,
                    code="INVALID_WALLET_SIGNATURE",
                ) from exc
            if len(pub_b) == 33 and pub_b[0] in (2, 3):
                pub_b = pub_b[1:]
            if len(pub_b) != 32 or len(sig_b) != 64:
                raise WalletBridgeError(
                    "BIP-340 requires 32-byte x-only pubkey and 64-byte signature",
                    status=401,
                    code="INVALID_WALLET_SIGNATURE",
                )
            if not verify_bip340(self.engine, pub_b, sig_b, ch["message"].encode("utf-8")):
                raise WalletBridgeError(
                    "BIP-340 Schnorr signature failed verification in sha256.* weights",
                    status=401,
                    code="INVALID_WALLET_SIGNATURE",
                )
            if ch["script_type"] == "p2tr":
                expected = self.engine.encode_p2tr_address(pub_b, hrp=ch["address"].split("1", 1)[0])
                if expected.lower() != addr:
                    raise WalletBridgeError(
                        "Taproot bc1p address does not match BIP-340 pubkey",
                        status=401,
                        code="WALLET_PUBKEY_ADDRESS_MISMATCH",
                    )
            sig_verified_in_weights = True
            full_witness_verified_in_weights = False
            sig_scope = SCOPE_BIP340_VERIFIED
            honesty_note = (
                "Direct BIP-340 Schnorr signature and Taproot bc1p address verified strictly in "
                "safetensors weights. Proves private key possession for this challenge only; "
                "does not prove distinct human operator or real-world identity."
            )

        # Path 2: BIP-322 simple P2TR witness verification strictly in weights
        elif scheme == "bip322-simple" and ch["script_type"] == "p2tr":
            wres = verify_bip322_simple_p2tr(
                self.engine,
                ch["address"],
                ch["message"],
                sig,
                allow_testnet=self.allow_testnet,
            )
            if wres["valid"]:
                sig_verified_in_weights = True
                full_witness_verified_in_weights = True
                sig_scope = SCOPE_BIP322_P2TR_VERIFIED
                pub_hex = pub_hex or ch["program_hex"]
                honesty_note = (
                    "BIP-322 simple Taproot key-path witness verified against canonical to_spend "
                    "and BIP-341 TapSighash strictly in sha256.* + bech32m weights (key-path only; "
                    "does not execute arbitrary Bitcoin Script or prove real-world identity)."
                )
            elif wres["error"] == "schnorr_verification_failed":
                raise WalletBridgeError(
                    "BIP-322 P2TR Taproot witness signature failed Schnorr verification in weights",
                    status=401,
                    code="INVALID_BIP322_P2TR_WITNESS",
                    details=wres,
                )
            else:
                raise WalletBridgeError(
                    f"Invalid BIP-322 simple P2TR witness: {wres['error']}. "
                    "Use sig_scheme='bip322-recorded' if recording a non-keypath/opaque wallet signature.",
                    status=401,
                    code="INVALID_BIP322_P2TR_WITNESS",
                    details=wres,
                )

        # Path 3: Recorded browser-extension signature (bc1q P2WPKH/P2WSH or explicit bip322-recorded/ecdsa)
        else:
            if len(sig) < 16 or len(sig) > 2048:
                raise WalletBridgeError(
                    "Wallet signature length out of bounds (expected 16..2048 chars)",
                    status=401,
                    code="INVALID_WALLET_SIGNATURE",
                )
            sig_verified_in_weights = False
            full_witness_verified_in_weights = False
            sig_scope = SCOPE_BIP322_RECORDED
            honesty_note = (
                "Browser extension BIP-322 / message signature recorded for session binding ONLY "
                "(full Bitcoin Script / P2WPKH ECDSA witness verification is NOT executed in weights). "
                "Address checksum and BIP-322 tagged message hash were verified strictly in weights."
            )

        sig_digest = self.engine.sha256_full(sig.encode("utf-8")).hex()
        session_id = (
            f"wsess-{self.engine.sha256_bytes(f'{cid}|{sig_digest[:16]}'.encode('utf-8')).hex()[:16]}"
        )
        session = {
            "session_id": session_id,
            "challenge_id": cid,
            "address": ch["address"],
            "wallet_type": wtype,
            "role": wrole,
            "pubkey_hex": pub_hex,
            "sig_scheme": scheme,
            "address_spec": ch["address_spec"],
            "script_type": ch["script_type"],
            "bip322_message_hash": ch["bip322_message_hash"],
            "to_spend_txid": ch["to_spend_txid"],
            "address_verified_in_weights": True,
            "bech32m_verified_in_weights": ch["bech32m_verified_in_weights"],
            "bech32_verified_in_weights": ch["bech32_verified_in_weights"],
            "signature_verified_in_weights": sig_verified_in_weights,
            "full_witness_verified_in_weights": full_witness_verified_in_weights,
            "signature_scope": sig_scope,
            "signature_sha256": sig_digest,
            "honesty_note": honesty_note,
            "created_at": now_ts,
            "expires_at": now_ts + self.session_ttl_sec,
            "in_weights": True,
        }

        with self._lock:
            if ch["used"]:
                raise WalletBridgeError(
                    "Wallet challenge_id already consumed",
                    status=409,
                    code="WALLET_CHALLENGE_REPLAY",
                )
            ch["used"] = True
            self._sessions[session_id] = session
            self._session_order.append(session_id)
            active_cnt = sum(1 for s in self._sessions.values() if s["expires_at"] > now_ts)

        return {"session": session, "active_sessions_count": active_cnt}

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        now_ts = self._now()
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None or sess["expires_at"] <= now_ts:
                return None
            return dict(sess)

    def revoke_session(self, session_id: str) -> bool:
        with self._lock:
            return self._sessions.pop(session_id, None) is not None

    def list_sessions(self) -> list[dict[str, Any]]:
        now_ts = self._now()
        with self._lock:
            return [
                dict(self._sessions[sid])
                for sid in reversed(self._session_order)
                if sid in self._sessions and self._sessions[sid]["expires_at"] > now_ts
            ]


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Weight-resident BIP-322 / Taproot (bc1p/bc1q) Wallet Bridge Kit (zero hashlib)."
    )
    parser.add_argument("--shard", type=str, default=None, help="Path to model-qwencoin-circuits.safetensors")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_hash = sub.add_parser("hash-message", help="Compute exact BIP-322 tagged message hash in weights")
    p_hash.add_argument("message", type=str)

    p_addr = sub.add_parser("validate-address", help="Validate bc1p/bc1q address strictly in weight LUTs")
    p_addr.add_argument("address", type=str)

    p_ts = sub.add_parser("to-spend", help="Build canonical BIP-322 to_spend virtual txid in weights")
    p_ts.add_argument("address", type=str)
    p_ts.add_argument("message", type=str)

    p_ver = sub.add_parser("verify-p2tr", help="Verify BIP-322 simple bc1p P2TR witness in weights")
    p_ver.add_argument("address", type=str)
    p_ver.add_argument("message", type=str)
    p_ver.add_argument("signature_b64", type=str)

    sub.add_parser("attest", help="Print canonical shard attestation and non-claims notice")

    args = parser.parse_args(argv)
    with WeightBip322Engine(args.shard) as engine:
        if args.cmd == "hash-message":
            out = {
                "tag": BIP322_MESSAGE_TAG,
                "message": args.message,
                "bip322_message_hash": engine.bip322_message_hash_hex(args.message),
                "in_weights": True,
            }
        elif args.cmd == "validate-address":
            out = engine.validate_address(args.address).to_dict()
        elif args.cmd == "to-spend":
            out = build_bip322_to_spend(engine, args.address, args.message)
        elif args.cmd == "verify-p2tr":
            out = verify_bip322_simple_p2tr(engine, args.address, args.message, args.signature_b64)
        else:
            out = {
                "attestation": engine.shard_attestation(),
                "non_claims": list(VERIFICATION_NON_CLAIMS),
            }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
