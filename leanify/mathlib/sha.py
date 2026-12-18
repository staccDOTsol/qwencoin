"""Resident SHA-256 circuit wrapper and Merkle primitives for Mathlib warranted replay.

Uses qwencoin's compiled Qwen3.5 SHA-256 circuit (`hashformer.executor.sha256`, backed by
`exec/libqsha.so`), with a direct ctypes loader fallback for environments without numpy
(still executing the exact same `exec/libqsha.so` circuit, never silently falling back
to hashlib). Every digest can be cross-checked bit-for-bit against `hashlib.sha256`.
"""

from __future__ import annotations

import ctypes
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
LIBQSHA = ROOT / "exec" / "libqsha.so"

_qsha_lib = None
_use_hashformer = None


def _load_qsha():
    """Return a callable (data: bytes) -> bytes backed by the resident SHA-256 circuit."""
    global _qsha_lib, _use_hashformer
    if _use_hashformer is not None:
        return _qsha_lib
    try:
        from hashformer import executor as hf_exec

        _qsha_lib = hf_exec.lib()
        _use_hashformer = True
        return _qsha_lib
    except ImportError:
        pass
    if not LIBQSHA.exists():
        raise RuntimeError(
            f"Resident SHA-256 circuit library not found at {LIBQSHA} and hashformer.executor "
            "could not be imported (run with ~/leanify-work/venv/bin/python or build exec/libqsha.so)."
        )
    L = ctypes.CDLL(str(LIBQSHA))
    L.qsha_sha256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
    L.qsha_sha256.restype = ctypes.c_long
    L.qsha_iv.argtypes = [ctypes.POINTER(ctypes.c_uint32)]
    L.qsha_compress.argtypes = [
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.c_char_p,
    ]
    L.qsha_compress.restype = ctypes.c_long
    L.qsha_finish.argtypes = [
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_uint64,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
    ]
    L.qsha_finish.restype = ctypes.c_long
    L.qsha_tokens.restype = ctypes.c_uint64
    _qsha_lib = L
    _use_hashformer = False
    return _qsha_lib


def resident_sha256(data: bytes, cross_check: bool = True) -> bytes:
    """Compute SHA-256(data) using the resident SHA-256 circuit (libqsha.so)."""
    L = _load_qsha()
    out = ctypes.create_string_buffer(32)
    n = L.qsha_sha256(data, len(data), out)
    if n < 0:
        raise RuntimeError("resident SHA-256 circuit left the SHA-256 trace")
    digest = out.raw
    if cross_check:
        ref = hashlib.sha256(data).digest()
        if digest != ref:
            raise RuntimeError(
                f"resident SHA-256 mismatch vs hashlib: circuit={digest.hex()} hashlib={ref.hex()}"
            )
    return digest


def resident_sha256_hex(data: bytes, cross_check: bool = True) -> str:
    return resident_sha256(data, cross_check=cross_check).hex()


def resident_sha256_file(path: Path, cross_check: bool = True) -> bytes:
    """Stream SHA-256 over a file using the resident SHA-256 circuit's compress/finish."""
    L = _load_qsha()
    st = (ctypes.c_uint32 * 8)()
    L.qsha_iv(st)
    nblk = ctypes.c_uint64(0)
    href = hashlib.sha256() if cross_check else None
    buf = bytearray()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            if href is not None:
                href.update(chunk)
            buf.extend(chunk)
            off = 0
            lim = len(buf) - (len(buf) % 64)
            while off < lim:
                blk = bytes(buf[off : off + 64])
                rc = L.qsha_compress(st, ctypes.byref(nblk), blk)
                if rc < 0:
                    raise RuntimeError("resident SHA-256 circuit left the trace during compress")
                off += 64
            if off:
                del buf[:off]
    tail = bytes(buf)
    out = ctypes.create_string_buffer(32)
    rc = L.qsha_finish(st, nblk.value, tail, len(tail), out)
    if rc < 0:
        raise RuntimeError("resident SHA-256 circuit left the trace during finish")
    digest = out.raw
    if href is not None:
        ref = href.digest()
        if digest != ref:
            raise RuntimeError(
                f"resident SHA-256 file mismatch vs hashlib: circuit={digest.hex()} hashlib={ref.hex()}"
            )
    return digest


def resident_tokens() -> int:
    """Total tokens executed by the resident SHA-256 circuit on this thread."""
    return int(_load_qsha().qsha_tokens())


# --------------------------------------------------------------------------- Pin-Merkle tree

LEAF_DOMAIN = b"\x00MLK1"
NODE_DOMAIN = b"\x01MLK1"


def hash_merkle_leaf(name: str, pin_digest: bytes, use_circuit: bool = True, cross_check: bool = True) -> bytes:
    """Domain-separated Merkle leaf binding a declaration's dotted name and LKP1 pin digest."""
    if len(pin_digest) != 32:
        raise ValueError(f"pin_digest must be 32 bytes, got {len(pin_digest)}")
    pre = LEAF_DOMAIN + name.encode("utf-8") + b"\x00" + pin_digest
    if use_circuit:
        return resident_sha256(pre, cross_check=cross_check)
    return hashlib.sha256(pre).digest()


def hash_merkle_node(left: bytes, right: bytes, use_circuit: bool = True, cross_check: bool = True) -> bytes:
    """Domain-separated binary Merkle internal node."""
    if len(left) != 32 or len(right) != 32:
        raise ValueError("Merkle children must be 32 bytes each")
    pre = NODE_DOMAIN + left + right
    if use_circuit:
        return resident_sha256(pre, cross_check=cross_check)
    return hashlib.sha256(pre).digest()


def verify_merkle_proof(
    name: str,
    pin_digest: bytes,
    proof: list[dict],
    expected_root: bytes,
    use_circuit: bool = True,
    cross_check: bool = True,
) -> bool:
    """Verify a declaration's Merkle inclusion proof against expected_root using resident SHA-256."""
    cur = hash_merkle_leaf(name, pin_digest, use_circuit=use_circuit, cross_check=cross_check)
    for step in proof:
        sib = bytes.fromhex(step["hash"])
        side = step["side"]
        if side == "L":
            cur = hash_merkle_node(sib, cur, use_circuit=use_circuit, cross_check=cross_check)
        elif side == "R":
            cur = hash_merkle_node(cur, sib, use_circuit=use_circuit, cross_check=cross_check)
        else:
            raise ValueError(f"invalid Merkle proof side: {side!r}")
    return cur == expected_root
