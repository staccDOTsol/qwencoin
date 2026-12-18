"""BIP340 Schnorr signature verification: Python reference + freestanding C / RV32 firmware interface.

Provides:
  - Pure-Python BIP340 reference (`py_bip340_verify`, `py_bip340_sign`, `py_lift_x`)
  - B340 binary blob serialization (`pack_bip340_blob`)
  - Native C binary, qemu-riscv32, and chip reference machine (`bip340_dyn.elf`) runners
  - `verify_bip340(pk, sig, msg, ...)` gate helper
  - Full test suite: official BIP340 CSV vectors, node signer (`graph/covenant.py`),
    >= 200 random sign-then-verify vectors, and comprehensive mutations.
"""

from __future__ import annotations

import csv
import hashlib
import os
import random
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
FW_BIP340_DIR = REPO_ROOT / "leanify" / "fw" / "steps" / "bip340"
WORK_DIR = Path(os.environ.get("LEANIFY_WORK", str(Path.home() / "leanify-work"))) / "custody"

BIP340_MAGIC = 0x30343342  # "B340" little-endian
BIP340_MAX_MSG = 65536

# secp256k1 parameters
SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _tagged_hash(tag: str, data: bytes) -> bytes:
    th = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(th + th + data).digest()


def _point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, SECP_P - 2, SECP_P)) % SECP_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, SECP_P - 2, SECP_P)) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def _point_mul(k: int, p: tuple[int, int] | None) -> tuple[int, int] | None:
    r = None
    a = p
    k = k % SECP_N
    while k > 0:
        if k & 1:
            r = _point_add(r, a)
        a = _point_add(a, a)
        k >>= 1
    return r


def py_lift_x(x: int) -> tuple[int, int] | None:
    if x >= SECP_P or x < 0:
        return None
    c = (pow(x, 3, SECP_P) + 7) % SECP_P
    y = pow(c, (SECP_P + 1) // 4, SECP_P)
    if pow(y, 2, SECP_P) != c:
        return None
    return (x, y if (y & 1) == 0 else SECP_P - y)


def py_pubkey_xonly(seckey: bytes) -> bytes:
    d = int.from_bytes(seckey, "big")
    if not (1 <= d < SECP_N):
        raise ValueError("secret key out of range")
    pt = _point_mul(d, SECP_G)
    assert pt is not None
    return pt[0].to_bytes(32, "big")


def py_bip340_sign(seckey: bytes, msg: bytes, aux_rand: bytes = b"\x00" * 32) -> bytes:
    """Reference BIP340 Schnorr signing (supports arbitrary-length msg)."""
    d0 = int.from_bytes(seckey, "big")
    if not (1 <= d0 < SECP_N):
        raise ValueError("secret key out of range")
    P = _point_mul(d0, SECP_G)
    assert P is not None
    d = d0 if (P[1] & 1) == 0 else SECP_N - d0
    pk = P[0].to_bytes(32, "big")
    t = bytes(a ^ b for a, b in zip(d.to_bytes(32, "big"), _tagged_hash("BIP0340/aux", aux_rand)))
    rand = _tagged_hash("BIP0340/nonce", t + pk + msg)
    k0 = int.from_bytes(rand, "big") % SECP_N
    if k0 == 0:
        raise RuntimeError("nonce k0 == 0")
    R = _point_mul(k0, SECP_G)
    assert R is not None
    k = k0 if (R[1] & 1) == 0 else SECP_N - k0
    r_bytes = R[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", r_bytes + pk + msg), "big") % SECP_N
    s = (k + e * d) % SECP_N
    return r_bytes + s.to_bytes(32, "big")


def py_bip340_verify(pk: bytes, sig: bytes, msg: bytes) -> bool:
    """Reference BIP340 Schnorr verification (arbitrary-length msg)."""
    if len(pk) != 32 or len(sig) != 64:
        return False
    P = py_lift_x(int.from_bytes(pk, "big"))
    if P is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= SECP_P or s >= SECP_N:
        return False
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig[:32] + pk + msg), "big") % SECP_N
    negP = (P[0], SECP_P - P[1])
    R = _point_add(_point_mul(s, SECP_G), _point_mul(e, negP))
    if R is None or (R[1] & 1) != 0 or R[0] != r:
        return False
    return True


def pack_bip340_blob(pk: bytes, sig: bytes, msg: bytes, *, length_prefixed: bool = False) -> bytes:
    """Pack (pk, sig, msg) into the B340 binary blob format for native/RV32 firmware."""
    if len(pk) != 32:
        raise ValueError(f"pk must be 32 bytes, got {len(pk)}")
    if len(sig) != 64:
        raise ValueError(f"sig must be 64 bytes, got {len(sig)}")
    if len(msg) > BIP340_MAX_MSG:
        raise ValueError(f"msg length {len(msg)} exceeds {BIP340_MAX_MSG}")
    body = struct.pack("<II", BIP340_MAGIC, len(msg)) + pk + sig + msg
    pad = (-len(body)) % 4
    body += b"\x00" * pad
    if length_prefixed:
        return struct.pack("<I", len(body) // 4) + body
    return body


def ensure_native_binary(work_dir: Path | None = None) -> Path:
    """Ensure the native C BIP340 binary is built and up to date."""
    wd = work_dir or WORK_DIR
    wd.mkdir(parents=True, exist_ok=True)
    exe = wd / "bip340_native"
    srcs = [FW_BIP340_DIR / "bip340.h", FW_BIP340_DIR / "bip340.c", FW_BIP340_DIR / "main_native.c"]
    need = not exe.exists()
    if not need:
        exe_m = exe.stat().st_mtime
        need = any(s.stat().st_mtime > exe_m for s in srcs)
    if need:
        subprocess.run(
            [
                "gcc", "-O2", "-std=gnu11", "-Wall", "-Wextra", "-Wno-unused-function",
                "-o", str(exe), str(FW_BIP340_DIR / "bip340.c"), str(FW_BIP340_DIR / "main_native.c"),
            ],
            check=True,
        )
    return exe


def ensure_dynamic_elf(work_dir: Path | None = None) -> Path:
    """Ensure the dynamic-DROM RV32 BIP340 ELF is built."""
    wd = work_dir or WORK_DIR
    wd.mkdir(parents=True, exist_ok=True)
    elf = wd / "bip340_dyn.elf"
    srcs = [
        FW_BIP340_DIR / "bip340.h",
        FW_BIP340_DIR / "bip340.c",
        FW_BIP340_DIR / "main_rv.c",
        FW_BIP340_DIR / "bip340_rom_dyn.ld",
    ]
    need = not elf.exists()
    if not need:
        elf_m = elf.stat().st_mtime
        need = any(s.stat().st_mtime > elf_m for s in srcs)
    if need:
        subprocess.run([str(FW_BIP340_DIR / "build_rv.sh"), "--dynamic", str(wd / "bip340_dyn")], check=True)
    return elf


def _parse_verdict_line(line: str, rc: int) -> tuple[bool, str, str]:
    s = line.strip()
    if s.startswith("bip340: OK "):
        return (rc == 0), "ok", s.split()[-1]
    if s.startswith("bip340: REJECT("):
        inner = s[len("bip340: REJECT("):]
        reason, _, rest = inner.partition(")")
        h = rest.strip().split()[0] if rest.strip() else ""
        return False, reason, h
    return False, "malformed", ""


def _coerce_bytes(x: bytes | str, name: str) -> bytes:
    if isinstance(x, (bytes, bytearray)):
        return bytes(x)
    if isinstance(x, str):
        s = x.strip()
        if s.startswith(("0x", "0X")):
            s = s[2:]
        return bytes.fromhex(s)
    raise TypeError(f"{name} must be bytes or hex str")


def verify_bip340(
    pk: bytes | str,
    sig: bytes | str,
    msg: bytes | str,
    *,
    backend: str = "auto",
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """Verify a BIP340 Schnorr signature and return a structured trace verdict.

    Args:
        pk: 32-byte x-only public key (bytes or 64-char hex).
        sig: 64-byte BIP340 signature r||s (bytes or 128-char hex).
        msg: arbitrary-length message bytes (or hex str if str).
        backend: "auto" (prefers native C if available, else python), "native",
                 "qemu", "chip_ref" (runs bip340_dyn.elf on chipformer.rv.ref), or "python".

    Returns:
        dict with keys: ok, reason, input_sha256, trace_output, backend, exit_code.
    """
    pk_b = _coerce_bytes(pk, "pk")
    sig_b = _coerce_bytes(sig, "sig")
    msg_b = msg if isinstance(msg, bytes) else (bytes(msg) if isinstance(msg, bytearray) else bytes.fromhex(msg))
    input_sha = hashlib.sha256(pk_b + sig_b + msg_b).hexdigest()

    if len(pk_b) != 32 or len(sig_b) != 64 or len(msg_b) > BIP340_MAX_MSG:
        return {
            "ok": False,
            "reason": "malformed",
            "input_sha256": input_sha,
            "trace_output": "bip340: ERR(malformed)",
            "backend": backend,
            "exit_code": 2,
        }

    chosen = backend
    if chosen == "auto":
        try:
            ensure_native_binary(work_dir)
            chosen = "native"
        except Exception:
            chosen = "python"

    if chosen == "python":
        ok = py_bip340_verify(pk_b, sig_b, msg_b)
        reason = "ok" if ok else "reject"
        out = f"bip340: OK {input_sha}" if ok else f"bip340: REJECT(reject) {input_sha}"
        return {
            "ok": ok,
            "reason": reason,
            "input_sha256": input_sha,
            "trace_output": out,
            "backend": "python",
            "exit_code": 0 if ok else 1,
        }

    blob = pack_bip340_blob(pk_b, sig_b, msg_b)

    if chosen == "native":
        exe = ensure_native_binary(work_dir)
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
            tf.write(blob)
            tpath = Path(tf.name)
        try:
            p = subprocess.run([str(exe), str(tpath)], capture_output=True, text=True, check=False)
        finally:
            tpath.unlink(missing_ok=True)
        ok, reason, h = _parse_verdict_line(p.stdout, p.returncode)
        if h and h != input_sha:
            ok, reason = False, "hash_mismatch"
        return {
            "ok": ok,
            "reason": reason,
            "input_sha256": input_sha,
            "trace_output": p.stdout.strip(),
            "backend": "native",
            "exit_code": p.returncode,
        }

    if chosen == "qemu":
        wd = work_dir or WORK_DIR
        wd.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=str(wd)) as td:
            bpath = Path(td) / "in.bin"
            bpath.write_bytes(blob)
            pref = Path(td) / "fw"
            subprocess.run([str(FW_BIP340_DIR / "build_rv.sh"), str(bpath), str(pref)],
                           check=True, capture_output=True)
            p = subprocess.run(["qemu-riscv32", "-cpu", "rv32,zba=true", f"{pref}.qemu.elf"],
                               capture_output=True, text=True, check=False)
        ok, reason, h = _parse_verdict_line(p.stdout, p.returncode)
        if h and h != input_sha:
            ok, reason = False, "hash_mismatch"
        return {
            "ok": ok,
            "reason": reason,
            "input_sha256": input_sha,
            "trace_output": p.stdout.strip(),
            "backend": "qemu",
            "exit_code": p.returncode,
        }

    if chosen == "chip_ref":
        from leanify import chip
        S, core, ref, elf_mod, ir = chip.modules()
        dyn_elf = ensure_dynamic_elf(work_dir)
        prog = elf_mod.program(str(dyn_elf))
        m = ref.Machine.from_program(prog)
        # Inject dynamic blob at DROM base 0x20000
        drom_list = list(blob) + [0] * (4 * S.DROM_WORDS - len(blob))
        m.drom = bytes(drom_list[:4 * S.DROM_WORDS])
        while not m.halted:
            m.record()
        out_str = bytes(m.out).decode("latin-1").strip()
        ok, reason, h = _parse_verdict_line(out_str, m.exit_code or 0)
        if m.fault is not None:
            ok, reason = False, f"fault:{m.fault}"
        if h and h != input_sha:
            ok, reason = False, "hash_mismatch"
        return {
            "ok": ok,
            "reason": reason,
            "input_sha256": input_sha,
            "trace_output": out_str,
            "backend": "chip_ref",
            "exit_code": m.exit_code,
            "instructions": m.steps,
            "fault": m.fault,
        }

    raise ValueError(f"unknown backend {backend!r}")


def run_vector_suite(
    *,
    n_random: int = 220,
    seed: int = 20261205,
    qemu_sample: int = 20,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """Run full BIP340 conformance across official CSV, node signer, random vectors & mutations."""
    wd = work_dir or WORK_DIR
    wd.mkdir(parents=True, exist_ok=True)
    exe = ensure_native_binary(wd)

    # Import node's own signer (graph/covenant.py)
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    if str(REPO_ROOT / "vendor") not in sys.path:
        sys.path.insert(0, str(REPO_ROOT / "vendor"))
    from graph import covenant as C

    vectors: list[dict[str, Any]] = []

    # 1. All official BIP340 test vectors
    csv_path = REPO_ROOT / "vendor" / "test_framework" / "bip340_test_vectors.csv"
    with open(csv_path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            pk = bytes.fromhex(row["public key"])
            sig = bytes.fromhex(row["signature"])
            msg = bytes.fromhex(row["message"])
            exp = row["verification result"].strip().upper() == "TRUE"
            vectors.append({
                "kind": "official_csv",
                "name": f"csv_{row['index']}",
                "pk": pk,
                "sig": sig,
                "msg": msg,
                "expected": exp,
            })

    # 2. Node's own signer (graph/covenant.py): head_msg, hash_msg, arbitrary lengths
    rng = random.Random(seed)
    for i in range(25):
        sec, pub = C.keypair(f"node-vec-{i}".encode())
        if i % 3 == 0:
            msg = C.head_msg(i + 1, hashlib.sha256(f"root-{i}".encode()).digest())
        elif i % 3 == 1:
            x = rng.randbytes(rng.randint(0, 80))
            msg = C.hash_msg(x, hashlib.sha256(x).digest())
        else:
            msg = rng.randbytes(rng.choice([0, 1, 31, 32, 33, 64, 128, 257]))
        sig = C.sign(sec, msg)
        assert C.verify(pub, sig, msg), f"node signer self-verify failed on {i}"
        vectors.append({
            "kind": "node_signer",
            "name": f"node_{i}",
            "pk": pub,
            "sig": sig,
            "msg": msg,
            "expected": True,
        })

    # 3. >= 200 random sign-then-verify vectors (varying message lengths including 0, 32, 64, 100)
    random_valids = []
    for i in range(n_random):
        d = rng.randrange(1, SECP_N)
        sec = d.to_bytes(32, "big")
        pub = py_pubkey_xonly(sec)
        mlen = 32 if i < n_random // 2 else rng.choice([0, 1, 16, 32, 48, 64, 96, 128])
        msg = rng.randbytes(mlen)
        aux = rng.randbytes(32)
        sig = py_bip340_sign(sec, msg, aux)
        v = {
            "kind": "random_valid",
            "name": f"rand_{i}",
            "pk": pub,
            "sig": sig,
            "msg": msg,
            "expected": True,
        }
        vectors.append(v)
        random_valids.append(v)

    # 4. Mutations: bit flips (pk, r, s, msg), s >= n, r >= p, x >= p, non-square x^3 + 7
    def flip_bit(b: bytes, idx: int) -> bytes:
        arr = bytearray(b)
        arr[idx // 8] ^= 1 << (idx % 8)
        return bytes(arr)

    # Bit-flip mutations on valid signatures
    for i in range(40):
        base = random_valids[i]
        # flip pk bit
        vectors.append({
            "kind": "mutation_flip_pk",
            "name": f"mut_pk_{i}",
            "pk": flip_bit(base["pk"], rng.randrange(256)),
            "sig": base["sig"],
            "msg": base["msg"],
            "expected": False,
        })
        # flip r bit
        vectors.append({
            "kind": "mutation_flip_r",
            "name": f"mut_r_{i}",
            "pk": base["pk"],
            "sig": flip_bit(base["sig"][:32], rng.randrange(256)) + base["sig"][32:],
            "msg": base["msg"],
            "expected": False,
        })
        # flip s bit
        vectors.append({
            "kind": "mutation_flip_s",
            "name": f"mut_s_{i}",
            "pk": base["pk"],
            "sig": base["sig"][:32] + flip_bit(base["sig"][32:], rng.randrange(256)),
            "msg": base["msg"],
            "expected": False,
        })
        # flip msg bit (if non-empty)
        if base["msg"]:
            vectors.append({
                "kind": "mutation_flip_msg",
                "name": f"mut_msg_{i}",
                "pk": base["pk"],
                "sig": base["sig"],
                "msg": flip_bit(base["msg"], rng.randrange(8 * len(base["msg"]))),
                "expected": False,
            })

    # Boundary mutations: s >= n, r >= p, x >= p, non-square x^3 + 7
    base0 = random_valids[0]
    for off in (0, 1, 7, 1000):
        vectors.append({
            "kind": "mutation_s_ge_n",
            "name": f"mut_s_ge_n_{off}",
            "pk": base0["pk"],
            "sig": base0["sig"][:32] + (SECP_N + off).to_bytes(32, "big"),
            "msg": base0["msg"],
            "expected": False,
        })
        vectors.append({
            "kind": "mutation_r_ge_p",
            "name": f"mut_r_ge_p_{off}",
            "pk": base0["pk"],
            "sig": (SECP_P + off).to_bytes(32, "big") + base0["sig"][32:],
            "msg": base0["msg"],
            "expected": False,
        })
        vectors.append({
            "kind": "mutation_x_ge_p",
            "name": f"mut_x_ge_p_{off}",
            "pk": (SECP_P + off).to_bytes(32, "big"),
            "sig": base0["sig"],
            "msg": base0["msg"],
            "expected": False,
        })

    # Find 10 x-values < p where x^3 + 7 is a non-square mod p
    nsq = 0
    x_cand = 5
    while nsq < 10:
        if py_lift_x(x_cand) is None:
            vectors.append({
                "kind": "mutation_nonsquare_pk",
                "name": f"mut_nsq_{nsq}",
                "pk": x_cand.to_bytes(32, "big"),
                "sig": base0["sig"],
                "msg": base0["msg"],
                "expected": False,
            })
            nsq += 1
        x_cand += 1

    # Batch run native C on ALL vectors
    batch_file = wd / "bip340_vectors.batch.txt"
    with open(batch_file, "w", encoding="utf-8") as bf:
        for v in vectors:
            mhex = v["msg"].hex() if v["msg"] else "-"
            bf.write(f"{v['pk'].hex()} {v['sig'].hex()} {mhex}\n")

    p_nat = subprocess.run([str(exe), "--batch", str(batch_file)], capture_output=True, text=True, check=True)
    nat_lines = [ln.strip() for ln in p_nat.stdout.splitlines() if ln.strip()]
    assert len(nat_lines) == len(vectors), f"native output count {len(nat_lines)} != {len(vectors)}"

    wrong = 0
    by_kind: dict[str, dict[str, int]] = {}
    for v, nline in zip(vectors, nat_lines):
        nat_ok = nline.split()[0] == "1"
        py_ok = py_bip340_verify(v["pk"], v["sig"], v["msg"])
        cov_ok = C.verify(v["pk"], v["sig"], v["msg"])
        exp = v["expected"]
        ok_all = (nat_ok == py_ok == cov_ok == exp)
        st = by_kind.setdefault(v["kind"], {"total": 0, "wrong": 0})
        st["total"] += 1
        if not ok_all:
            st["wrong"] += 1
            wrong += 1

    # Cross-check ALL 15 official CSV vectors + sample of node/random/mutations on qemu-riscv32
    # AND test dynamic DROM ELF (`bip340_dyn.elf`) on chipformer.rv.ref.Machine!
    qemu_targets = (
        [v for v in vectors if v["kind"] == "official_csv"]
        + [v for v in vectors if v["kind"] == "node_signer"][:3]
        + [v for v in vectors if v["kind"] == "random_valid"][:3]
        + [v for v in vectors if v["kind"].startswith("mutation_")][:qemu_sample]
    )
    qemu_checked = 0
    qemu_wrong = 0
    for v in qemu_targets:
        r_nat = verify_bip340(v["pk"], v["sig"], v["msg"], backend="native", work_dir=wd)
        r_q = verify_bip340(v["pk"], v["sig"], v["msg"], backend="qemu", work_dir=wd)
        qemu_checked += 1
        if r_nat["ok"] != r_q["ok"] or r_nat["trace_output"] != r_q["trace_output"] or r_q["ok"] != v["expected"]:
            qemu_wrong += 1

    # Dynamic DROM test on chipformer.rv.ref.Machine (2 valid + 2 rejected)
    dyn_targets = [
        vectors[0],  # official csv 0 (valid)
        vectors[5],  # official csv 5 (pk not on curve)
        vectors[6],  # official csv 6 (odd R.y)
        [v for v in vectors if v["kind"] == "node_signer"][0],  # node signer valid
    ]
    dyn_checked = 0
    dyn_wrong = 0
    for v in dyn_targets:
        r_nat = verify_bip340(v["pk"], v["sig"], v["msg"], backend="native", work_dir=wd)
        r_dyn = verify_bip340(v["pk"], v["sig"], v["msg"], backend="chip_ref", work_dir=wd)
        dyn_checked += 1
        if r_nat["ok"] != r_dyn["ok"] or r_nat["trace_output"] != r_dyn["trace_output"] or r_dyn["ok"] != v["expected"]:
            dyn_wrong += 1

    return {
        "total_vectors": len(vectors),
        "wrong": wrong,
        "by_kind": by_kind,
        "qemu_checked": qemu_checked,
        "qemu_wrong": qemu_wrong,
        "dynamic_drom_checked": dyn_checked,
        "dynamic_drom_wrong": dyn_wrong,
    }
