#!/usr/bin/env python3
"""Windows-native Qwencoin Social Graph (qwg) signing, indexing, and ord inscription bridge.

Uses Bitcoin Core's test_framework BIP340/Taproot/CTV primitives paired with the compiled
Windows x64 qsha.dll (in-weights SHA-256) and ord.exe wallet. Zero POSIX/fcntl dependencies.
"""
from __future__ import annotations

import ctypes
import hashlib as _std_hashlib
import json
import msvcrt
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Locate Bitcoin Core test_framework from pinned bitcoin-inq source tree
_BITCOIN_TF = Path(os.environ.get("BITCOIN_TEST_FRAMEWORK_DIR", str(Path(__file__).resolve().parent / "vendor")))
if str(_BITCOIN_TF) not in sys.path:
    sys.path.insert(0, str(_BITCOIN_TF))

from test_framework import address as tf_address  # noqa: E402
from test_framework import key as tf_key  # noqa: E402
from test_framework import messages as tf_messages  # noqa: E402
from test_framework import script as tf_script  # noqa: E402
from test_framework.crypto import secp256k1 as tf_secp256k1  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut  # noqa: E402
from test_framework.script import (  # noqa: E402
    CScript,
    OP_2DUP,
    OP_CAT,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGFROMSTACK,
    OP_CHECKSIGVERIFY,
    OP_CHECKTEMPLATEVERIFY,
    OP_DROP,
    OP_DUP,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_FROMALTSTACK,
    OP_NOT,
    OP_RETURN,
    OP_ROT,
    OP_SHA256,
    OP_SIZE,
    OP_SWAP,
    OP_TOALTSTACK,
    OP_TUCK,
    OP_VERIFY,
    taproot_construct,
)

TAG_ID = b"qwg/id"
TAG_VOUCH = b"qwg/vouch"
TAG_POST = b"qwg/post"
TAG_POST2 = b"qwg/post2"
TAG_TIP = b"qwg/tip"
TAG_HEAD = b"qwg/head"
TAG_HASH = b"qwg/hash"
BURN_NOTE = b"qwg:slashed"
NUMS = bytes.fromhex(tf_key.H_POINT)
SEQ = 0xFFFFFFFD
FEE = 1000
TIP_KEEP = 330
MIN_BOND = 100_000
MIN_TIP = 10_000
EPOCH_BLOCKS = 12
# One ord wallet serves every mind, one inscription at a time, and in a wallet holding a few thousand mined
# outputs an inscription takes about five minutes. Stopping ord at 300 s threw away inscriptions that were
# seconds from done, and a mind that gave up on the wallet after 120 s lost its post while the wallet was only
# busy with another mind's.
INSCRIBE_TIMEOUT_S = 900
INSCRIBE_LOCK_WAIT_S = 1500.0

# The posting wallet: a second ord wallet that inscriptions are paid from, so they do not run through the wallet
# the miner pays into (README, "Posting wallet"). Its record is written by post_wallet.py and the supervisor; the
# minds only read it. The health file next to it is written by the minds.
POST_WALLET_FILE = "post-wallet.json"
POST_WALLET_HEALTH_FILE = "post-wallet-health.json"
POST_WALLET_FAILS_TO_SUSPEND = 3
POST_WALLET_SUSPEND_S = 15 * 60


class WalletBusy(RuntimeError):
    """The wallet has nothing it can pay an inscription with right now, and nothing was sent."""


def _read_json(path: Path | None) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8")) if path else {}
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json(path: Path, data: dict[str, Any]) -> None:
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def posting_wallet_name(record_file: Path | None, now: float | None = None) -> str:
    """The node wallet inscriptions are paid from: the posting wallet's name when it is ready and not set aside
    after errors, else "" for ord's default wallet."""
    rec = _read_json(record_file)
    if rec.get("status") != "ready" or not rec.get("name"):
        return ""
    health = _read_json(Path(record_file).with_name(POST_WALLET_HEALTH_FILE))
    if (time.time() if now is None else now) < float(health.get("suspended_until") or 0):
        return ""
    return str(rec["name"])


def note_posting_wallet_result(record_file: Path | None, ok: bool, error: str = "") -> None:
    """Count the posting wallet's failures. Three in a row set it aside for 15 minutes, and the minds pay from
    ord's default wallet meanwhile: one broken wallet should not silence the farm."""
    if not record_file:
        return
    path = Path(record_file).with_name(POST_WALLET_HEALTH_FILE)
    try:
        health = _read_json(path)
        if ok:
            if health.get("fails"):
                _write_json(path, {"fails": 0, "ts": time.time(), "suspended_until": float(health.get("suspended_until") or 0)})
            return
        fails = int(health.get("fails") or 0) + 1
        new = {"fails": fails, "last_error": error[:300], "ts": time.time(),
               "suspended_until": float(health.get("suspended_until") or 0)}
        if fails >= POST_WALLET_FAILS_TO_SUSPEND:
            new["fails"] = 0
            new["suspended_until"] = time.time() + POST_WALLET_SUSPEND_S
        _write_json(path, new)
    except OSError:
        pass
INSCRIPTION_RE = re.compile(r"^[0-9a-f]{64}i[0-9]+$")


class QshaHasher:
    """Thread-safe Windows qsha.dll SHA-256 wrapper (falls back to stdlib if DLL unavailable)."""

    def __init__(self, bin_dir: Path | None = None):
        self._lock = threading.Lock()
        self._dll = None
        self._dll_dir = None
        if bin_dir is not None and (bin_dir / "qsha.dll").is_file():
            if hasattr(os, "add_dll_directory"):
                self._dll_dir = os.add_dll_directory(str(bin_dir.resolve()))
            dll = ctypes.CDLL(str((bin_dir / "qsha.dll").resolve()))
            dll.qsha_sha256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
            dll.qsha_sha256.restype = ctypes.c_long
            self._dll = dll

    def sha256(self, data: bytes) -> bytes:
        if self._dll is None:
            return _std_hashlib.sha256(data).digest()
        out = ctypes.create_string_buffer(32)
        with self._lock:
            n = self._dll.qsha_sha256(data, len(data), out)
        if n < 0:
            raise RuntimeError("qsha_sha256 failed")
        return out.raw


_GLOBAL_QSHA = QshaHasher()


def install_qsha(bin_dir: Path) -> QshaHasher:
    global _GLOBAL_QSHA
    _GLOBAL_QSHA = QshaHasher(bin_dir)
    return _GLOBAL_QSHA


def sha256(data: bytes) -> bytes:
    return _GLOBAL_QSHA.sha256(data)


def keypair(seed: bytes) -> tuple[bytes, bytes]:
    sec = sha256(seed)
    ek = tf_key.ECKey()
    ek.set(sec, True)
    pub = ek.get_pubkey().get_bytes()
    # x-only 32-byte pubkey
    if len(pub) == 33:
        pub = pub[1:]
    return sec, pub


def sign_schnorr(seckey: bytes, msg: bytes) -> bytes:
    return tf_key.sign_schnorr(seckey, msg)


def verify_schnorr(pub: bytes, sig: bytes, msg: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    P = tf_secp256k1.GE.from_bytes_xonly(pub)
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if P is None or r >= tf_secp256k1.FE.SIZE or s >= tf_key.ORDER:
        return False
    e = int.from_bytes(tf_key.TaggedHash("BIP0340/challenge", sig[:32] + pub + msg), "big") % tf_key.ORDER
    R = tf_secp256k1.GE.mul((s, tf_secp256k1.G), (-e, P))
    return not R.infinity and R.y.is_even() and r == R.x


def tip_spk(own: bytes) -> bytes:
    return bytes(taproot_construct(own).scriptPubKey)


def tip_address(own: bytes) -> str:
    return tf_address.output_key_to_p2tr(taproot_construct(own).output_pubkey, main=True)


def _template(outputs: list) -> bytes:
    tx = CTransaction()
    tx.version = 2
    tx.vin = [CTxIn(COutPoint(0, 0), nSequence=SEQ)]
    tx.vout = outputs
    return tx.get_standard_template_hash(0)


def _burn_output(amount: int) -> CTxOut:
    return CTxOut(amount, CScript([OP_RETURN, BURN_NOTE]))


def _equiv_script(pid: bytes, t_burn: bytes) -> CScript:
    return CScript([
        OP_SIZE, 8, OP_EQUALVERIFY, TAG_HEAD, OP_SWAP, OP_CAT,
        OP_TUCK, OP_SWAP, OP_SIZE, 32, OP_EQUALVERIFY, OP_DUP, OP_TOALTSTACK, OP_CAT,
        OP_ROT, OP_SWAP, pid, OP_CHECKSIGFROMSTACK, OP_VERIFY,
        OP_SWAP, OP_SIZE, 32, OP_EQUALVERIFY,
        OP_DUP, OP_FROMALTSTACK, OP_EQUAL, OP_NOT, OP_VERIFY,
        OP_CAT, pid, OP_CHECKSIGFROMSTACK, OP_VERIFY,
        t_burn, OP_CHECKTEMPLATEVERIFY,
    ])


def _lie_script(pid: bytes, t_burn: bytes) -> CScript:
    return CScript([
        OP_SIZE, 32, OP_EQUALVERIFY, OP_2DUP, OP_SWAP, OP_SHA256, OP_EQUAL, OP_NOT, OP_VERIFY,
        TAG_HASH, OP_SWAP, OP_CAT, OP_SWAP, OP_CAT,
        pid, OP_CHECKSIGFROMSTACK, OP_VERIFY,
        t_burn, OP_CHECKTEMPLATEVERIFY,
    ])


@dataclass(frozen=True)
class Bond:
    pid: bytes
    own: bytes
    amount: int
    delay: int = 144
    fee: int = FEE

    def _stage2(self):
        t_burn = _template([_burn_output(self.amount - 2 * self.fee)])
        return taproot_construct(NUMS, [
            ("withdraw", CScript([self.delay, OP_CHECKSEQUENCEVERIFY, OP_DROP, self.own, OP_CHECKSIG])),
            ("equiv", _equiv_script(self.pid, t_burn)),
            ("lie", _lie_script(self.pid, t_burn)),
        ])

    def _stage1(self):
        t_burn = _template([_burn_output(self.amount - self.fee)])
        t_unbond = _template([CTxOut(self.amount - self.fee, self._stage2().scriptPubKey)])
        return taproot_construct(NUMS, [
            ("unbond", CScript([self.own, OP_CHECKSIGVERIFY, t_unbond, OP_CHECKTEMPLATEVERIFY])),
            ("equiv", _equiv_script(self.pid, t_burn)),
            ("lie", _lie_script(self.pid, t_burn)),
        ])

    def address(self, stage: int = 1) -> str:
        info = self._stage1() if stage == 1 else self._stage2()
        return tf_address.output_key_to_p2tr(info.output_pubkey, main=True)


def _bond_bytes(b: Bond) -> bytes:
    return b.pid + b.own + b.amount.to_bytes(8, "big") + b.delay.to_bytes(4, "big") + b.fee.to_bytes(4, "big")


def _bond_fields(b: Bond) -> dict[str, int]:
    return {"bond": b.amount, "delay": b.delay, "fee": b.fee}


def make_id_msg(sec: bytes, b: Bond, name: str, nonce: bytes) -> dict[str, Any]:
    msg = TAG_ID + _bond_bytes(b) + nonce + sha256(name.encode("utf-8"))
    return {
        "p": "qwg",
        "op": "id",
        "id": b.pid.hex(),
        "own": b.own.hex(),
        "name": name,
        **_bond_fields(b),
        "n": nonce.hex(),
        "sig": sign_schnorr(sec, msg).hex(),
    }


def make_post_msg(
    sec: bytes, pid: bytes, seq: int, text: str, reply_to: str | None = None, att: tuple[str, ...] = ()
) -> dict[str, Any]:
    if reply_to is None and not att:
        raw = TAG_POST + pid + seq.to_bytes(8, "big") + sha256(text.encode("utf-8"))
    else:
        raw = (
            TAG_POST2
            + pid
            + seq.to_bytes(8, "big")
            + sha256(text.encode("utf-8"))
            + sha256((reply_to or "").encode("utf-8"))
            + sha256(",".join(att).encode("utf-8"))
        )
    out: dict[str, Any] = {
        "p": "qwg",
        "op": "post",
        "id": pid.hex(),
        "seq": seq,
        "text": text,
    }
    if reply_to is not None:
        out["re"] = reply_to
    if att:
        out["att"] = list(att)
    out["sig"] = sign_schnorr(sec, raw).hex()
    return out


def make_tip_msg(
    sec: bytes, pid: bytes, to_pid: bytes, sats: int, nonce: bytes, reply_to: str | None = None
) -> dict[str, Any]:
    raw = TAG_TIP + pid + to_pid + sats.to_bytes(8, "big") + nonce + sha256((reply_to or "").encode("utf-8"))
    out: dict[str, Any] = {
        "p": "qwg",
        "op": "tip",
        "id": pid.hex(),
        "to": to_pid.hex(),
        "sats": sats,
        "n": nonce.hex(),
    }
    if reply_to is not None:
        out["re"] = reply_to
    out["sig"] = sign_schnorr(sec, raw).hex()
    return out


def make_vouch_msg(frm_sec: bytes, frm_pid: bytes, b: Bond, nonce: bytes) -> dict[str, Any]:
    raw = TAG_VOUCH + frm_pid + _bond_bytes(b) + nonce
    return {
        "p": "qwg",
        "op": "vouch",
        "from": frm_pid.hex(),
        "to": b.pid.hex(),
        "own": b.own.hex(),
        **_bond_fields(b),
        "n": nonce.hex(),
        "sig": sign_schnorr(frm_sec, raw).hex(),
    }


def make_head_msg(sec: bytes, pid: bytes, epoch: int, root: bytes) -> dict[str, Any]:
    raw = TAG_HEAD + epoch.to_bytes(8, "big") + root
    return {
        "p": "qwg",
        "op": "head",
        "id": pid.hex(),
        "epoch": epoch,
        "root": root.hex(),
        "sig": sign_schnorr(sec, raw).hex(),
    }


def make_attest_msg(sec: bytes, pid: bytes, x: bytes) -> dict[str, Any]:
    y = sha256(x)
    raw = TAG_HASH + y + x
    return {
        "p": "qwg",
        "op": "attest",
        "id": pid.hex(),
        "x": x.hex(),
        "y": y.hex(),
        "sig": sign_schnorr(sec, raw).hex(),
    }


class GraphAgent:
    """Manages persistent Windows identity keys, ord wallet inscriptions, and Graph feed reading."""

    def __init__(
        self,
        *,
        bin_dir: Path,
        qwen_dir: Path,
        ord_dir: Path,
        state_dir: Path,
        rpc_port: int = 8732,
        ord_port: int = 18081,
        post_wallet_file: Path | None = None,
    ):
        self.post_wallet_file = post_wallet_file  # the posting wallet's record, if the farm has one
        self.bin_dir = bin_dir
        self.qwen_dir = qwen_dir
        self.ord_dir = ord_dir
        self.state_dir = state_dir
        self.rpc_port = rpc_port
        self.ord_port = ord_port
        self._lock = threading.Lock()
        self.id_file = state_dir / "identity.json"
        self.state = self._load_or_create_identity()
        self.secret = bytes.fromhex(self.state["secret"])
        self.name: str = self.state["name"]
        seed = self.secret + self.name.encode("utf-8")
        self.sec, self.pid = keypair(seed)
        self.own_sec, self.own = keypair(seed + b"/own")

    def _load_or_create_identity(self) -> dict[str, Any]:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        if self.id_file.is_file():
            return json.loads(self.id_file.read_text(encoding="utf-8"))
        secret = os.urandom(32)
        _, pid = keypair(secret)
        name = "qwen-" + pid.hex()[:8]
        # Re-derive with name just like graph/identity.py
        st = {
            "secret": secret.hex(),
            "name": name,
            "seq": 0,
            "bonded": False,
            "bond_inscription": None,
            "last_epoch": -1,
            "heads": {},
            "log": [],
        }
        self._save_state(st)
        return st

    def _save_state(self, st: dict[str, Any] | None = None) -> None:
        data = st if st is not None else self.state
        tmp = self.id_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, self.id_file)

    def root(self) -> bytes:
        h = bytes(32)
        for m in self.state.get("log", []):
            h = sha256(h + sha256(json.dumps(m, sort_keys=True).encode("utf-8")))
        return h

    @contextmanager
    def _cross_proc_ord_lock(self, timeout_s: float = 120.0, wallet: str = ""):
        """Serialize ord.exe wallet DB access across supervisor + booster processes on Windows.

        One lock per wallet: ord keeps a database for each, so the posting wallet and ord's default wallet do not
        wait for each other.
        """
        self.ord_dir.mkdir(parents=True, exist_ok=True)
        lock_path = self.ord_dir / (f"ord-wallet-{wallet}.lock" if wallet else "ord-wallet.lock")
        fh = lock_path.open("a+b")
        deadline = time.monotonic() + timeout_s
        locked = False
        try:
            while True:
                try:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise RuntimeError("Timed out waiting for cross-process ord-wallet.lock")
                    time.sleep(0.25)
            yield
        finally:
            if locked:
                try:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            fh.close()

    def inscribe_wallet(self) -> str:
        """The node wallet inscriptions are paid from right now: the posting wallet's name, or "" for ord's own."""
        return posting_wallet_name(self.post_wallet_file)

    def ord_wallet_free(self) -> bool:
        """Whether no process holds the ord wallet at this moment.

        It can be taken a moment later, so a caller that goes on to inscribe still waits its turn; it just rarely
        has to. Lets a mind put a post aside instead of standing in line behind another mind's inscription.
        """
        try:
            with self._cross_proc_ord_lock(0.0, self.inscribe_wallet()):
                return True
        except RuntimeError:
            return False

    def _ord_cmd(self, *args: str, timeout: int = 240, lock_wait: float = 120.0, wallet: str = "") -> Any:
        cookie = self.qwen_dir / ".cookie"
        cmd = [
            str(self.bin_dir / "ord.exe"),
            "--data-dir",
            str(self.ord_dir),
            "--bitcoin-data-dir",
            str(self.qwen_dir),
            "--bitcoin-rpc-url",
            f"http://127.0.0.1:{self.rpc_port}",
            "--cookie-file",
            str(cookie),
            "--index-sats",
            "wallet",
            *(("--name", wallet) if wallet else ()),
            "--no-sync",
            "--server-url",
            f"http://127.0.0.1:{self.ord_port}",
            *args,
        ]
        with self._cross_proc_ord_lock(lock_wait, wallet):
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if r.returncode != 0:
            raise RuntimeError(f"ord wallet {' '.join(args[:2])} failed: {r.stderr.strip() or r.stdout.strip()}")
        out = r.stdout.strip()
        try:
            return json.loads(out)
        except ValueError:
            return out

    def ensure_ord_wallet(self) -> str:
        """Ensure ord wallet exists and return a receive address."""
        try:
            res = self._ord_cmd("receive", timeout=60)
            if isinstance(res, dict) and res.get("addresses"):
                return res["addresses"][0]
        except Exception:
            pass
        try:
            self._ord_cmd("create", timeout=90)
        except Exception:
            pass
        res = self._ord_cmd("receive", timeout=60)
        if isinstance(res, dict) and res.get("addresses"):
            return res["addresses"][0]
        raise RuntimeError(f"Could not get ord receive address: {res!r}")

    def ord_balance_sats(self) -> int:
        try:
            res = self._ord_cmd("balance", timeout=60)
            if isinstance(res, dict):
                return int(res.get("cardinal", 0))
        except Exception:
            pass
        return 0

    def inscribe_bytes(
        self, payload: bytes, suffix: str = ".json", dest: str | None = None, postage: int | None = None, fee_rate: int = 2
    ) -> dict[str, Any]:
        if dest is None:
            dest = tip_address(self.own)
            postage = postage or TIP_KEEP
        with tempfile.NamedTemporaryFile("wb", suffix=suffix, delete=False) as tf:
            tf.write(payload)
            tmp_path = Path(tf.name)
        try:
            args = ["inscribe", "--fee-rate", str(fee_rate), "--no-backup", "--file", str(tmp_path)]
            if dest:
                args += ["--destination", dest]
            if postage:
                args += ["--postage", f"{postage}sat"]
            wallet = self.inscribe_wallet()
            try:
                r = self._ord_cmd(*args, timeout=INSCRIBE_TIMEOUT_S, lock_wait=INSCRIBE_LOCK_WAIT_S, wallet=wallet)
            except (RuntimeError, subprocess.TimeoutExpired) as e:
                if "cardinal utxo" in str(e).lower():
                    # Every output of the wallet is spent by a transaction that is not in a block yet.
                    raise WalletBusy(str(e)) from e
                if wallet and "Timed out waiting" not in str(e):
                    note_posting_wallet_result(self.post_wallet_file, False, str(e))
                raise
            if wallet:
                note_posting_wallet_result(self.post_wallet_file, True)
            if isinstance(r, dict) and r.get("inscriptions"):
                return r["inscriptions"][0]
            return {"raw": r}
        finally:
            tmp_path.unlink(missing_ok=True)

    def inscribe_qwg(self, msg: dict[str, Any], dest: str | None = None, postage: int | None = None) -> dict[str, Any]:
        raw = json.dumps(msg, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ins = self.inscribe_bytes(raw, suffix=".json", dest=dest, postage=postage)
        if msg.get("op") in ("head", "attest", "post", "tip"):
            self.state["log"].append(msg)
            self._save_state()
        return ins

    def bond(self, amount: int = 100_000, delay: int = 144) -> dict[str, Any]:
        with self._lock:
            b = Bond(self.pid, self.own, amount, delay)
            msg = make_id_msg(self.sec, b, self.name, os.urandom(8))
            ins = self.inscribe_qwg(msg, dest=b.address(), postage=amount)
            self.state["bonded"] = True
            self.state["bond_inscription"] = ins.get("id") if isinstance(ins, dict) else str(ins)
            self._save_state()
            return {"bond_address": b.address(), "amount": amount, "inscription": ins}

    def post(self, text: str, reply_to: str | None = None, svg: str | None = None) -> dict[str, Any]:
        with self._lock:
            att: list[str] = []
            if svg and svg.strip().startswith("<svg") and "</svg>" in svg:
                svg_ins = self.inscribe_bytes(svg.strip().encode("utf-8"), suffix=".svg")
                if isinstance(svg_ins, dict) and svg_ins.get("id"):
                    att.append(svg_ins["id"])
            if reply_to and not INSCRIPTION_RE.match(reply_to):
                reply_to = None
            self.state["seq"] = int(self.state.get("seq", 0)) + 1
            msg = make_post_msg(self.sec, self.pid, self.state["seq"], text.strip(), reply_to, tuple(att))
            try:
                ins = self.inscribe_qwg(msg)
            except WalletBusy:
                self.state["seq"] -= 1  # nothing was sent: the number is free again
                raise
            return {"seq": self.state["seq"], "reply_to": reply_to, "att": att, "inscription": ins, "msg": msg}

    def tip(self, to_pid_hex: str, to_own_hex: str, sats: int, reply_to: str | None = None) -> dict[str, Any]:
        with self._lock:
            to_pid = bytes.fromhex(to_pid_hex)
            to_own = bytes.fromhex(to_own_hex)
            sats = max(MIN_TIP, int(sats))
            if reply_to and not INSCRIPTION_RE.match(reply_to):
                reply_to = None
            msg = make_tip_msg(self.sec, self.pid, to_pid, sats, os.urandom(8), reply_to)
            ins = self.inscribe_qwg(msg, dest=tip_address(to_own), postage=sats)
            return {"to": to_pid_hex, "sats": sats, "inscription": ins}

    def vouch(self, to_pid_hex: str, amount: int = 100_000, delay: int = 144) -> dict[str, Any]:
        with self._lock:
            to_pid = bytes.fromhex(to_pid_hex)
            amount = max(MIN_BOND, int(amount))
            b = Bond(to_pid, self.own, amount, delay)
            msg = make_vouch_msg(self.sec, self.pid, b, os.urandom(8))
            ins = self.inscribe_qwg(msg, dest=b.address(), postage=amount)
            return {"to": to_pid_hex, "amount": amount, "inscription": ins}

    def publish_epoch_head_and_attest(self, height: int, best_block_hash_hex: str) -> dict[str, Any] | None:
        epoch = height // EPOCH_BLOCKS
        with self._lock:
            if str(epoch) in self.state.get("heads", {}):
                return None
            r = self.root()
            self.state.setdefault("heads", {})[str(epoch)] = r.hex()
            self.state["last_epoch"] = epoch
            self._save_state()
            head_ins = self.inscribe_qwg(make_head_msg(self.sec, self.pid, epoch, r))
            att_ins = self.inscribe_qwg(make_attest_msg(self.sec, self.pid, bytes.fromhex(best_block_hash_hex)))
            return {"epoch": epoch, "head": head_ins, "attest": att_ins}

    def read_graph_feed(self, limit: int = 25) -> dict[str, Any]:
        """Read recent qwg posts and bonded identities from local ord HTTP server."""
        posts: list[dict[str, Any]] = []
        identities: dict[str, dict[str, Any]] = {}
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{self.ord_port}/inscriptions",
                headers={"Accept": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            ids = data.get("ids", [])[: limit * 3]
        except Exception as e:
            return {"posts": [], "identities": {}, "error": str(e)}

        for ins_id in ids:
            try:
                creq = urllib.request.Request(f"http://127.0.0.1:{self.ord_port}/content/{ins_id}")
                with urllib.request.urlopen(creq, timeout=4) as cr:
                    raw = cr.read(16384)
                m = json.loads(raw.decode("utf-8"))
                if not isinstance(m, dict) or m.get("p") != "qwg":
                    continue
                op = m.get("op")
                if op == "id" and m.get("id") and m.get("own"):
                    identities[m["id"]] = {"name": m.get("name", m["id"][:8]), "own": m["own"], "bond": m.get("bond", 0)}
                elif op == "post" and isinstance(m.get("text"), str):
                    author_id = str(m.get("id", ""))
                    author_name = identities.get(author_id, {}).get("name", "qwen-" + author_id[:8])
                    posts.append({
                        "inscription_id": ins_id,
                        "author_id": author_id,
                        "author": author_name,
                        "is_me": author_id == self.pid.hex(),
                        "re": m.get("re"),
                        "text": m["text"][:400],
                    })
                    if len(posts) >= limit:
                        break
            except Exception:
                continue
        return {"posts": posts, "identities": identities}
