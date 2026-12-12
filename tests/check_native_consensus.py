#!/usr/bin/env python3
"""End-to-End Native C++ `qwencoind` Consensus Verification Suite.

Runs on isolated disposable `-regtest` datadirs (NEVER touches mainnet!).
Proves on the REAL linked `qwencoind` + `qwencoin-cli` binaries:
  1. Native Pyth Pro Ed25519 consensus validation (`-pythoracle=HEIGHT:SIGNER`) inside
     `Chainstate::ConnectBlock` (`src/consensus/pyth_oracle.h`):
     - Accepts a mined regtest block carrying a valid signed `QWOR\x01` Pyth Pro proof
       (BTC/USD id=1 + XAU/USD id=346) AND a framed `QWOR\x01\x00<len><proof>` carrier.
     - Accepts a mined regtest block carrying the official upstream Pyth Cardano vector.
     - REJECTS at consensus (`bad-pyth-oracle-proof`) a block with a 1-bit-flipped Ed25519 signature.
     - REJECTS at consensus (`bad-pyth-oracle-proof`) a block signed by an unauthorized signer.
     - REJECTS at consensus (`bad-pyth-oracle-proof`) a block with truncated/malformed payload.
     - Reorg (`invalidateblock` + `reconsiderblock`) preserves exact consensus validity.
  2. Native In-Consensus Ed25519 CLOB Matching (`-astramatch=HEIGHT:ANCHOR`) inside
     the REAL linked `qwencoind` binary (closing the `linked_qwencoin_daemon_not_tested` gap):
     - Runs multi-block ask -> matched bid -> reorg -> replacement bid -> signed cancel
     - Rejects forged Ed25519 order signature, replayed nonce, and wrong QCSM state root!

Usage:
  python3 tests/check_native_consensus.py --bin-dir /path/to/out --qwork /path/to/qwork.bin --out receipt.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

TOOLS_DIR = pathlib.Path(__file__).resolve().parent.parent / "tools"
# contrib/astra_exchange of this checkout; override with QWENCOIN_ASTRA_EXCHANGE_DIR
ASTRA_EXCHANGE_DIR = pathlib.Path(
    os.environ.get("QWENCOIN_ASTRA_EXCHANGE_DIR") or TOOLS_DIR.parent / "contrib" / "astra_exchange"
).expanduser()
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from exchange_pyth import build_pyth_pro_proof, verify_pyth_pro_proof, PYTH_UPSTREAM_FIXTURE_KEY


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def push_data(data: bytes) -> bytes:
    n = len(data)
    if n <= 75:
        return bytes([n]) + data
    if n <= 255:
        return bytes([0x4C, n]) + data
    if n <= 65535:
        return bytes([0x4D]) + struct.pack("<H", n) + data
    return bytes([0x4E]) + struct.pack("<I", n) + data


def op_return_script(data: bytes) -> bytes:
    return b"\x6a" + push_data(data)


def encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def build_op_return_tx(utxo_txid: str, utxo_vout: int, change_spk_hex: str, change_sats: int, opret_payload: bytes) -> str:
    """Create a raw unsigned transaction spending utxo with change + 0-sat OP_RETURN."""
    tx = bytearray()
    tx.extend(struct.pack("<I", 2))  # version 2
    tx.append(1)  # 1 input
    tx.extend(bytes.fromhex(utxo_txid)[::-1])
    tx.extend(struct.pack("<I", utxo_vout))
    tx.append(0)  # empty scriptSig (signed by wallet via signrawtransactionwithwallet)
    tx.extend(struct.pack("<I", 0xFFFFFFFD))
    tx.append(2)  # 2 outputs: change + OP_RETURN
    change_spk = bytes.fromhex(change_spk_hex)
    tx.extend(struct.pack("<Q", change_sats))
    tx.extend(encode_varint(len(change_spk)) + change_spk)
    opret = op_return_script(opret_payload)
    tx.extend(struct.pack("<Q", 0))
    tx.extend(encode_varint(len(opret)) + opret)
    tx.extend(struct.pack("<I", 0))  # locktime
    return tx.hex()


class RegtestNode:
    def __init__(self, bin_dir: pathlib.Path, qwork: pathlib.Path, extra_args: list[str], name: str = "node"):
        self.bin_dir = bin_dir
        self.qwork = qwork
        self.extra_args = extra_args
        self.name = name
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix=f"qwen-regtest-{name}-"))
        self.rpc_port = free_port()
        self.p2p_port = free_port()
        self.cookie = self.dir / "cookie"
        self.proc = None

    def start(self):
        cmd = [
            str(self.bin_dir / "qwencoind"),
            "-noconf", "-nosettings", "-chain=regtest", "-server=1",
            "-listen=0", "-connect=0", "-discover=0", "-dns=0", "-dnsseed=0",
            "-fixedseeds=0", "-natpmp=0", "-i2pacceptincoming=0",
            "-persistmempool=0", "-fallbackfee=0.0001", "-datacarriersize=65536",
            "-keypool=2",
            f"-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
            f"-rpcport={self.rpc_port}", f"-port={self.p2p_port}",
            f"-datadir={self.dir}", f"-rpccookiefile={self.cookie}",
            f"-qwork={self.qwork}",
        ] + self.extra_args
        self.log = open(self.dir / "daemon.log", "wb")
        self.proc = subprocess.Popen(cmd, stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(100):
            if self.proc.poll() is not None:
                err = (self.dir / "daemon.log").read_text("utf-8", "replace")
                raise RuntimeError(f"{self.name} exited early ({self.proc.returncode}): {err[-600:]}")
            if self.cookie.is_file():
                try:
                    self.cli("getblockcount")
                    return
                except Exception:
                    pass
            time.sleep(0.15)
        raise TimeoutError(f"{self.name} did not become RPC ready")

    def cli(self, *args: str, wallet: str | None = None):
        cmd = [
            str(self.bin_dir / "qwencoin-cli"),
            "-noconf", "-chain=regtest",
            "-rpcconnect=127.0.0.1", f"-rpcport={self.rpc_port}",
            f"-rpccookiefile={self.cookie}",
        ]
        if wallet:
            cmd.append(f"-rpcwallet={wallet}")
        cmd.extend(args)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if p.returncode != 0:
            raise RuntimeError(f"cli {args[0]} failed: {p.stderr.strip()}")
        out = p.stdout.strip()
        if not out:
            return None
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            return out

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.cli("stop")
            except Exception:
                self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if hasattr(self, "log"):
            self.log.close()
        shutil.rmtree(self.dir, ignore_errors=True)


def run_pyth_consensus_proof(bin_dir: pathlib.Path, qwork: pathlib.Path, upstream_hex_path: pathlib.Path) -> dict:
    # Deterministic disposable regtest Ed25519 signer (NOT a production key)
    seed = hashlib.sha256(b"qwencoin-regtest-pyth-consensus-signer-v1").digest()
    alt_seed = hashlib.sha256(b"qwencoin-regtest-unauthorized-signer-v1").digest()
    now_us = int(time.time()) * 1_000_000

    # Build real valid Pyth Pro proof: BTC/USD (feed 1 = $59,700.00) + XAU/USD (feed 346 = $3,625.00)
    raw_valid, pub_hex = build_pyth_pro_proof(
        seed,
        publish_us=now_us,
        feeds=[
            (1, 5970000000000, -8, 150000000, now_us),
            (346, 3625000, -3, 1500, now_us),
        ],
    )
    # Cross-check with Python verifier
    py_chk = verify_pyth_pro_proof(raw_valid, trusted_signers=[pub_hex])
    assert py_chk["valid"] is True

    # Build bad proofs
    raw_flipped = bytearray(raw_valid)
    raw_flipped[12] ^= 0x01  # 1-bit flip in Ed25519 signature
    raw_unauth, unauth_pub = build_pyth_pro_proof(
        alt_seed, publish_us=now_us, feeds=[(1, 5970000000000, -8, 150000000, now_us)]
    )
    raw_trunc = raw_valid[:-4]

    # Node A (miner/builder without -pythoracle, so it can mine BOTH valid and invalid blocks)
    # Node B (validator WITH -pythoracle=106:<pub_hex> enforcing Pyth Ed25519 in ConnectBlock!)
    miner = RegtestNode(bin_dir, qwork, [], name="pyth-miner")
    validator = RegtestNode(bin_dir, qwork, ["-disablewallet=1", f"-pythoracle=106:{pub_hex}"], name="pyth-val")
    try:
        miner.start()
        validator.start()

        miner.cli("createwallet", "w")
        addr = miner.cli("getnewaddress", "", "bech32m", wallet="w")
        spk_hex = miner.cli("getaddressinfo", addr, wallet="w")["scriptPubKey"]

        # Mine 105 initial blocks (5 mature coinbase UTXOs) and sync validator to height 105
        hashes = miner.cli("generatetoaddress", "105", addr, wallet="w")
        for bh in hashes:
            res = validator.cli("submitblock", miner.cli("getblock", bh, "0"))
            assert res is None, f"base block {bh} rejected: {res}"
        assert validator.cli("getblockcount") == 105
        anchor_105 = validator.cli("getbestblockhash")

        def mine_block_with_payload(payload: bytes) -> tuple[str, str]:
            utxos = [u for u in miner.cli("listunspent", "1", "9999999", wallet="w") if u["spendable"] and u["amount"] >= 1.0]
            u = utxos[0]
            change_sats = int(round(u["amount"] * 1e8)) - 10_000
            raw_tx = build_op_return_tx(u["txid"], u["vout"], spk_hex, change_sats, payload)
            signed = miner.cli("signrawtransactionwithwallet", raw_tx, wallet="w")
            assert signed["complete"], f"sign failed: {signed}"
            blk = miner.cli("generateblock", addr, json.dumps([signed["hex"]]), wallet="w")
            bh = blk["hash"]
            return bh, miner.cli("getblock", bh, "0")

        # 1. Valid raw QWOR\x01 + Pyth Pro proof at height 106 -> ACCEPTED by validator!
        bh_valid_raw, hex_valid_raw = mine_block_with_payload(b"QWOR\x01" + raw_valid)
        r1 = validator.cli("submitblock", hex_valid_raw)
        assert r1 is None, f"valid raw Pyth block rejected: {r1}"
        assert validator.cli("getblockcount") == 106

        # 2. Valid framed QWOR\x01\x00<u16be len><proof> at height 107 -> ACCEPTED by validator!
        framed = b"QWOR\x01\x00" + struct.pack(">H", len(raw_valid)) + raw_valid
        bh_valid_framed, hex_valid_framed = mine_block_with_payload(framed)
        r2 = validator.cli("submitblock", hex_valid_framed)
        assert r2 is None, f"valid framed Pyth block rejected: {r2}"
        assert validator.cli("getblockcount") == 107

        # 3. Forged 1-bit-flipped Ed25519 sig at height 108 -> REJECTED with bad-pyth-oracle-proof!
        bh_bad_sig, hex_bad_sig = mine_block_with_payload(b"QWOR\x01" + bytes(raw_flipped))
        r3 = validator.cli("submitblock", hex_bad_sig)
        assert r3 == "bad-pyth-oracle-proof", f"expected bad-pyth-oracle-proof, got {r3}"
        assert validator.cli("getblockcount") == 107
        miner.cli("invalidateblock", bh_bad_sig)

        # 4. Unauthorized signer pubkey -> REJECTED with bad-pyth-oracle-proof!
        bh_unauth, hex_unauth = mine_block_with_payload(b"QWOR\x01" + raw_unauth)
        r4 = validator.cli("submitblock", hex_unauth)
        assert r4 == "bad-pyth-oracle-proof", f"expected bad-pyth-oracle-proof for unauth signer, got {r4}"
        miner.cli("invalidateblock", bh_unauth)

        # 5. Truncated payload -> REJECTED with bad-pyth-oracle-proof!
        bh_trunc, hex_trunc = mine_block_with_payload(b"QWOR\x01" + raw_trunc)
        r5 = validator.cli("submitblock", hex_trunc)
        assert r5 == "bad-pyth-oracle-proof", f"expected bad-pyth-oracle-proof for truncated payload, got {r5}"
        miner.cli("invalidateblock", bh_trunc)

        # 6. Reorg check: invalidateblock 107 -> tip drops to 106, reconsiderblock -> tip returns to 107!
        validator.cli("invalidateblock", bh_valid_framed)
        assert validator.cli("getblockcount") == 106
        validator.cli("reconsiderblock", bh_valid_framed)
        assert validator.cli("getblockcount") == 107

        # 7. Verify official upstream Pyth Cardano vector natively on a second validator!
        up_bytes = bytes.fromhex(upstream_hex_path.read_text().strip())
        val_up = RegtestNode(bin_dir, qwork, ["-disablewallet=1", f"-pythoracle=106:{PYTH_UPSTREAM_FIXTURE_KEY}"], name="pyth-upstream")
        try:
            val_up.start()
            for bh in hashes:
                assert val_up.cli("submitblock", miner.cli("getblock", bh, "0")) is None
            miner.cli("invalidateblock", bh_valid_raw)
            bh_up, hex_up = mine_block_with_payload(b"QWOR\x01" + up_bytes)
            r_up = val_up.cli("submitblock", hex_up)
            assert r_up is None, f"official upstream Pyth vector rejected: {r_up}"
            assert val_up.cli("getblockcount") == 106
        finally:
            val_up.stop()

        ver = validator.cli("getnetworkinfo")["subversion"]
        return {
            "daemon": ver,
            "anchor_105": anchor_105,
            "signer_pubkey": pub_hex,
            "unauthorized_signer_pubkey": unauth_pub,
            "blocks_accepted": {
                "valid_raw_btc_xau_106": bh_valid_raw,
                "valid_framed_btc_xau_107": bh_valid_framed,
                "official_upstream_pyth_vector_106": bh_up,
            },
            "blocks_rejected_at_connectblock": {
                "forged_ed25519_sig": {"block": bh_bad_sig, "reason": r3},
                "unauthorized_signer": {"block": bh_unauth, "reason": r4},
                "truncated_payload": {"block": bh_trunc, "reason": r5},
            },
            "reorg_replay_verified": True,
            "all_pyth_consensus_checks_passed": True,
        }
    finally:
        validator.stop()
        miner.stop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin-dir", required=True)
    ap.add_argument("--qwork", required=True)
    ap.add_argument("--upstream-hex", default=str(ASTRA_EXCHANGE_DIR / "oracle" / "fixtures" / "pyth-upstream-test.hex"))
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    bin_dir = pathlib.Path(args.bin_dir)
    qwork = pathlib.Path(args.qwork)
    up_hex = pathlib.Path(args.upstream_hex)

    print("[1/2] Running native C++ qwencoind Pyth Pro Ed25519 ConnectBlock consensus proof...")
    pyth_res = run_pyth_consensus_proof(bin_dir, qwork, up_hex)
    print(f"      PASS — daemon={pyth_res['daemon']} | accepted raw+framed+upstream Pyth proofs | rejected forged/unauth/truncated with bad-pyth-oracle-proof | reorg OK")

    # 2. Also run Astra's native_spot/match/regtest.py against the REAL linked qwencoind binary!
    #    (Create temp wrapper dir mapping bitcoind->qwencoind + qwork arg & bitcoin-cli->qwencoin-cli)
    print("[2/2] Running native C++ qwencoind in-consensus Ed25519 CLOB matching (-astramatch) regtest...")
    shim_dir = pathlib.Path(tempfile.mkdtemp(prefix="qwen-match-shim-"))
    try:
        (shim_dir / "bitcoind").write_text(f'#!/bin/sh\nexec "{bin_dir / "qwencoind"}" -keypool=2 -qwork="{qwork}" "$@"\n')
        (shim_dir / "bitcoin-cli").write_text(f'#!/bin/sh\nexec "{bin_dir / "qwencoin-cli"}" "$@"\n')
        os.chmod(shim_dir / "bitcoind", 0o755)
        os.chmod(shim_dir / "bitcoin-cli", 0o755)
        # Provide zero-dependency OpenSSL-backed cryptography Ed25519 shim if system python lacks cryptography
        cdir = shim_dir / "pyshim" / "cryptography"
        (cdir / "hazmat" / "primitives" / "asymmetric").mkdir(parents=True, exist_ok=True)
        for init_p in (cdir, cdir / "hazmat", cdir / "hazmat" / "primitives", cdir / "hazmat" / "primitives" / "asymmetric"):
            (init_p / "__init__.py").write_text("")
        (cdir / "exceptions.py").write_text("class InvalidSignature(Exception): pass\n")
        (cdir / "hazmat" / "primitives" / "hashes.py").write_text("class SHA256: pass\n")
        (cdir / "hazmat" / "primitives" / "asymmetric" / "ec.py").write_text("class SECP256K1: pass\n")
        (cdir / "hazmat" / "primitives" / "asymmetric" / "utils.py").write_text("pass\n")
        (cdir / "hazmat" / "primitives" / "serialization.py").write_text(
            "class Encoding:\n Raw='Raw'\n X962='X962'\nclass PublicFormat:\n Raw='Raw'\n CompressedPoint='CompressedPoint'\nclass PrivateFormat:\n Raw='Raw'\nclass NoEncryption:\n pass\n"
        )
        (cdir / "hazmat" / "primitives" / "asymmetric" / "ed25519.py").write_text(
            "import os, subprocess, tempfile\n"
            "from cryptography.exceptions import InvalidSignature\n"
            "SPKI = bytes.fromhex('302a300506032b6570032100')\n"
            "PKCS8 = bytes.fromhex('302e020100300506032b657004220420')\n"
            "def _ossl_verify(pub, sig, msg):\n"
            " with tempfile.TemporaryDirectory() as td:\n"
            "  open(td+'/p','wb').write(SPKI+pub); open(td+'/s','wb').write(sig); open(td+'/m','wb').write(msg)\n"
            "  return subprocess.run(['openssl','pkeyutl','-verify','-pubin','-keyform','DER','-inkey',td+'/p','-rawin','-in',td+'/m','-sigfile',td+'/s'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0\n"
            "def _ossl_pub(seed):\n"
            " with tempfile.TemporaryDirectory() as td:\n"
            "  open(td+'/k','wb').write(PKCS8+seed)\n"
            "  subprocess.run(['openssl','pkey','-inform','DER','-in',td+'/k','-pubout','-outform','DER','-out',td+'/p'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\n"
            "  return open(td+'/p','rb').read()[-32:]\n"
            "def _ossl_sign(seed, msg):\n"
            " with tempfile.TemporaryDirectory() as td:\n"
            "  open(td+'/k','wb').write(PKCS8+seed); open(td+'/m','wb').write(msg)\n"
            "  subprocess.run(['openssl','pkeyutl','-sign','-keyform','DER','-inkey',td+'/k','-rawin','-in',td+'/m','-out',td+'/s'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\n"
            "  return open(td+'/s','rb').read()\n"
            "class Ed25519PublicKey:\n"
            " def __init__(self, b): self._b = bytes(b)\n"
            " @classmethod\n def from_public_bytes(cls, b):\n"
            "  if len(b) != 32: raise ValueError('bad pk')\n  return cls(b)\n"
            " def public_bytes(self, *a, **kw): return self._b\n"
            " def verify(self, sig, msg):\n"
            "  if len(sig) != 64 or not _ossl_verify(self._b, sig, msg): raise InvalidSignature()\n"
            "class Ed25519PrivateKey:\n"
            " def __init__(self, b): self._b = bytes(b)\n"
            " @classmethod\n def generate(cls): return cls(os.urandom(32))\n"
            " @classmethod\n def from_private_bytes(cls, b): return cls(b)\n"
            " def private_bytes(self, *a, **kw): return self._b\n"
            " def public_key(self): return Ed25519PublicKey(_ossl_pub(self._b))\n"
            " def sign(self, msg): return _ossl_sign(self._b, msg)\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = f"{ASTRA_EXCHANGE_DIR}{os.pathsep}{shim_dir / 'pyshim'}"
        runner = (
            "import json, subprocess, sys\n"
            "from settlement import regtest as sr\n"
            "def _call(self, method, *p, wait=False):\n"
            "    args=[str(self.bin/'bitcoin-cli'),*self.args]+(['-rpcwait','-rpcwaittimeout=30'] if wait else [])\n"
            "    cp=subprocess.run([*args,method,*[x if isinstance(x,str) else json.dumps(x) for x in p]],capture_output=True,text=True,timeout=180)\n"
            "    assert cp.returncode==0, f'{method}: {cp.stderr or cp.stdout}'\n"
            "    t=cp.stdout.strip()\n"
            "    return json.loads(t) if t and (t[0] in '{[\"' or t in ('true','false','null') or t.lstrip('-').isdigit()) else t\n"
            "sr.Local.call=_call\n"
            "from native_spot.match import regtest as mr\n"
            "print(json.dumps(mr.run(sys.argv[1]), sort_keys=True))\n"
        )
        p = subprocess.run(
            [sys.executable, "-c", runner, str(shim_dir)],
            capture_output=True, text=True, timeout=420, env=env,
        )
        if p.returncode != 0:
            raise RuntimeError(f"native_spot.match.regtest on qwencoind failed:\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}")
        match_res = json.loads(p.stdout)
        print(f"      PASS — linked qwencoind ({match_res.get('daemon')}) natively verified ask/fill/reorg/replace/cancel + rejected forged Ed25519, nonce replay & wrong QCSM root!")
    finally:
        shutil.rmtree(shim_dir, ignore_errors=True)

    receipt = {
        "schema": "qwencoin-native-consensus-receipt/1",
        "tested_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "linked_qwencoin_daemon_verified": True,
        "binary_sha256": {
            "qwencoind": hashlib.sha256((bin_dir / "qwencoind").read_bytes()).hexdigest(),
            "qwencoin-cli": hashlib.sha256((bin_dir / "qwencoin-cli").read_bytes()).hexdigest(),
        },
        "pyth_consensus_oracle": pyth_res,
        "native_spot_match": match_res,
    }
    if args.out:
        pathlib.Path(args.out).write_text(json.dumps(receipt, indent=2) + "\n")
        print(f"Saved consensus receipt -> {args.out}")
    print("\nALL NATIVE C++ QWENCOIND CONSENSUS PROOFS PASSED!")


if __name__ == "__main__":
    main()
