"""Ephemeral, wallet-free hashfund regtest for local browser integration tests.

Only standard regtest wire blocks are accepted. No P2P, no network fetches,
no existing node configuration. This is distinct from Qwencoin's QWork.
"""

import base64
import hashlib
import http.client
import io
import json
import os
import platform
import re
import socket
import struct
import subprocess
import tarfile
import tempfile
import threading
import time
from pathlib import Path

DEFAULT_ARCHIVE = Path(os.environ.get("HASHFUN_ARCHIVE") or Path.home() / ".qwfork/hashfun/v0.2.0/hashfun-0.2.0.tgz")
# Pinned in the canonical repository's HASHFUNPKG.
ARCHIVE_SHA256 = "8fdaefc6a69337b406b15a208f7f47f8074f55388e10c419dc88a101120d2194"
GENESIS = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
MAX_BLOCK_BYTES = 4_000_000


def _extract(archive, binary):
    arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64"}[platform.machine()]
    member = f"package/prebuilt/{platform.system().lower()}-{arch}/hashfund"
    with archive.open("rb") as src:
        digest = hashlib.sha256()
        for chunk in iter(lambda: src.read(1024 * 1024), b""):
            digest.update(chunk)
        if digest.hexdigest() != ARCHIVE_SHA256:
            raise ValueError("hashfun package does not match HASHFUNPKG")
        src.seek(0)
        with tarfile.open(fileobj=src, mode="r|gz") as package:
            for entry in package:
                if entry.name == member and entry.isfile():
                    binary.write_bytes(package.extractfile(entry).read())
                    binary.chmod(0o700)
                    return
    raise ValueError(f"Missing native binary {member}")


def _decode(hex_string):
    """Check framing first. Native DecodeHexBlk can ignore bytes after a block."""
    if (not isinstance(hex_string, str) or not 162 <= len(hex_string) <= 2 * MAX_BLOCK_BYTES
            or not re.fullmatch(r"[0-9a-fA-F]+", hex_string)):
        raise ValueError("invalid block data")
    raw = bytes.fromhex(hex_string)
    stream = io.BytesIO(raw)

    def take(n):
        if n > len(raw) - stream.tell():
            raise ValueError("truncated block")
        return stream.read(n)

    def count():
        prefix = take(1)[0]
        return prefix if prefix < 253 else int.from_bytes(take(1 << (prefix - 252)), "little")

    if take(80)[1] & 1:
        raise ValueError("expected a plain regtest block")
    for _ in range(count()):
        take(4)
        inputs = count()
        witness = inputs == 0
        if witness:
            if take(1) != b"\x01":
                raise ValueError("invalid transaction flags")
            inputs = count()
        for _ in range(inputs):
            take(36)
            take(count())
            take(4)
        for _ in range(count()):
            take(8)
            take(count())
        if witness:
            for _ in range(inputs):
                for _ in range(count()):
                    take(count())
        take(4)
    if stream.tell() != len(raw):
        raise ValueError("trailing block data")
    return raw


def _sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _solve(header):
    """Only a single, bounded 0x207fffff regtest candidate."""
    if len(header) != 76 or header[72:] != bytes.fromhex("ffff7f20"):
        raise ValueError("expected a regtest template")
    for nonce in range(128):
        candidate = header + struct.pack("<I", nonce)
        if int.from_bytes(_sha256d(candidate), "little") <= 0x7fffff << 232:
            return candidate
    raise ValueError("regtest nonce bound reached")


def _candidate(template):
    # hashfund generateblock adds an AuxPoW parent. Use its native plain PoW
    # template instead so the wire format has a standard 80-byte header.
    height = template["height"]
    if not 1 <= height <= 127 or template["transactions"]:
        raise ValueError("expected an empty regtest template at height 1..127")
    # Minimal BIP34 height push plus a pad byte at heights 1..16.
    script = bytes([0x50 + height, 0]) if height <= 16 else bytes([1, height])
    # qwencoind regtest requires sequence 0xfffffffe and locktime height - 1.
    coinbase = (struct.pack("<IB", 2, 1) + bytes(32) + bytes.fromhex("ffffffff02") + script
                + bytes.fromhex("feffffff01") + struct.pack("<Q", template["coinbasevalue"])
                + bytes.fromhex("016a") + struct.pack("<I",height - 1))  # one output, OP_RETURN
    header = (struct.pack("<I", template["version"])
              + bytes.fromhex(template["previousblockhash"])[::-1] + _sha256d(coinbase)
              + struct.pack("<II", max(template["curtime"], template["mintime"]), int(template["bits"], 16)))
    return (_solve(header) + bytes([1]) + coinbase).hex()


class Node:
    def __init__(self, archive_path=DEFAULT_ARCHIVE):
        self.archive = Path(archive_path).expanduser()
        self._lock = threading.RLock()
        self._process = None

    def _binary(self, directory):
        binary = directory / "hashfund"
        _extract(self.archive, binary)
        return [str(binary), "-allowbtcchains=1"]

    def __enter__(self):
        self._temp = tempfile.TemporaryDirectory(prefix="browser-regtest-")
        try:
            directory = Path(self._temp.name)
            command = self._binary(directory)
            self._cookie = directory / "regtest" / ".cookie"
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                self._port = sock.getsockname()[1]
            self._process = subprocess.Popen([
                *command, f"-datadir={directory}", "-regtest",
                "-disablewallet", "-networkactive=0", "-listen=0", "-connect=0",
                "-dnsseed=0", "-fixedseeds=0", "-discover=0", "-listenonion=0",
                "-server", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
                f"-rpcport={self._port}", "-dbcache=8", "-par=1", "-rpcthreads=1",
                "-debuglogfile=0", "-printtoconsole=0",
            ], cwd=directory, env={"HOME": str(directory)}, stdin=subprocess.DEVNULL,
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if self._process.poll() is not None:
                    raise RuntimeError("isolated regtest node failed to start")
                try:
                    tip = self.tip()
                    break
                except (OSError, ValueError, http.client.HTTPException):
                    time.sleep(0.05)
            else:
                raise TimeoutError("regtest startup timed out")
            net = self._rpc("getnetworkinfo")
            if tip != {"height": 0, "hash": GENESIS} or net["networkactive"] or net["connections"]:
                raise RuntimeError("fresh offline regtest required")
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *exc):
        if self._process is not None and self._process.poll() is None:
            self._process.terminate()
            try:
                self._process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait()
        self._temp.cleanup()

    def _rpc(self, method, *params):
        auth = base64.b64encode(self._cookie.read_bytes().strip()).decode()
        conn = http.client.HTTPConnection("127.0.0.1", self._port, timeout=10)
        try:
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
            conn.request("POST", "/", body, {"Authorization": "Basic " + auth,
                                             "Content-Type": "application/json"})
            reply = json.load(conn.getresponse())
        finally:
            conn.close()
        if reply.get("error"):
            raise ValueError(reply["error"]["message"])
        return reply["result"]

    def tip(self):
        info = self._rpc("getblockchaininfo")
        if info["chain"] != "regtest":
            raise RuntimeError("regtest required")
        return {"height": info["blocks"], "hash": info["bestblockhash"]}

    def block(self, height):
        return self._rpc("getblock", self._rpc("getblockhash", height), 0)

    def advance(self):
        with self._lock:
            self.tip()
            template = self._rpc("getblocktemplate", {"rules": ["segwit"]})
            return self.accept(_candidate(template))

    def accept(self, hex_string):
        raw = _decode(hex_string)
        with self._lock:
            previous = self.tip()
            if raw[4:36][::-1].hex() != previous["hash"]:
                raise ValueError("block must extend the current tip")
            # Proposal validation checks the original payload before submitblock
            # can fill in a missing coinbase witness. Submission also checks PoW.
            reason = self._rpc("getblocktemplate", {"mode": "proposal", "data": hex_string})
            if reason is None:
                reason = self._rpc("submitblock", hex_string)
            if reason is not None:
                raise ValueError(reason)
            expected = _sha256d(raw[:80])[::-1].hex()
            tip = self.tip()
            if tip != {"height": previous["height"] + 1, "hash": expected}:
                raise ValueError("block is not the new active tip")
            return tip
