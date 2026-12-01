#!/usr/bin/env python3
"""Full offline integration test suite for `qwencoin_stratum_bridge.py`.

Verifies end-to-end without starting `qwencoind` or touching external networks:
  1. Static AST & hygiene audit: zero `hashlib` in `qwencoin_stratum_bridge.py`, zero hardcoded user paths.
  2. Weight-resident arbitrary-length SHA-256 parity against stdlib oracle (0 B .. 256 B, incl. 120/121 B boundary).
  3. BIP 54 / BIP 34 / BIP 141 coinbase serialization (`nLockTime = height - 1`, `nSequence = 0xFFFFFFFE`,
     BIP 34 heights 0..975523, 64-byte stripped tx guard, SegWit witness commitment & witness stack,
     Bech32/Bech32m/Base58Check address decoding).
  4. 80-byte header assembly, Stratum merkle branch folding, and Qwencoin genesis + golden header
     QWork/1 share validation strictly via `model-qwencoin-circuits.safetensors`.
  5. Live loopback Stratum-v1 TCP session on an ephemeral port (`127.0.0.1:0`):
     `mining.subscribe`, `mining.authorize`, `mining.set_difficulty`, `mining.notify`,
     low-diff share acceptance, bad-nonce rejection, duplicate & stale job rejection,
     live job broadcast, full SegWit+BIP 54 `submitblock` assembly, and per-worker H/s stats.
"""
from __future__ import annotations

import ast
import hashlib  # Test oracle ONLY; bridge itself has zero hashlib (verified by AST test below).
import json
import re
import socket
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import qwencoin_stratum_bridge as bridge  # noqa: E402

# Canonical Qwencoin genesis and golden QWork/1 test vectors
GENESIS_HDR80 = bytes(
    [
        1, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        168, 128, 224, 112, 190, 31, 67, 161, 171, 219, 0, 54, 219, 41, 228, 197,
        141, 227, 232, 100, 108, 151, 137, 10, 184, 130, 25, 156, 249, 155, 220, 35,
        96, 73, 245, 106,
        255, 255, 0, 32,
        6, 0, 0, 0,
    ]
)
GENESIS_BLOCK_HASH = "51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5"
GENESIS_MERKLE_DISPLAY = "23dc9bf99c1982b80a89976c64e8e38dc5e429db3600dbaba1431fbe70e080a8"
GENESIS_QWORK_DIGEST = "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"
GENESIS_QWORK_DISPLAY = "0083bfd7a2ae5796c139f180b33630684eb71751e4b2b3153ffe288da7739d1d"

V2_HDR80 = bytes([1, 0, 0, 0]) + bytes.fromhex("a1b2c3d4") + bytes(68) + bytes.fromhex("a1b2c3d4")
V2_QWORK_DIGEST = "7406475c90fd190c578701c159facea585025a368f52484498bd6b9c74f61a88"

V3_HDR80 = bytes([1, 0, 0, 0]) + bytes.fromhex("deadbeef") + bytes(68) + bytes.fromhex("deadbeef")
V3_QWORK_DIGEST = "9d70d9327209c3c30a464ced25395c1c57169eb2a643bfc39dd75eae1bc0a9ce"


def _sha256d_oracle(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _make_dummy_tx(tag: bytes) -> dict[str, str]:
    """Build a minimal syntactically valid non-coinbase dummy transaction for GBT mock tests."""
    # version(4) + vin=1 + prevout(32+4) + scriptSig + seq(4) + vout=1 + value(8) + spk + locktime(4)
    prev = hashlib.sha256(tag).digest()
    spk = b"\x00\x14" + hashlib.sha256(b"spk:" + tag).digest()[:20]
    raw = (
        struct.pack("<i", 2)
        + b"\x01"
        + prev
        + struct.pack("<I", 0)
        + bytes([len(tag)])
        + tag
        + struct.pack("<I", 0xFFFFFFFD)
        + b"\x01"
        + struct.pack("<Q", 100_000)
        + bytes([len(spk)])
        + spk
        + struct.pack("<I", 0)
    )
    assert len(raw) != 64
    txid = _sha256d_oracle(raw)[::-1].hex()
    return {"data": raw.hex(), "txid": txid, "hash": txid}


class MockQwencoindRPC:
    """Offline in-memory mock for `qwencoind` (`getblocktemplate` + `submitblock`)."""

    def __init__(self, initial_template: dict[str, Any]):
        self.template = initial_template
        self.submitted_blocks: list[str] = []

    def getblocktemplate(self) -> dict[str, Any]:
        return dict(self.template)

    def submitblock(self, block_hex: str) -> str | None:
        self.submitted_blocks.append(block_hex)
        return None  # Bitcoin Core / qwencoind returns null/None on block acceptance


class StratumTCPClient:
    """Minimal newline-delimited Stratum-v1 JSON-RPC client over raw TCP socket."""

    def __init__(self, host: str, port: int, timeout: float = 15.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.rfile = self.sock.makefile("rb")
        self.notifications: list[dict[str, Any]] = []
        self._req_id = 0

    def close(self) -> None:
        try:
            self.rfile.close()
        finally:
            self.sock.close()

    def _read_msg(self) -> dict[str, Any]:
        line = self.rfile.readline()
        if not line:
            raise EOFError("Stratum server closed connection unexpectedly")
        return json.loads(line.decode("utf-8"))

    def request(self, method: str, params: list[Any]) -> dict[str, Any]:
        self._req_id += 1
        req_id = self._req_id
        payload = (json.dumps({"id": req_id, "method": method, "params": params}) + "\n").encode("utf-8")
        self.sock.sendall(payload)
        while True:
            msg = self._read_msg()
            if msg.get("id") == req_id:
                return msg
            self.notifications.append(msg)

    def drain_until(self, predicate, timeout: float = 5.0) -> dict[str, Any]:
        for idx, n in enumerate(self.notifications):
            if predicate(n):
                return self.notifications.pop(idx)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            self.sock.settimeout(remaining)
            msg = self._read_msg()
            if predicate(msg):
                return msg
            self.notifications.append(msg)
        raise TimeoutError("Timed out waiting for Stratum notification")


# ---------------------------------------------------------------------------
# Test 1: Zero hashlib AST audit & Zero hardcoded user paths / secrets audit
# ---------------------------------------------------------------------------


def test_static_hygiene_and_zero_hashlib() -> None:
    bridge_path = HERE / "qwencoin_stratum_bridge.py"
    src = bridge_path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=bridge_path.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name != "hashlib" and not alias.name.startswith("hashlib."), "hashlib import forbidden!"
        elif isinstance(node, ast.ImportFrom):
            assert node.module != "hashlib" and not (node.module or "").startswith("hashlib."), "hashlib import forbidden!"
        elif isinstance(node, ast.Name) and node.id == "hashlib":
            raise AssertionError("hashlib reference forbidden in qwencoin_stratum_bridge.py!")

    # Verify zero hardcoded user paths in bridge, test, and README files.
    forbidden_re = re.compile(r"(?:[A-Za-z]:\\Users\\|/Users/[A-Za-z0-9_.-]+/)")
    for fn in ("qwencoin_stratum_bridge.py", "test_stratum_pool.py", "README.md"):
        p = HERE / fn
        if p.is_file():
            text = p.read_text(encoding="utf-8")
            assert not forbidden_re.search(text), f"Hardcoded local user path found in {fn}!"
    print("[PASS] test_static_hygiene_and_zero_hashlib (AST zero-hashlib + zero hardcoded paths)")


# ---------------------------------------------------------------------------
# Test 2: Weight-resident arbitrary-length SHA-256 parity
# ---------------------------------------------------------------------------


def test_weight_resident_sha256_parity(validator: bridge.WeightResidentValidator) -> None:
    samples = [
        b"",
        b"abc",
        GENESIS_HDR80,
        bytes(range(120)),
        bytes(range(121)),
        bytes(i % 251 for i in range(145)),
        bytes((i * 37) & 0xFF for i in range(192)),
        bytes((i * 73 + 11) & 0xFF for i in range(256)),
    ]
    for data in samples:
        got = validator.sha256(data)
        want = hashlib.sha256(data).digest()
        assert got == want, f"Weight-resident sha256 mismatch at len={len(data)}: {got.hex()} != {want.hex()}"

    genesis_hash_display = validator.sha256d(GENESIS_HDR80)[::-1].hex()
    assert genesis_hash_display == GENESIS_BLOCK_HASH, f"Genesis hash mismatch: {genesis_hash_display}"
    print(f"[PASS] test_weight_resident_sha256_parity (8 lengths 0..256 B + genesis hash {genesis_hash_display[:16]}...)")


# ---------------------------------------------------------------------------
# Test 3: BIP 54, BIP 34, BIP 141 Coinbase Serialization & Address Decoding
# ---------------------------------------------------------------------------


def test_bip54_coinbase_and_addresses(validator: bridge.WeightResidentValidator) -> None:
    # 3a. BIP 34 height encoding exact match with Bitcoin Core `CScript() << nHeight`
    expected_heights = {
        0: b"\x00",
        1: b"\x51",
        16: b"\x60",
        17: b"\x01\x11",
        127: b"\x01\x7f",
        128: b"\x02\x80\x00",
        255: b"\x02\xff\x00",
        256: b"\x02\x00\x01",
        32767: b"\x02\xff\x7f",
        32768: b"\x03\x00\x80\x00",
        975523: b"\x03\xa3\xe2\x0e",
    }
    for h, want in expected_heights.items():
        got = bridge.encode_bip34_height(h)
        assert got == want, f"BIP 34 height {h}: {got.hex()} != {want.hex()}"

    # 3b. Address decoders (Bech32 v0, Bech32m v1 Taproot, Base58Check P2PKH, raw hex)
    p2wpkh_spk = bridge.address_to_script_pubkey("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", validator=validator)
    assert p2wpkh_spk.hex() == "0014751e76e8199196d454941c45d1b3a323f1433bd6", p2wpkh_spk.hex()

    p2tr_spk = bridge.address_to_script_pubkey(
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", validator=validator
    )
    assert p2tr_spk.hex() == "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", p2tr_spk.hex()

    p2pkh_spk = bridge.address_to_script_pubkey("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", validator=validator)
    assert p2pkh_spk.hex() == "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac", p2pkh_spk.hex()

    raw_spk = bridge.address_to_script_pubkey("515175", validator=validator)
    assert raw_spk == b"\x51\x51\x75"

    # 3c. BIP 54 coinbase WITH SegWit witness commitment
    wit_commit_hex = "6a24aa21a9ed" + ("ab" * 32)
    en1, en2 = bytes.fromhex("11223344"), bytes.fromhex("55667788")
    for height in (1, 16, 17, 128, 42069):
        cb = bridge.build_bip54_coinbase_template(
            height=height,
            coinbase_value=50 * 100_000_000,
            payout_script=p2wpkh_spk,
            witness_commitment_hex=wit_commit_hex,
            pool_tag=b"/Ergo-Qwencoin-Pool/",
        )
        stripped = cb.assemble_stripped(en1, en2)
        full_segwit = cb.assemble_for_block(en1, en2)

        assert len(stripped) != 64, "BIP 54 forbids 64-byte stripped transactions"
        parsed_s = bridge.parse_coinbase_transaction(stripped)
        parsed_w = bridge.parse_coinbase_transaction(full_segwit)

        # BIP 54 invariants
        assert parsed_s["n_locktime"] == height - 1, f"bad-cb-locktime at height {height}"
        assert parsed_s["n_sequence"] == 0xFFFFFFFE, "bad-cb-sequence: must be 0xFFFFFFFE"
        assert parsed_w["n_locktime"] == height - 1
        assert parsed_w["n_sequence"] == 0xFFFFFFFE
        # BIP 34 prefix
        assert parsed_s["script_sig"].startswith(bridge.encode_bip34_height(height))
        assert 2 <= len(parsed_s["script_sig"]) <= 100
        assert en1 + en2 in parsed_s["script_sig"]
        # Outputs & SegWit witness structure
        assert not parsed_s["has_witness"]
        assert parsed_w["has_witness"]
        assert parsed_w["witness_stack"] == [b"\x00" * 32]
        assert len(parsed_w["vouts"]) == 2
        assert parsed_w["vouts"][0] == {"value": 50 * 100_000_000, "script_pubkey": p2wpkh_spk}
        assert parsed_w["vouts"][1] == {"value": 0, "script_pubkey": bytes.fromhex(wit_commit_hex)}
        # TXID from stripped coinbase matches oracle strictly via weights (tests >120B weight SHA-256!)
        assert len(stripped) > 120, f"Expected SegWit coinbase > 120 B, got {len(stripped)}"
        assert validator.sha256d(stripped) == _sha256d_oracle(stripped)

    # 3d. BIP 54 64-byte stripped transaction ban guard (force minimal script to try hitting 64 B)
    cb_guard = bridge.build_bip54_coinbase_template(
        height=1,
        coinbase_value=50 * 100_000_000,
        payout_script=b"\x51",
        witness_commitment_hex=None,
        pool_tag=b"",
        extranonce1_size=2,
        extranonce2_size=2,
    )
    stripped_guard = cb_guard.assemble_stripped(b"\x01\x02", b"\x03\x04")
    assert len(stripped_guard) != 64
    parsed_g = bridge.parse_coinbase_transaction(stripped_guard)
    assert parsed_g["n_locktime"] == 0 and parsed_g["n_sequence"] == 0xFFFFFFFE and len(parsed_g["vouts"]) == 1

    print("[PASS] test_bip54_coinbase_and_addresses (BIP 54 locktime/sequence/64B-guard + BIP 34 + SegWit + addr)")


# ---------------------------------------------------------------------------
# Test 4: 80-Byte Header Assembly, Merkle Branch, & Genesis/Golden QWork Validation
# ---------------------------------------------------------------------------


def test_header_merkle_and_golden_qwork(validator: bridge.WeightResidentValidator) -> None:
    # 4a. Reassemble genesis 80-byte header from fields and verify bit-exact equality
    assembled_genesis = bridge.assemble_header80(
        version=1,
        prevhash_internal=bytes(32),
        merkle_root_internal=bytes.fromhex(GENESIS_MERKLE_DISPLAY)[::-1],
        ntime=1794460000,
        nbits=0x2000FFFF,
        nonce=6,
    )
    assert assembled_genesis == GENESIS_HDR80, "Assembled genesis header80 mismatch!"

    coord = bridge.StratumCoordinator(validator=validator, payout_script=b"\x51\x51\x75", default_difficulty=1.0)

    # Genesis passes diff 1.0 (0x00ffff00...) AND block target 0x2000ffff
    res_d1 = coord.validate_header_share(
        assembled_genesis,
        share_difficulty=1.0,
        block_target=bridge.compact_to_target(0x2000FFFF),
    )
    assert res_d1.accepted is True
    assert res_d1.is_block_candidate is True
    assert res_d1.pow_digest_hex == GENESIS_QWORK_DIGEST
    assert res_d1.pow_display_hex == GENESIS_QWORK_DISPLAY
    assert res_d1.block_hash_display == GENESIS_BLOCK_HASH

    # Genesis fails diff 2.0 (target 0x007fff80... < 0x0083bfd7...)
    res_d2 = coord.validate_header_share(assembled_genesis, share_difficulty=2.0)
    assert res_d2.accepted is False
    assert res_d2.error_code == bridge.STRATUM_ERR_LOW_DIFFICULTY

    # Golden receipt headers V2 and V3
    res_v2 = coord.validate_header_share(V2_HDR80, share_difficulty=1.0)
    assert res_v2.pow_digest_hex == V2_QWORK_DIGEST
    res_v3 = coord.validate_header_share(V3_HDR80, share_difficulty=1.0)
    assert res_v3.pow_digest_hex == V3_QWORK_DIGEST

    # 4b. Stratum merkle branch parity against full merkle tree for 0, 1, 2, 3, 5 txs
    cb_txid = validator.sha256d(b"coinbase-tx-0")
    for n_txs in (0, 1, 2, 3, 5):
        txids = [validator.sha256d(f"tx-{i}".encode()) for i in range(n_txs)]
        branch = bridge.build_stratum_merkle_branch(txids, validator)
        got_root = bridge.compute_merkle_root_from_branch(cb_txid, branch, validator)

        # Compute full merkle root independently via oracle
        level = [cb_txid] + txids
        while len(level) > 1:
            if len(level) % 2 == 1:
                level.append(level[-1])
            level = [_sha256d_oracle(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        assert got_root == level[0], f"Merkle root mismatch for n_txs={n_txs}"

    # 4c. Stratum prevhash word-swap round-trip
    prev_disp = GENESIS_BLOCK_HASH
    prev_stratum = bridge.prevhash_display_to_stratum(prev_disp)
    prev_internal = bridge.prevhash_stratum_to_internal(prev_stratum)
    assert prev_internal == bytes.fromhex(prev_disp)[::-1]

    print(
        f"[PASS] test_header_merkle_and_golden_qwork "
        f"(genesis={GENESIS_QWORK_DISPLAY[:16]}... diff1=ACCEPT diff2=REJECT + V2/V3 + merkle 0..5 txs)"
    )


# ---------------------------------------------------------------------------
# Test 5: Real Loopback Stratum-v1 TCP Session (Ephemeral Port)
# ---------------------------------------------------------------------------


def _build_header_from_notify(
    notify_params: list[Any],
    extranonce1_hex: str,
    extranonce2_hex: str,
    nonce: int,
    validator: bridge.WeightResidentValidator,
) -> tuple[bytes, bytes]:
    """Client-side Stratum-v1 reconstruction of coinbase + 80-byte header from `mining.notify`."""
    _job_id, prev_stratum, coinb1_hex, coinb2_hex, branch_hex, ver_hex, nbits_hex, ntime_hex, _clean = notify_params
    coinbase_stripped = bytes.fromhex(coinb1_hex + extranonce1_hex + extranonce2_hex + coinb2_hex)
    cb_txid = validator.sha256d(coinbase_stripped)
    branch = [bytes.fromhex(h) for h in branch_hex]
    merkle_root = bridge.compute_merkle_root_from_branch(cb_txid, branch, validator)
    header80 = bridge.assemble_header80(
        version=int(ver_hex, 16),
        prevhash_internal=bridge.prevhash_stratum_to_internal(prev_stratum),
        merkle_root_internal=merkle_root,
        ntime=int(ntime_hex, 16),
        nbits=int(nbits_hex, 16),
        nonce=nonce,
    )
    return coinbase_stripped, header80


def _find_valid_and_invalid_nonces(
    notify_params: list[Any],
    extranonce1_hex: str,
    extranonce2_hex: str,
    target: int,
    validator: bridge.WeightResidentValidator,
    max_tries: int = 64,
) -> tuple[int, int]:
    """Deterministically find one passing nonce (<= target) and one failing nonce (> target)."""
    good_nonce: int | None = None
    bad_nonce: int | None = None
    for nonce in range(max_tries):
        _, hdr = _build_header_from_notify(notify_params, extranonce1_hex, extranonce2_hex, nonce, validator)
        pow_int = int.from_bytes(validator.qwork_eval_header80(hdr), "little")
        if pow_int <= target and good_nonce is None:
            good_nonce = nonce
        elif pow_int > target and bad_nonce is None:
            bad_nonce = nonce
        if good_nonce is not None and bad_nonce is not None:
            return good_nonce, bad_nonce
    raise RuntimeError(f"Failed to find both good and bad nonces within {max_tries} tries")


def test_live_loopback_stratum_tcp_session(validator: bridge.WeightResidentValidator) -> None:
    tx1 = _make_dummy_tx(b"qwencoin-graph-post-1")
    tx2 = _make_dummy_tx(b"qwencoin-hashfun-swap-2")
    # Compute genuine BIP 141 witness commitment for the 2 template transactions + coinbase wtxid=0
    w_level = [b"\x00" * 32, bytes.fromhex(tx1["hash"])[::-1], bytes.fromhex(tx2["hash"])[::-1]]
    w_level.append(w_level[-1])
    w_root = _sha256d_oracle(_sha256d_oracle(w_level[0] + w_level[1]) + _sha256d_oracle(w_level[2] + w_level[3]))
    wit_commit_hash = _sha256d_oracle(w_root + (b"\x00" * 32))
    wit_commit_hex = (b"\x6a\x24\xaa\x21\xa9\xed" + wit_commit_hash).hex()

    now_ts = int(time.time())
    tmpl_job1 = {
        "version": 0x20000000,
        "previousblockhash": GENESIS_BLOCK_HASH,
        "transactions": [tx1, tx2],
        "coinbaseaux": {"flags": "062f503253482f"},
        "coinbasevalue": 50 * 100_000_000 + 2500,
        "target": f"{bridge.compact_to_target(0x2000FFFF):064x}",
        "mintime": now_ts - 120,
        "curtime": now_ts,
        "bits": "2000ffff",
        "height": 42,
        "default_witness_commitment": wit_commit_hex,
    }
    mock_rpc = MockQwencoindRPC(tmpl_job1)
    payout_spk = bridge.address_to_script_pubkey("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", validator=validator)

    # Low share difficulty 1/128 (0.0078125): target = 0x7fff8000... (~50% pass rate per nonce!)
    share_diff = 1.0 / 128.0
    share_target = bridge.difficulty_to_target(share_diff)

    coordinator = bridge.StratumCoordinator(
        validator=validator,
        payout_script=payout_spk,
        backend=mock_rpc,
        pool_tag=b"/Ergo-Qwencoin-TestPool/",
        default_difficulty=share_diff,
    )
    coordinator.refresh_template()

    # Bind to ephemeral port 0 on loopback only
    server = bridge.QwencoinStratumServer(("127.0.0.1", 0), coordinator, poll_interval=60.0)
    port = server.bound_port
    assert port > 0
    srv_thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    srv_thread.start()

    client = StratumTCPClient("127.0.0.1", port)
    try:
        # 1. mining.configure + mining.subscribe
        cfg_resp = client.request("mining.configure", [["version-rolling"], {"version-rolling.mask": "1fffe000"}])
        assert cfg_resp["error"] is None and cfg_resp["result"].get("version-rolling") is True

        sub_resp = client.request("mining.subscribe", ["ergo-qwork-miner/1.0"])
        assert sub_resp["error"] is None, sub_resp
        subs, en1_hex, en2_size = sub_resp["result"]
        assert len(subs) == 2 and subs[0][0] == "mining.set_difficulty" and subs[1][0] == "mining.notify"
        assert len(en1_hex) == 8 and en2_size == 4

        diff_notif = client.drain_until(lambda m: m.get("method") == "mining.set_difficulty")
        assert abs(diff_notif["params"][0] - share_diff) < 1e-12

        notify1 = client.drain_until(lambda m: m.get("method") == "mining.notify")
        job1_id = notify1["params"][0]
        ntime1_hex = notify1["params"][7]
        assert notify1["params"][8] is True

        # 2. Submit before authorize must fail with code 24
        unauth_resp = client.request("mining.submit", ["ergo.rig0", job1_id, "00000001", ntime1_hex, "00000000"])
        assert unauth_resp["error"] is not None and unauth_resp["error"][0] == bridge.STRATUM_ERR_UNAUTHORIZED

        # 3. mining.authorize
        auth_resp = client.request("mining.authorize", ["ergo.rig0", "x"])
        assert auth_resp["result"] is True and auth_resp["error"] is None

        # 4. Verify BIP 54 coinbase received via Stratum-v1 wire params
        en2_hex = "00000001"
        cb_stripped, _ = _build_header_from_notify(notify1["params"], en1_hex, en2_hex, 0, validator)
        cb_parsed = bridge.parse_coinbase_transaction(cb_stripped)
        assert cb_parsed["n_locktime"] == 41  # height - 1
        assert cb_parsed["n_sequence"] == 0xFFFFFFFE
        assert cb_parsed["script_sig"].startswith(bridge.encode_bip34_height(42))
        assert cb_parsed["vouts"][1]["script_pubkey"].hex() == wit_commit_hex

        # 5. Find one passing and one failing nonce via weight-resident QWork/1
        good_nonce, bad_nonce = _find_valid_and_invalid_nonces(
            notify1["params"], en1_hex, en2_hex, share_target, validator
        )

        # 5a. Bad-nonce rejection (code 23 = Low difficulty share)
        bad_resp = client.request("mining.submit", ["ergo.rig0", job1_id, en2_hex, ntime1_hex, f"{bad_nonce:08x}"])
        assert bad_resp["result"] is None
        assert bad_resp["error"] is not None and bad_resp["error"][0] == bridge.STRATUM_ERR_LOW_DIFFICULTY

        # 5b. Valid low-diff share acceptance
        good_resp = client.request("mining.submit", ["ergo.rig0", job1_id, en2_hex, ntime1_hex, f"{good_nonce:08x}"])
        assert good_resp["result"] is True and good_resp["error"] is None

        # 5c. Duplicate share rejection (code 22)
        dup_resp = client.request("mining.submit", ["ergo.rig0", job1_id, en2_hex, ntime1_hex, f"{good_nonce:08x}"])
        assert dup_resp["result"] is None
        assert dup_resp["error"] is not None and dup_resp["error"][0] == bridge.STRATUM_ERR_DUPLICATE_SHARE

        # 5d. Stale job rejection (code 21)
        stale_resp = client.request("mining.submit", ["ergo.rig0", "ffff", en2_hex, ntime1_hex, f"{good_nonce:08x}"])
        assert stale_resp["result"] is None
        assert stale_resp["error"] is not None and stale_resp["error"][0] == bridge.STRATUM_ERR_JOB_NOT_FOUND

        # 6. Push a new job (height=43, easy block target 0x207fffff) and verify full submitblock assembly!
        tmpl_job2 = dict(tmpl_job1)
        tmpl_job2["height"] = 43
        tmpl_job2["previousblockhash"] = "11" * 32
        tmpl_job2["bits"] = "207fffff"
        tmpl_job2["target"] = f"{bridge.compact_to_target(0x207FFFFF):064x}"
        coordinator.create_job_from_template(tmpl_job2, clean_jobs=True)

        notify2 = client.drain_until(lambda m: m.get("method") == "mining.notify" and m["params"][0] != job1_id)
        job2_id = notify2["params"][0]
        ntime2_hex = notify2["params"][7]
        assert notify2["params"][8] is True

        # Find a nonce meeting both share_target (0x7fff8000...) and block_target (0x7fffff00...)
        en2_blk = "00000002"
        win_nonce, _ = _find_valid_and_invalid_nonces(
            notify2["params"], en1_hex, en2_blk, share_target, validator
        )
        win_resp = client.request("mining.submit", ["ergo.rig0", job2_id, en2_blk, ntime2_hex, f"{win_nonce:08x}"])
        assert win_resp["result"] is True and win_resp["error"] is None

        # Verify submitblock received a complete, valid BIP 54 + SegWit serialized block!
        assert len(mock_rpc.submitted_blocks) >= 1, "Expected winning block to be submitted via submitblock"
        raw_block = bytes.fromhex(mock_rpc.submitted_blocks[-1])
        blk_hdr = raw_block[:80]
        blk_pow = validator.qwork_eval_header80(blk_hdr)
        assert int.from_bytes(blk_pow, "little") <= bridge.compact_to_target(0x207FFFFF)

        tx_count, pos = bridge.decode_varint(raw_block, 80)
        assert tx_count == 3, f"Expected 1 coinbase + 2 template txs, got {tx_count}"
        tail_txs = bytes.fromhex(tx1["data"]) + bytes.fromhex(tx2["data"])
        assert raw_block.endswith(tail_txs), "Submitted block tail transactions mismatch!"
        cb_block_bytes = raw_block[pos : len(raw_block) - len(tail_txs)]
        cb_block_parsed = bridge.parse_coinbase_transaction(cb_block_bytes)
        assert cb_block_parsed["has_witness"] is True
        assert cb_block_parsed["witness_stack"] == [b"\x00" * 32]
        assert cb_block_parsed["n_locktime"] == 42  # height 43 - 1
        assert cb_block_parsed["n_sequence"] == 0xFFFFFFFE
        assert cb_block_parsed["script_sig"].startswith(bridge.encode_bip34_height(43))
        assert cb_block_parsed["vouts"][1]["script_pubkey"].hex() == wit_commit_hex

        # 7. Verify per-worker stats and estimated H/s
        stats = coordinator.get_worker_stats("ergo.rig0")
        assert stats["accepted_shares"] == 2, stats
        assert stats["rejected_shares"] == 3, stats
        assert stats["blocks_found"] >= 1 and stats["blocks_accepted"] >= 1, stats
        assert stats["estimated_hps"] > 0.0, stats
        assert stats["rejection_reasons"]["low-difficulty-share"] == 1
        assert stats["rejection_reasons"]["duplicate-share"] == 1
        assert stats["rejection_reasons"]["stale-job"] == 1

        print(
            f"[PASS] test_live_loopback_stratum_tcp_session "
            f"(127.0.0.1:{port} good_nonce={good_nonce} bad_nonce={bad_nonce} "
            f"win_nonce={win_nonce} accepted={stats['accepted_shares']} "
            f"rejected={stats['rejected_shares']} blocks={stats['blocks_accepted']} "
            f"est_hps={stats['estimated_hps']})"
        )
    finally:
        client.close()
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=5.0)


def main() -> int:
    t0 = time.perf_counter()
    test_static_hygiene_and_zero_hashlib()

    shard_path = bridge.discover_circuits_shard()
    validator = bridge.WeightResidentValidator(shard_path)
    print(f"[INFO] Loaded weight-resident shard: {shard_path.name}")

    test_weight_resident_sha256_parity(validator)
    test_bip54_coinbase_and_addresses(validator)
    test_header_merkle_and_golden_qwork(validator)
    test_live_loopback_stratum_tcp_session(validator)

    dt = time.perf_counter() - t0
    print(f"ALL_STRATUM_POOL_TESTS_PASS (5/5 suites passed in {dt:.2f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
