"""qwg/v2: decoupled off-chain BIP-340 signed social event feed with SQLite persistence,
deterministic Merkle epoch anchors (`OP_RETURN` for hourly Qwencoin L1 and daily Bitcoin L1),
and pluggable QWork/1 PoW stamp verification.

Design goals:
  - Zero `ord` dependency and zero 85-minute cold re-crawls: events persist in SQLite (WAL mode)
    with instant startup and indexed lookups by event_id, pubkey, kind, timestamp, and epoch.
  - Same BIP-340 x-only secp256k1 identity keys shared across Bitcoin Taproot, Nostr, and Qwencoin.
  - Compact 65-byte `OP_RETURN` epoch anchor (`<= 80` bytes standard Bitcoin L1 relay limit):
      `QWG2` (4B) || chain_id (1B) || epoch (8B BE) || event_count (4B BE)
      || merkle_root (32B) || prev_root_prefix (16B)
  - Pluggable QWork/1 weight-bound PoW stamps (`qwg/qwork-stamp/1`) bound 1:1 to `event_id`.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import struct
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .p4i import pubkey_xonly, schnorr_sign, schnorr_verify

VERSION = "qwg/v2"
VALID_KINDS = ("post", "reply", "vouch", "attest", "anchor")
QWORK_STAMP_SCHEMA = "qwg/qwork-stamp/1"

ANCHOR_MAGIC = b"QWG2"
ANCHOR_PAYLOAD_LEN = 65  # 4 + 1 + 8 + 4 + 32 + 16 <= 80B Bitcoin L1 standard OP_RETURN limit

CHAIN_SPECS: dict[str, dict[str, int]] = {
    "qwencoin": {"chain_id": 1, "epoch_seconds": 3600},   # hourly Qwencoin L1 anchor
    "bitcoin": {"chain_id": 2, "epoch_seconds": 86400},   # daily Bitcoin L1 anchor
}
_CHAIN_BY_ID = {spec["chain_id"]: name for name, spec in CHAIN_SPECS.items()}

TAG_EVENT = b"qwg/v2/event:"
TAG_WORK = b"qwg/v2/qwork-stamp:"
TAG_LEAF = b"\x00qwg/v2/leaf:"
TAG_NODE = b"\x01qwg/v2/node:"
EMPTY_ROOT = hashlib.sha256(b"qwg/v2/empty-epoch").digest()

_HEX = frozenset("0123456789abcdef")


def _sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _is_hex(val: Any, length: int) -> bool:
    return type(val) is str and len(val) == length and all(c in _HEX for c in val)


def _is_uint(val: Any) -> bool:
    return type(val) is int and val >= 0


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits


def epoch_for_ts(ts: int, *, chain: str = "qwencoin") -> int:
    """Map a Unix timestamp to an epoch index (hourly for `qwencoin`, daily for `bitcoin`)."""
    spec = CHAIN_SPECS.get(chain)
    if spec is None:
        raise ValueError(f"unsupported anchor chain: {chain}")
    if not _is_uint(ts):
        raise ValueError("ts must be a non-negative int")
    return ts // spec["epoch_seconds"]


# ---------------- Event construction & BIP-340 verification ----------------
def _event_core(ev: dict[str, Any]) -> dict[str, Any]:
    return {
        "v": ev.get("v"),
        "kind": ev.get("kind"),
        "pubkey": ev.get("pubkey"),
        "seq": ev.get("seq"),
        "ts": ev.get("ts"),
        "content": ev.get("content"),
        "re": ev.get("re"),
        "tags": ev.get("tags", []),
    }


def event_digest(ev: dict[str, Any]) -> bytes:
    """Canonical 32-byte digest committed by both `id` and BIP-340 `sig`."""
    return _sha(TAG_EVENT + canonical_json(_event_core(ev)))


def sign_event(
    sec: bytes,
    kind: str,
    content: str,
    *,
    seq: int = 1,
    ts: int | None = None,
    re: str | None = None,
    tags: list[Any] | None = None,
    work: dict[str, Any] | None = None,
    aux: bytes | None = None,
) -> dict[str, Any]:
    """Create and BIP-340-sign a canonical `qwg/v2` event."""
    if kind not in VALID_KINDS:
        raise ValueError(f"invalid event kind: {kind}")
    if not isinstance(content, str):
        raise ValueError("content must be a string")
    if not _is_uint(seq):
        raise ValueError("seq must be a non-negative int")
    if re is not None and not _is_hex(re, 64):
        raise ValueError("re must be a 64-char hex event id")
    ts_val = int(time.time()) if ts is None else ts
    if not _is_uint(ts_val):
        raise ValueError("ts must be a non-negative int")
    tags_list = list(tags) if tags is not None else []
    pub_hex = pubkey_xonly(sec).hex()
    ev: dict[str, Any] = {
        "v": VERSION,
        "kind": kind,
        "pubkey": pub_hex,
        "seq": seq,
        "ts": ts_val,
        "content": content,
        "re": re,
        "tags": tags_list,
    }
    digest = event_digest(ev)
    ev["id"] = digest.hex()
    ev["sig"] = schnorr_sign(sec, digest, aux).hex()
    if work is not None:
        ev["work"] = dict(work)
    return ev


def verify_event_signature(ev: Any) -> tuple[bool, str]:
    """Validate structure, canonical `id`, and BIP-340 Schnorr signature of a `qwg/v2` event."""
    if not isinstance(ev, dict):
        return False, "not_object"
    if ev.get("v") != VERSION:
        return False, "bad_version"
    if ev.get("kind") not in VALID_KINDS:
        return False, "bad_kind"
    if not _is_hex(ev.get("pubkey"), 64):
        return False, "bad_pubkey"
    if not _is_uint(ev.get("seq")):
        return False, "bad_seq"
    if not _is_uint(ev.get("ts")):
        return False, "bad_ts"
    if not isinstance(ev.get("content"), str):
        return False, "bad_content"
    re_id = ev.get("re")
    if re_id is not None and not _is_hex(re_id, 64):
        return False, "bad_re"
    tags = ev.get("tags", [])
    if not isinstance(tags, list):
        return False, "bad_tags"
    if not _is_hex(ev.get("id"), 64):
        return False, "bad_id"
    if not _is_hex(ev.get("sig"), 128):
        return False, "bad_sig"
    digest = event_digest(ev)
    if not hmac.compare_digest(digest.hex(), ev["id"]):
        return False, "id_mismatch"
    if not schnorr_verify(bytes.fromhex(ev["pubkey"]), bytes.fromhex(ev["sig"]), digest):
        return False, "invalid_signature"
    return True, "ok"


# ---------------- Pluggable QWork/1 PoW stamp ----------------
def work_challenge(event_id: str) -> bytes:
    if not _is_hex(event_id, 64):
        raise ValueError("event_id must be 64-char hex")
    return _sha(TAG_WORK + bytes.fromhex(event_id))


def default_qwork_eval(challenge32: bytes, nonce: int) -> bytes:
    """Default deterministic work evaluator (used when no custom QWork/1 weight evaluator is supplied)."""
    if len(challenge32) != 32:
        raise ValueError("challenge must be 32 bytes")
    return _sha(b"qwork/v1/ref:" + challenge32 + int(nonce).to_bytes(8, "little"))


def mine_qwork_stamp(
    event_id: str,
    min_zero_bits: int = 8,
    *,
    qwork_eval: Callable[[bytes, int], bytes] | None = None,
    max_attempts: int = 1_000_000,
) -> dict[str, Any]:
    """Mine a single-use QWork/1 PoW stamp bound 1:1 to `event_id`."""
    if not _is_uint(min_zero_bits) or min_zero_bits > 256:
        raise ValueError("min_zero_bits must be in 0..256")
    eval_fn = qwork_eval or default_qwork_eval
    ch = work_challenge(event_id)
    for nonce in range(max_attempts):
        raw = eval_fn(ch, nonce)
        dig = bytes.fromhex(raw) if isinstance(raw, str) else bytes(raw)
        if len(dig) != 32:
            raise ValueError("qwork_eval must return 32 bytes")
        zbits = leading_zero_bits(dig)
        if zbits >= min_zero_bits:
            return {
                "schema": QWORK_STAMP_SCHEMA,
                "challenge": ch.hex(),
                "nonce": nonce,
                "min_zero_bits": int(min_zero_bits),
                "leading_zero_bits": zbits,
                "work_hex": dig.hex(),
            }
    raise RuntimeError(f"failed to mine {min_zero_bits}-bit QWork stamp within {max_attempts} attempts")


def verify_qwork_stamp(
    event_id: str,
    stamp: Any,
    *,
    min_zero_bits: int = 8,
    qwork_eval: Callable[[bytes, int], bytes] | None = None,
) -> tuple[bool, str]:
    """Verify a pluggable QWork/1 PoW stamp bound 1:1 to `event_id`."""
    if not _is_hex(event_id, 64):
        return False, "bad_event_id"
    if not isinstance(stamp, dict) or stamp.get("schema") != QWORK_STAMP_SCHEMA:
        return False, "bad_work_schema"
    nonce = stamp.get("nonce")
    if type(nonce) is not int or not (0 <= nonce < (1 << 64)):
        return False, "bad_work_nonce"
    work_hex = stamp.get("work_hex")
    if not _is_hex(work_hex, 64):
        return False, "bad_work_hex"
    ch = work_challenge(event_id)
    if stamp.get("challenge") != ch.hex():
        return False, "work_challenge_mismatch"
    eval_fn = qwork_eval or default_qwork_eval
    try:
        raw = eval_fn(ch, nonce)
        dig = bytes.fromhex(raw) if isinstance(raw, str) else bytes(raw)
    except Exception:
        return False, "qwork_eval_error"
    if len(dig) != 32 or not hmac.compare_digest(dig.hex(), work_hex):
        return False, "work_digest_mismatch"
    if leading_zero_bits(dig) < int(min_zero_bits):
        return False, "insufficient_work_bits"
    return True, "ok"


# ---------------- Deterministic Merkle tree & OP_RETURN anchor codec ----------------
def event_leaf(event_id: str) -> bytes:
    if not _is_hex(event_id, 64):
        raise ValueError("event_id must be 64-char hex")
    return _sha(TAG_LEAF + bytes.fromhex(event_id))


def _merkle_levels(leaves: list[bytes]) -> list[list[bytes]]:
    levels = [leaves]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        nxt = [
            _sha(TAG_NODE + cur[i] + cur[i + 1]) if i + 1 < len(cur) else cur[i]
            for i in range(0, len(cur), 2)
        ]
        levels.append(nxt)
    return levels


def compute_merkle_root(event_ids: list[str]) -> str:
    """Order-independent Merkle root over sorted unique event_ids."""
    ordered = sorted(set(event_ids))
    if not ordered:
        return EMPTY_ROOT.hex()
    return _merkle_levels([event_leaf(eid) for eid in ordered])[-1][0].hex()


def build_merkle_proof(event_ids: list[str], target_event_id: str) -> list[tuple[str, str]]:
    """Return sibling proof path `[('L'|'R', hex64), ...]` for `target_event_id`."""
    ordered = sorted(set(event_ids))
    if target_event_id not in ordered:
        raise ValueError("target_event_id not in epoch event set")
    idx = ordered.index(target_event_id)
    path: list[tuple[str, str]] = []
    for level in _merkle_levels([event_leaf(eid) for eid in ordered])[:-1]:
        sib = idx ^ 1
        if sib < len(level):
            path.append(("L" if sib < idx else "R", level[sib].hex()))
        idx //= 2
    return path


def verify_merkle_proof(event_id: str, proof: list[tuple[str, str]], root_hex: str) -> bool:
    """Verify a Merkle inclusion proof for `event_id` against `root_hex`."""
    if not _is_hex(event_id, 64) or not _is_hex(root_hex, 64):
        return False
    h = event_leaf(event_id)
    for side, sib_hex in proof:
        if side not in ("L", "R") or not _is_hex(sib_hex, 64):
            return False
        sib = bytes.fromhex(sib_hex)
        h = _sha(TAG_NODE + (sib + h if side == "L" else h + sib))
    return hmac.compare_digest(h.hex(), root_hex)


def encode_op_return_anchor(
    chain: str,
    epoch: int,
    event_count: int,
    merkle_root_hex: str,
    prev_root_hex: str = "",
) -> tuple[bytes, bytes]:
    """Encode a 65-byte `QWG2` commitment payload and its `OP_RETURN` scriptPubKey (`<= 80` bytes)."""
    spec = CHAIN_SPECS.get(chain)
    if spec is None:
        raise ValueError(f"unsupported anchor chain: {chain}")
    if not _is_uint(epoch) or epoch >= (1 << 64):
        raise ValueError("epoch out of uint64 range")
    if not _is_uint(event_count) or event_count >= (1 << 32):
        raise ValueError("event_count out of uint32 range")
    if not _is_hex(merkle_root_hex, 64):
        raise ValueError("merkle_root_hex must be 64-char hex")
    if prev_root_hex:
        if not _is_hex(prev_root_hex, 64):
            raise ValueError("prev_root_hex must be 64-char hex when set")
        prev_prefix = bytes.fromhex(prev_root_hex)[:16]
    else:
        prev_prefix = b"\x00" * 16
    payload = (
        ANCHOR_MAGIC
        + bytes([spec["chain_id"]])
        + struct.pack(">QI", epoch, event_count)
        + bytes.fromhex(merkle_root_hex)
        + prev_prefix
    )
    assert len(payload) == ANCHOR_PAYLOAD_LEN
    script_pubkey = b"\x6a" + bytes([len(payload)]) + payload  # OP_RETURN <65 bytes>
    return payload, script_pubkey


def parse_op_return_anchor(payload_or_script: bytes) -> dict[str, Any]:
    """Decode a 65-byte `QWG2` OP_RETURN payload (or full `6a41...` scriptPubKey)."""
    raw = bytes(payload_or_script)
    if len(raw) == ANCHOR_PAYLOAD_LEN + 2 and raw[0] == 0x6A and raw[1] == ANCHOR_PAYLOAD_LEN:
        raw = raw[2:]
    if len(raw) != ANCHOR_PAYLOAD_LEN or raw[:4] != ANCHOR_MAGIC:
        raise ValueError("not a QWG2 anchor payload")
    chain_id = raw[4]
    chain = _CHAIN_BY_ID.get(chain_id)
    if chain is None:
        raise ValueError(f"unknown chain_id: {chain_id}")
    epoch, event_count = struct.unpack(">QI", raw[5:17])
    root_hex = raw[17:49].hex()
    prev_prefix = raw[49:65].hex()
    return {
        "v": VERSION,
        "chain": chain,
        "chain_id": chain_id,
        "epoch": epoch,
        "event_count": event_count,
        "merkle_root": root_hex,
        "prev_root_prefix": prev_prefix,
        "payload_bytes": len(raw),
    }


# ---------------- SQLite Persistent Event Store ----------------
_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    pubkey TEXT NOT NULL,
    kind TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    epoch_qwc INTEGER NOT NULL,
    epoch_btc INTEGER NOT NULL,
    re TEXT,
    content TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    work_json TEXT,
    work_challenge TEXT UNIQUE,
    sig TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC, event_id);
CREATE INDEX IF NOT EXISTS idx_events_pubkey ON events(pubkey, seq DESC);
CREATE INDEX IF NOT EXISTS idx_events_epoch_qwc ON events(epoch_qwc, event_id);
CREATE INDEX IF NOT EXISTS idx_events_epoch_btc ON events(epoch_btc, event_id);

CREATE TABLE IF NOT EXISTS epoch_anchors (
    chain TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    merkle_root TEXT NOT NULL,
    event_count INTEGER NOT NULL,
    prev_root TEXT NOT NULL,
    op_return_payload_hex TEXT NOT NULL,
    op_return_script_hex TEXT NOT NULL,
    txid TEXT,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (chain, epoch)
);
"""


class QwgV2Store:
    """Thread-safe SQLite store for off-chain `qwg/v2` BIP-340 events and L1 Merkle epoch anchors."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        self._lock = threading.RLock()
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def ingest(
        self,
        ev: dict[str, Any],
        *,
        require_work: bool = False,
        min_zero_bits: int = 8,
        qwork_eval: Callable[[bytes, int], bytes] | None = None,
    ) -> tuple[bool, str]:
        """Verify BIP-340 signature (and optional QWork/1 PoW stamp) and persist event to SQLite."""
        ok, why = verify_event_signature(ev)
        if not ok:
            return False, why
        work = ev.get("work")
        work_ch: str | None = None
        if require_work or work is not None:
            ok_w, why_w = verify_qwork_stamp(ev["id"], work, min_zero_bits=min_zero_bits, qwork_eval=qwork_eval)
            if not ok_w:
                return False, why_w
            work_ch = work["challenge"]

        ts = int(ev["ts"])
        ep_qwc = epoch_for_ts(ts, chain="qwencoin")
        ep_btc = epoch_for_ts(ts, chain="bitcoin")
        now = int(time.time())
        with self._lock:
            try:
                self._conn.execute(
                    """
                    INSERT INTO events (
                        event_id, pubkey, kind, seq, ts, epoch_qwc, epoch_btc,
                        re, content, tags_json, work_json, work_challenge, sig, raw_json, received_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ev["id"],
                        ev["pubkey"],
                        ev["kind"],
                        int(ev["seq"]),
                        ts,
                        ep_qwc,
                        ep_btc,
                        ev.get("re"),
                        ev["content"],
                        json.dumps(ev.get("tags", []), separators=(",", ":"), ensure_ascii=False),
                        json.dumps(work, separators=(",", ":"), sort_keys=True) if work is not None else None,
                        work_ch,
                        ev["sig"],
                        json.dumps(ev, separators=(",", ":"), sort_keys=True, ensure_ascii=False),
                        now,
                    ),
                )
                self._conn.commit()
            except sqlite3.IntegrityError:
                return False, "duplicate_event"
        return True, "ok"

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()
            return int(row["n"]) if row else 0

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT raw_json FROM events WHERE event_id = ?", (event_id,)).fetchone()
            return json.loads(row["raw_json"]) if row else None

    def feed(
        self,
        limit: int = 50,
        *,
        pubkey: str | None = None,
        kind: str | None = None,
        epoch: int | None = None,
        chain: str = "qwencoin",
        since_ts: int | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if pubkey is not None:
            clauses.append("pubkey = ?")
            params.append(pubkey.lower())
        if kind is not None:
            clauses.append("kind = ?")
            params.append(kind)
        if epoch is not None:
            col = "epoch_qwc" if chain == "qwencoin" else "epoch_btc"
            clauses.append(f"{col} = ?")
            params.append(int(epoch))
        if since_ts is not None:
            clauses.append("ts >= ?")
            params.append(int(since_ts))
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT raw_json FROM events {where} ORDER BY ts DESC, event_id DESC LIMIT ?"
        params.append(max(1, int(limit)))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [json.loads(r["raw_json"]) for r in rows]

    def epoch_event_ids(self, epoch: int, *, chain: str = "qwencoin") -> list[str]:
        if chain not in CHAIN_SPECS:
            raise ValueError(f"unsupported anchor chain: {chain}")
        col = "epoch_qwc" if chain == "qwencoin" else "epoch_btc"
        with self._lock:
            rows = self._conn.execute(
                f"SELECT event_id FROM events WHERE {col} = ? ORDER BY event_id ASC",
                (int(epoch),),
            ).fetchall()
            return [str(r["event_id"]) for r in rows]

    def build_epoch_anchor(
        self,
        epoch: int,
        *,
        chain: str = "qwencoin",
        prev_root: str | None = None,
        txid: str | None = None,
    ) -> dict[str, Any]:
        """Compute deterministic Merkle root + 65-byte `OP_RETURN` anchor for `epoch` and persist it."""
        if chain not in CHAIN_SPECS:
            raise ValueError(f"unsupported anchor chain: {chain}")
        with self._lock:
            event_ids = self.epoch_event_ids(epoch, chain=chain)
            if prev_root is None:
                prev_row = self._conn.execute(
                    "SELECT merkle_root FROM epoch_anchors WHERE chain = ? AND epoch < ? ORDER BY epoch DESC LIMIT 1",
                    (chain, int(epoch)),
                ).fetchone()
                prev_root_str = str(prev_row["merkle_root"]) if prev_row else ""
            else:
                prev_root_str = prev_root

            root_hex = compute_merkle_root(event_ids)
            payload, script_pk = encode_op_return_anchor(chain, epoch, len(event_ids), root_hex, prev_root_str)
            now = int(time.time())
            self._conn.execute(
                """
                INSERT INTO epoch_anchors (
                    chain, epoch, merkle_root, event_count, prev_root,
                    op_return_payload_hex, op_return_script_hex, txid, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(chain, epoch) DO UPDATE SET
                    merkle_root = excluded.merkle_root,
                    event_count = excluded.event_count,
                    prev_root = excluded.prev_root,
                    op_return_payload_hex = excluded.op_return_payload_hex,
                    op_return_script_hex = excluded.op_return_script_hex,
                    txid = COALESCE(excluded.txid, epoch_anchors.txid),
                    created_at = excluded.created_at
                """,
                (chain, int(epoch), root_hex, len(event_ids), prev_root_str, payload.hex(), script_pk.hex(), txid, now),
            )
            self._conn.commit()
        return {
            "v": VERSION,
            "chain": chain,
            "epoch": int(epoch),
            "epoch_seconds": CHAIN_SPECS[chain]["epoch_seconds"],
            "event_count": len(event_ids),
            "event_ids": event_ids,
            "merkle_root": root_hex,
            "prev_root": prev_root_str,
            "op_return_payload_hex": payload.hex(),
            "op_return_script_hex": script_pk.hex(),
            "op_return_bytes": len(payload),
            "txid": txid,
            "created_at": now,
        }

    def merkle_proof(self, epoch: int, event_id: str, *, chain: str = "qwencoin") -> list[tuple[str, str]]:
        return build_merkle_proof(self.epoch_event_ids(epoch, chain=chain), event_id)

    def get_anchor(self, chain: str, epoch: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM epoch_anchors WHERE chain = ? AND epoch = ?",
                (chain, int(epoch)),
            ).fetchone()
            return dict(row) if row else None
