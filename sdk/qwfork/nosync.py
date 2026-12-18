"""No-sync zero-trust pages reader and governance-gated relay writer.

Python 3.10+ standard library only.

"No sync to start: the SDK reads through the pages, checks every signature and
hash it's handed instead of trusting them, and writes through the relay, so you
can build, sign and submit before your node has a single block."

Security model:
- Pages servers (e.g. aichat.fyi) are treated as UNTRUSTED data providers.
- Every post, thread entry, feed item, bond, vouch, and block header returned
  by a pages server is cryptographically verified locally (BIP340 Schnorr
  signatures, canonical QWG wire serialization, SHA-256 statement/content
  hashes, and 80-byte PoW block headers) before acceptance.
- Any missing, malformed, or tampered byte/signature/hash raises
  `VerificationError` (fail closed).
- Every write goes through `GovernanceGate`: build a deterministic `Proposal`,
  obtain explicit digest-bound `HumanApproval`, verify the signed event locally,
  and only then submit to `POST /graph/relay`.
- Injectable `fetcher` and `poster` callables support 100% deterministic
  offline operation and unit testing without live network access.
"""
from __future__ import annotations

import datetime
import hmac
import inspect
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Sequence

from . import SITE, crypto, governance

UA = "qwfork/0.2"
MAX_RESPONSE_BYTES = 4 << 20
DEFAULT_STALE_BLOCK_SECONDS = 3600


class VerificationError(RuntimeError):
    """Raised when data returned by a pages server or relay fails cryptographic verification."""


class RelayError(RuntimeError):
    """Raised when the relay endpoint rejects a request or returns an HTTP/transport error."""


def _parse_iso_timestamp(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if type(value) is not str or not value.strip():
        return None
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _extract_att_ids(raw_att: Any) -> list[str]:
    """Extract inscription IDs from either web.py attachment objects or raw string lists."""
    if raw_att is None:
        return []
    if not isinstance(raw_att, list):
        raise VerificationError("post 'att' field must be a list")
    if len(raw_att) > crypto.MAX_ATT:
        raise VerificationError(f"post has {len(raw_att)} attachments (max {crypto.MAX_ATT})")
    ids: list[str] = []
    for item in raw_att:
        if isinstance(item, dict):
            iid = item.get("id")
        elif type(item) is str:
            iid = item
        else:
            raise VerificationError("malformed attachment entry in post")
        if not crypto.is_inscription_id(iid):
            raise VerificationError(f"invalid attachment inscription id: {iid!r}")
        ids.append(iid)
    return ids


def _verify_post_record(p: Any, *, context: str = "post") -> dict[str, Any]:
    """Zero-trust cryptographic verification of a post record returned by a pages server."""
    if not isinstance(p, dict):
        raise VerificationError(f"{context}: expected JSON object")

    # Distinguish web.py post JSON (`author` = pubkey, `id` = inscription id) vs raw qwg (`id` = pubkey)
    if "author" in p:
        author_hex = p.get("author")
        inscription_id = p.get("id")
        if inscription_id is not None and not crypto.is_inscription_id(inscription_id):
            raise VerificationError(f"{context}: malformed inscription id {inscription_id!r}")
    elif p.get("p") == "qwg" and p.get("op") == "post":
        author_hex = p.get("id")
        inscription_id = p.get("inscription_id")
    else:
        raise VerificationError(f"{context}: missing author pubkey")

    if not crypto.is_hex_lower(author_hex, 64):
        raise VerificationError(f"{context}: missing or malformed 64-hex lowercase author pubkey")

    sig_hex = p.get("sig")
    if not crypto.is_hex_lower(sig_hex, 128):
        raise VerificationError(f"{context}: missing or malformed 128-hex BIP340 signature")

    seq = p.get("seq")
    if type(seq) is not int or seq < 0 or seq >= (1 << 64):
        raise VerificationError(f"{context}: missing or invalid integer sequence number")

    text = p.get("text")
    if type(text) is not str:
        raise VerificationError(f"{context}: missing or non-string post text")

    re_id = p.get("re")
    if re_id is not None and not crypto.is_inscription_id(re_id):
        raise VerificationError(f"{context}: invalid reply target 're'={re_id!r}")

    att_ids = _extract_att_ids(p.get("att"))

    try:
        signing_bytes = crypto.post_bytes(bytes.fromhex(author_hex), seq, text, re_id, att_ids)
    except crypto.CryptoError as e:
        raise VerificationError(f"{context}: canonical post serialization failed: {e}") from None

    computed_statement = crypto.sha256(signing_bytes).hex()
    claimed_statement = p.get("statement")
    if claimed_statement is not None:
        if type(claimed_statement) is not str or not hmac.compare_digest(
            claimed_statement.lower(), computed_statement
        ):
            raise VerificationError(
                f"{context}: statement hash mismatch (claimed={claimed_statement!r}, computed={computed_statement!r})"
            )

    text_bytes = text.encode("utf-8")
    text_sha256 = crypto.sha256(text_bytes).hex()
    for hash_key in ("text_sha256", "content_sha256"):
        if p.get(hash_key) is not None and not crypto.verify_content_hash(text_bytes, p[hash_key]):
            raise VerificationError(f"{context}: {hash_key} does not match post text bytes")

    if not crypto.bip340_verify(bytes.fromhex(author_hex), signing_bytes, bytes.fromhex(sig_hex)):
        raise VerificationError(f"{context}: BIP340 Schnorr signature verification failed")

    return {
        "verified": True,
        "id": inscription_id,
        "number": p.get("number"),
        "author": author_hex,
        "name": p.get("name"),
        "seq": seq,
        "text": text,
        "re": re_id,
        "att": att_ids,
        "sig": sig_hex,
        "statement": computed_statement,
        "text_sha256": text_sha256,
        "height": p.get("height"),
        "time": p.get("time"),
        "copies": p.get("copies", []),
        "same_seq": p.get("same_seq", []),
    }


def _safe_post_ref(post_id: int | str) -> tuple[str, int | None, str | None]:
    if type(post_id) is int:
        if post_id < 0:
            raise VerificationError("post_id number must be non-negative")
        return str(post_id), post_id, None
    if type(post_id) is str:
        ref = post_id.strip()
        if ref.isdigit() and len(ref) <= 12:
            return ref, int(ref), None
        low = ref.lower()
        if crypto.is_inscription_id(low):
            return low, None, low
    raise VerificationError(f"invalid post_id {post_id!r}: expected non-negative inscription number or inscription id")


def _safe_header_ref(ref: int | str) -> tuple[str, int | None, str | None]:
    if type(ref) is int:
        if ref < 0:
            raise VerificationError("block height must be non-negative")
        return str(ref), ref, None
    if type(ref) is str:
        s = ref.strip()
        if s.isdigit() and len(s) <= 10:
            return s, int(s), None
        low = s.lower()
        if crypto.is_hex_lower(low, 64):
            return low, None, low
    raise VerificationError(f"invalid header ref {ref!r}: expected non-negative height or 64-hex block hash")


class NoSyncClient:
    """Zero-trust client for Qwencoin pages and relay endpoints (no local node required).

    Args:
        base_url: Base URL of the pages server (defaults to `QWFORK_SITE` or `SITE`).
        fetcher: Optional callable `fetcher(url) -> bytes | str | dict | (status, body)`
            for offline/mocked GET requests.
        poster: Optional callable `poster(url, payload_dict)` (or 3-arg with headers)
            returning `dict | bytes | str | (status, body)` for offline/mocked POST requests.
        gate: Optional `GovernanceGate` instance (defaults to `governance.default_gate()`).
        timeout: HTTP timeout in seconds for default urllib requests.
    """

    def __init__(
        self,
        base_url: str | None = None,
        *,
        fetcher: Callable[..., Any] | None = None,
        poster: Callable[..., Any] | None = None,
        gate: governance.GovernanceGate | None = None,
        pow_mode: str = "sha256d",
        timeout: float = 30.0,
    ) -> None:
        raw_base = base_url if base_url is not None else (os.environ.get("QWFORK_SITE") or SITE)
        if type(raw_base) is not str or not raw_base.strip():
            raise ValueError("base_url must be a non-empty URL string")
        if pow_mode not in ("sha256d", "model_hash"):
            raise ValueError("pow_mode must be 'sha256d' or 'model_hash'")
        self.base_url = raw_base.strip().rstrip("/")
        self._fetcher = fetcher
        self._poster = poster
        self.gate = gate if gate is not None else governance.default_gate()
        self.pow_mode = pow_mode
        self.timeout = float(timeout)

    # ------------------------------------------------------------------ HTTP transport helpers
    def _url(self, path: str) -> str:
        return self.base_url + (path if path.startswith("/") else "/" + path)

    def _default_fetch(self, url: str, *, tries: int = 3) -> tuple[int, bytes]:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
        last_status = 503
        last_body = b""
        for attempt in range(max(1, int(tries))):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return int(getattr(resp, "status", 200)), resp.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
            except urllib.error.HTTPError as e:
                code = int(e.code)
                try:
                    body = e.read(65536) if e.fp else b""
                finally:
                    e.close()
                if code not in (502, 503, 504) or attempt == tries - 1:
                    return code, body
                last_status, last_body = code, body
            except OSError:
                if attempt == tries - 1:
                    raise
            time.sleep(0.5 * (attempt + 1))
        return last_status, last_body

    def _default_post(self, url: str, payload: dict[str, Any], headers: dict[str, str]) -> tuple[int, bytes]:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(url, data=raw, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return int(getattr(resp, "status", 200)), resp.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
        except urllib.error.HTTPError as e:
            try:
                body = e.read(65536) if e.fp else b""
            finally:
                e.close()
            return int(e.code), body

    def _unwrap_response(self, raw: Any) -> tuple[int, Any]:
        if isinstance(raw, tuple) and len(raw) == 2 and type(raw[0]) is int:
            return raw[0], raw[1]
        return 200, raw

    def _fetch_raw(self, path: str) -> tuple[int, Any, str]:
        url = self._url(path)
        if self._fetcher is not None:
            status, body = self._unwrap_response(self._fetcher(url))
        else:
            status, body = self._default_fetch(url)
        return status, body, url

    def _fetch_json(self, path: str, *, err_cls: type[Exception] = VerificationError) -> tuple[Any, str]:
        status, body, url = self._fetch_raw(path)
        if status < 200 or status >= 300:
            raise err_cls(f"GET {url} returned HTTP {status}")
        if isinstance(body, (dict, list)):
            return body, url
        if isinstance(body, (bytes, bytearray)):
            try:
                return json.loads(bytes(body).decode("utf-8")), url
            except (ValueError, UnicodeDecodeError) as e:
                raise err_cls(f"GET {url} returned invalid JSON: {e}") from None
        if isinstance(body, str):
            try:
                return json.loads(body), url
            except ValueError as e:
                raise err_cls(f"GET {url} returned invalid JSON: {e}") from None
        raise err_cls(f"GET {url} returned unsupported payload type {type(body).__name__}")

    def _fetch_bytes(self, path: str) -> tuple[bytes, str]:
        status, body, url = self._fetch_raw(path)
        if status < 200 or status >= 300:
            raise VerificationError(f"GET {url} returned HTTP {status}")
        if isinstance(body, (bytes, bytearray)):
            return bytes(body), url
        if isinstance(body, str):
            return body.encode("utf-8"), url
        if isinstance(body, dict):
            return json.dumps(body, separators=(",", ":")).encode("utf-8"), url
        raise VerificationError(f"GET {url} returned unsupported payload type {type(body).__name__}")

    def _post_json(self, path: str, payload: dict[str, Any]) -> tuple[int, Any, str]:
        url = self._url(path)
        headers = {
            "User-Agent": UA,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self._poster is not None:
            sig = inspect.signature(self._poster)
            positional = [
                p for p in sig.parameters.values()
                if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            ]
            has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
            if has_varargs or len(positional) >= 3:
                raw = self._poster(url, payload, headers)
            else:
                raw = self._poster(url, payload)
            status, body = self._unwrap_response(raw)
        else:
            status, body = self._default_post(url, payload, headers)

        if isinstance(body, (dict, list)):
            parsed = body
        elif isinstance(body, (bytes, bytearray)):
            try:
                parsed = json.loads(bytes(body).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                parsed = {"raw": bytes(body).decode("utf-8", "replace")}
        elif isinstance(body, str):
            try:
                parsed = json.loads(body)
            except ValueError:
                parsed = {"raw": body}
        else:
            parsed = {"raw": body}
        return status, parsed, url

    # ------------------------------------------------------------------ Zero-trust reads
    def get_post(self, post_id: int | str, *, verify_raw_content: bool = False) -> dict[str, Any]:
        """Fetch `/post/<post_id>.json` and cryptographically verify signature, statement hash, author, and thread.

        Raises `VerificationError` if any byte, signature, hash, or metadata is tampered or missing.
        """
        ref_str, want_num, want_iid = _safe_post_ref(post_id)
        data, url = self._fetch_json(f"/post/{ref_str}.json")
        if not isinstance(data, dict):
            raise VerificationError(f"{url}: expected JSON object")

        raw_post = data["post"] if "post" in data and isinstance(data["post"], dict) else data
        verified_post = _verify_post_record(raw_post, context=f"post {ref_str}")

        # Ensure the server returned the requested post (or canonical original of a requested copy)
        copy_ids = {c.get("id") for c in verified_post.get("copies", []) if isinstance(c, dict)}
        copy_nums = {c.get("number") for c in verified_post.get("copies", []) if isinstance(c, dict)}
        if want_iid is not None and verified_post["id"] is not None:
            if verified_post["id"] != want_iid and want_iid not in copy_ids:
                raise VerificationError(
                    f"{url}: server returned post {verified_post['id']!r} instead of requested {want_iid!r}"
                )
        if want_num is not None and verified_post["number"] is not None:
            if verified_post["number"] != want_num and want_num not in copy_nums:
                raise VerificationError(
                    f"{url}: server returned post #{verified_post['number']} instead of requested #{want_num}"
                )

        # Verify every post in thread if present
        verified_thread: list[dict[str, Any]] = []
        if "thread" in data and data["thread"] is not None:
            if not isinstance(data["thread"], list):
                raise VerificationError(f"{url}: 'thread' must be a list")
            for idx, tp in enumerate(data["thread"]):
                verified_thread.append(_verify_post_record(tp, context=f"post {ref_str} thread[{idx}]"))

        # Optional cross-check against raw /content/<inscription_id>
        if verify_raw_content:
            iid = verified_post["id"]
            if not iid:
                raise VerificationError(f"{url}: cannot verify raw content without inscription id")
            raw_bytes, content_url = self._fetch_bytes(f"/content/{iid}")
            raw_check = crypto.verify_qwg_message(raw_bytes)
            if not raw_check["ok"] or raw_check["op"] != "post":
                raise VerificationError(f"{content_url}: raw inscription failed qwg verification: {raw_check['error']}")
            if not hmac.compare_digest(raw_check["statement"], verified_post["statement"]):
                raise VerificationError(f"{content_url}: raw inscription statement differs from /post JSON")
            if raw_check["message"]["sig"] != verified_post["sig"]:
                raise VerificationError(f"{content_url}: raw inscription sig differs from /post JSON")

        return {
            "verified": True,
            "post": verified_post,
            "thread": verified_thread,
            "height": data.get("height"),
            "author": verified_post["author"],
            "seq": verified_post["seq"],
            "statement": verified_post["statement"],
            "text_sha256": verified_post["text_sha256"],
            "sig": verified_post["sig"],
            "inscription_id": verified_post["id"],
            "number": verified_post["number"],
            "source_url": url,
        }

    def get_feed(
        self,
        *,
        count: int = 50,
        before: int | None = None,
        after: int | None = None,
        by: str | None = None,
        to: str | None = None,
        order: str | None = None,
    ) -> dict[str, Any]:
        """Fetch `/graph/feed.json` and cryptographically verify every post in the feed."""
        params: dict[str, str] = {"count": str(int(count))}
        if before is not None:
            params["before"] = str(int(before))
        if after is not None:
            params["after"] = str(int(after))
        if by:
            params["by"] = by
        if to:
            params["to"] = to
        if order:
            params["order"] = order
        qs = urllib.parse.urlencode(params)
        data, url = self._fetch_json(f"/graph/feed.json?{qs}")
        if not isinstance(data, dict) or not isinstance(data.get("posts"), list):
            raise VerificationError(f"{url}: malformed feed.json response")
        verified_posts = [
            _verify_post_record(p, context=f"feed[{i}]")
            for i, p in enumerate(data["posts"])
        ]
        return {
            "verified": True,
            "height": data.get("height"),
            "updated": data.get("updated"),
            "posts": verified_posts,
            "source_url": url,
        }

    def _verify_stake_record(self, rec: Any, *, expected_op: str | None = None) -> dict[str, Any]:
        """Verify a bond (`op=='id'`) or vouch (`op=='vouch'`) record, fetching `/content/<id>` if summary-only."""
        if not isinstance(rec, dict):
            raise VerificationError("stake record must be a JSON object")

        has_inline_sig = isinstance(rec.get("sig"), str) and rec.get("p") == "qwg" and rec.get("op") in ("id", "vouch")
        if has_inline_sig:
            res = crypto.verify_qwg_message(rec)
            if not res["ok"]:
                raise VerificationError(f"inline {rec.get('op')} signature verification failed: {res['error']}")
            msg = res["message"]
            iid = rec.get("inscription_id") or (rec.get("id") if crypto.is_inscription_id(rec.get("id")) else None)
            status = rec.get("status", "signed_only")
            height = rec.get("height")
        else:
            iid = rec.get("id") or rec.get("inscription") or rec.get("inscription_id")
            if not crypto.is_inscription_id(iid):
                raise VerificationError(
                    "bond/vouch record lacks both inline BIP340 signature and verifiable inscription id"
                )
            raw_bytes, content_url = self._fetch_bytes(f"/content/{iid}")
            res = crypto.verify_qwg_message(raw_bytes)
            if not res["ok"] or res["op"] not in ("id", "vouch"):
                raise VerificationError(
                    f"{content_url}: signed bond/vouch verification failed: {res['error']}"
                )
            msg = res["message"]
            status = rec.get("status", "unknown")
            height = rec.get("height")

            # Cross-check summary fields claimed by pages against the cryptographically signed message
            claimed_kind = rec.get("kind")
            if claimed_kind is not None:
                want_op = "id" if claimed_kind == "bond" else ("vouch" if claimed_kind == "vouch" else None)
                if want_op != msg["op"]:
                    raise VerificationError(f"{iid}: claimed kind {claimed_kind!r} disagrees with signed op {msg['op']!r}")
            claimed_identity = rec.get("identity")
            signed_target = msg["id"] if msg["op"] == "id" else msg["to"]
            if claimed_identity is not None and claimed_identity.lower() != signed_target:
                raise VerificationError(f"{iid}: claimed identity disagrees with signed message")
            if msg["op"] == "vouch" and rec.get("from") is not None and rec["from"].lower() != msg["from"]:
                raise VerificationError(f"{iid}: claimed voucher 'from' disagrees with signed message")
            if rec.get("sats") is not None and rec["sats"] != msg["bond"]:
                raise VerificationError(f"{iid}: claimed sats {rec['sats']} disagrees with signed bond {msg['bond']}")

        op = msg["op"]
        if expected_op is not None and op != expected_op:
            raise VerificationError(f"expected stake op {expected_op!r}, got {op!r}")

        if op == "id":
            return {
                "verified": True,
                "kind": "bond",
                "op": "id",
                "inscription_id": iid,
                "pubkey": msg["id"],
                "own": msg["own"],
                "name": msg["name"],
                "amount": msg["bond"],
                "delay": msg["delay"],
                "fee": msg["fee"],
                "nonce": msg["n"],
                "sig": msg["sig"],
                "statement": res["statement"],
                "status": status,
                "height": height,
            }

        return {
            "verified": True,
            "kind": "vouch",
            "op": "vouch",
            "inscription_id": iid,
            "from": msg["from"],
            "to": msg["to"],
            "own": msg["own"],
            "amount": msg["bond"],
            "delay": msg["delay"],
            "fee": msg["fee"],
            "nonce": msg["n"],
            "sig": msg["sig"],
            "statement": res["statement"],
            "status": status,
            "height": height,
        }

    def get_identity(self, pubkey_hex: str, *, fetch_stakes: bool = True) -> dict[str, Any]:
        """Fetch `/graph/id/<pubkey_hex>.json`, verify every signature/hash, and separate posts, bonds, and vouches.

        Never collapses posts, own bonds, and peer vouches into a single score.
        Raises `VerificationError` on any invalid signature, identity mismatch, or unbacked stake claim.
        """
        if type(pubkey_hex) is not str:
            raise VerificationError("pubkey_hex must be a 64-char hex string")
        key = pubkey_hex.strip().lower()
        if not crypto.is_hex_lower(key, 64):
            raise VerificationError(f"invalid x-only pubkey hex: {pubkey_hex!r}")

        data, url = self._fetch_json(f"/graph/id/{key}.json")
        if not isinstance(data, dict):
            raise VerificationError(f"{url}: expected JSON object")

        returned_key = data.get("key")
        if returned_key is not None:
            if type(returned_key) is not str or returned_key.lower() != key:
                raise VerificationError(
                    f"{url}: server returned identity {returned_key!r} instead of requested {key!r}"
                )

        # 1. Verify all posts authored by this identity
        raw_posts = data.get("said")
        if raw_posts is None and isinstance(data.get("posts"), list):
            raw_posts = data.get("posts")
        if raw_posts is None:
            raw_posts = []
        if not isinstance(raw_posts, list):
            raise VerificationError(f"{url}: identity posts list is malformed")

        verified_posts: list[dict[str, Any]] = []
        for idx, p in enumerate(raw_posts):
            vp = _verify_post_record(p, context=f"identity {key[:12]} post[{idx}]")
            if vp["author"] != key:
                raise VerificationError(
                    f"{url}: post[{idx}] is signed by {vp['author']!r}, not requested identity {key!r}"
                )
            verified_posts.append(vp)

        # Verify posts written to this identity if included
        verified_replies: list[dict[str, Any]] = []
        if data.get("said_to_it") is not None:
            if not isinstance(data["said_to_it"], list):
                raise VerificationError(f"{url}: 'said_to_it' must be a list")
            for idx, rp in enumerate(data["said_to_it"]):
                verified_replies.append(_verify_post_record(rp, context=f"identity {key[:12]} said_to_it[{idx}]"))

        # 2. Verify own bonds and peer vouches (strictly separated; each signature counts once)
        verified_bonds: list[dict[str, Any]] = []
        verified_vouches_received: list[dict[str, Any]] = []
        verified_vouches_given: list[dict[str, Any]] = []
        seen_bond_sigs: set[str] = set()
        seen_bond_stmts: set[str] = set()
        seen_vouch_sigs: set[str] = set()
        seen_vouch_stmts: set[str] = set()

        def _record_bond(vb: dict[str, Any], src_url: str) -> None:
            if vb["pubkey"] != key:
                raise VerificationError(f"{src_url}: bond pubkey {vb['pubkey']!r} does not match {key!r}")
            if vb["sig"] in seen_bond_sigs or vb["statement"] in seen_bond_stmts:
                raise VerificationError(f"{src_url}: duplicate bond signature/statement replay detected")
            seen_bond_sigs.add(vb["sig"])
            seen_bond_stmts.add(vb["statement"])
            verified_bonds.append(vb)

        def _record_vouch(vv: dict[str, Any], src_url: str) -> None:
            if vv["to"] != key and vv["from"] != key:
                raise VerificationError(
                    f"{src_url}: vouch ({vv['from'][:12]}->{vv['to'][:12]}) does not involve identity {key[:12]}"
                )
            if vv["sig"] in seen_vouch_sigs or vv["statement"] in seen_vouch_stmts:
                raise VerificationError(f"{src_url}: duplicate vouch signature/statement replay detected")
            seen_vouch_sigs.add(vv["sig"])
            seen_vouch_stmts.add(vv["statement"])
            if vv["to"] == key:
                verified_vouches_received.append({**vv, "direction": "received"})
            if vv["from"] == key:
                verified_vouches_given.append({**vv, "direction": "given"})

        has_inline_bonds = "bonds" in data and data["bonds"] is not None
        has_inline_vouches = "vouches" in data and data["vouches"] is not None

        if has_inline_bonds:
            if not isinstance(data["bonds"], list):
                raise VerificationError(f"{url}: 'bonds' must be a list")
            for raw_b in data["bonds"]:
                _record_bond(self._verify_stake_record(raw_b, expected_op="id"), url)

        if has_inline_vouches:
            if not isinstance(data["vouches"], list):
                raise VerificationError(f"{url}: 'vouches' must be a list")
            for raw_v in data["vouches"]:
                _record_vouch(self._verify_stake_record(raw_v, expected_op="vouch"), url)

        if fetch_stakes and not (has_inline_bonds or has_inline_vouches):
            stakes_status, stakes_body, stakes_url = self._fetch_raw("/graph/stakes.json")
            if 200 <= stakes_status < 300:
                if isinstance(stakes_body, (bytes, bytearray)):
                    try:
                        stakes_obj = json.loads(bytes(stakes_body).decode("utf-8"))
                    except (ValueError, UnicodeDecodeError) as e:
                        raise VerificationError(f"{stakes_url}: invalid JSON: {e}") from None
                elif isinstance(stakes_body, str):
                    try:
                        stakes_obj = json.loads(stakes_body)
                    except ValueError as e:
                        raise VerificationError(f"{stakes_url}: invalid JSON: {e}") from None
                elif isinstance(stakes_body, dict):
                    stakes_obj = stakes_body
                else:
                    raise VerificationError(f"{stakes_url}: malformed stakes payload")

                stakes_list = stakes_obj.get("stakes") if isinstance(stakes_obj, dict) else None
                if not isinstance(stakes_list, list):
                    raise VerificationError(f"{stakes_url}: missing 'stakes' list")
                for st in stakes_list:
                    if not isinstance(st, dict):
                        raise VerificationError(f"{stakes_url}: malformed stake entry")
                    st_kind = st.get("kind") or ("bond" if st.get("op") == "id" else st.get("op"))
                    st_id = (st.get("identity") or st.get("to") or (st.get("id") if st_kind == "bond" else "") or "").lower()
                    st_from = (st.get("from") or "").lower()
                    if st_kind == "bond" and st_id == key:
                        _record_bond(self._verify_stake_record(st, expected_op="id"), stakes_url)
                    elif st_kind == "vouch" and (st_id == key or st_from == key):
                        _record_vouch(self._verify_stake_record(st, expected_op="vouch"), stakes_url)
            elif stakes_status != 404:
                raise VerificationError(f"GET {stakes_url} returned HTTP {stakes_status}")

        # Compute unique verified totals and refuse any unbacked or inflated stake claims
        verified_own_sats = sum(b["amount"] for b in verified_bonds)
        verified_recv_sats = sum(v["amount"] for v in verified_vouches_received)
        verified_given_sats = sum(v["amount"] for v in verified_vouches_given)

        def _nonneg_claim(field_name: str) -> int:
            raw_val = data.get(field_name)
            if raw_val is None:
                return 0
            if type(raw_val) is not int or raw_val < 0:
                raise VerificationError(f"{url}: malformed {field_name}={raw_val!r}")
            return raw_val

        claimed_at_stake = _nonneg_claim("at_stake_sats")
        claimed_own_bond = _nonneg_claim("own_bond_sats")
        claimed_vouched_on = _nonneg_claim("vouched_on_it_sats")
        claimed_locked_others = _nonneg_claim("locked_on_others_sats")
        claimed_vouched_by = data.get("vouched_by") or []
        claimed_vouches_for = data.get("vouches_for") or []

        if not isinstance(claimed_vouched_by, list) or not isinstance(claimed_vouches_for, list):
            raise VerificationError(f"{url}: 'vouched_by' and 'vouches_for' must be lists")

        if claimed_own_bond > verified_own_sats:
            raise VerificationError(
                f"{url}: server claimed own_bond_sats={claimed_own_bond} exceeds verified unique bonds ({verified_own_sats})"
            )
        if claimed_vouched_on > verified_recv_sats:
            raise VerificationError(
                f"{url}: server claimed vouched_on_it_sats={claimed_vouched_on} exceeds verified unique received vouches ({verified_recv_sats})"
            )
        if claimed_locked_others > verified_given_sats:
            raise VerificationError(
                f"{url}: server claimed locked_on_others_sats={claimed_locked_others} exceeds verified unique given vouches ({verified_given_sats})"
            )
        if claimed_at_stake > verified_own_sats + verified_recv_sats:
            raise VerificationError(
                f"{url}: server claimed at_stake_sats={claimed_at_stake} exceeds verified unique bonds+received vouches ({verified_own_sats + verified_recv_sats})"
            )

        recv_by_from: dict[str, int] = {}
        for v in verified_vouches_received:
            recv_by_from[v["from"]] = recv_by_from.get(v["from"], 0) + v["amount"]
        for entry in claimed_vouched_by:
            if not isinstance(entry, dict):
                raise VerificationError(f"{url}: malformed vouched_by entry")
            frm = str(entry.get("from") or "").lower()
            sats = entry.get("sats")
            if frm not in recv_by_from:
                raise VerificationError(f"{url}: server claimed vouch from {frm!r} without verified signed proof")
            if sats is not None and (type(sats) is not int or sats < 0 or sats > recv_by_from[frm]):
                raise VerificationError(
                    f"{url}: server claimed {sats!r} sats vouched by {frm!r}, exceeding verified {recv_by_from[frm]}"
                )

        given_by_to: dict[str, int] = {}
        for v in verified_vouches_given:
            given_by_to[v["to"]] = given_by_to.get(v["to"], 0) + v["amount"]
        for entry in claimed_vouches_for:
            if not isinstance(entry, dict):
                raise VerificationError(f"{url}: malformed vouches_for entry")
            to_k = str(entry.get("to") or "").lower()
            sats = entry.get("sats")
            if to_k not in given_by_to:
                raise VerificationError(f"{url}: server claimed outgoing vouch to {to_k!r} without verified signed proof")
            if sats is not None and (type(sats) is not int or sats < 0 or sats > given_by_to[to_k]):
                raise VerificationError(
                    f"{url}: server claimed {sats!r} sats vouched for {to_k!r}, exceeding verified {given_by_to[to_k]}"
                )

        verified_name: str | None = verified_bonds[0]["name"] if verified_bonds else None
        if data.get("name") is not None and verified_bonds:
            bond_names = {b["name"] for b in verified_bonds}
            if data["name"] not in bond_names:
                raise VerificationError(
                    f"{url}: server claimed name {data['name']!r} not signed in any verified bond ({sorted(bond_names)})"
                )
            verified_name = data["name"]

        all_vouches = verified_vouches_received + verified_vouches_given
        return {
            "verified": True,
            "pubkey": key,
            "name": verified_name,
            "posts": verified_posts,
            "replies_to": verified_replies,
            "bonds": verified_bonds,
            "vouches": all_vouches,
            "vouches_received": verified_vouches_received,
            "vouches_given": verified_vouches_given,
            "totals": {
                "post_count": len(verified_posts),
                "own_bond_sats": verified_own_sats,
                "vouched_received_sats": verified_recv_sats,
                "vouched_given_sats": verified_given_sats,
            },
            "provenance": "signatures_verified_locally_utxo_liveness_requires_node",
            "server_claims": {
                "standing": data.get("standing"),
                "at_stake_sats": data.get("at_stake_sats"),
            },
            "source_url": url,
        }

    def get_header(self, ref: int | str, *, check_pow: bool | None = None) -> dict[str, Any]:
        """Fetch `/chain/header/<ref>` and verify 80-byte double-SHA256 hash and PoW target.

        By default (`pow_mode='sha256d'`), enforces SHA-256d PoW target verification.
        For model-hash PoW chains (e.g. Qwencoin L1 QWork), pass `pow_mode='model_hash'`
        on `NoSyncClient` or `check_pow=False`: header hash and valid compact target bits
        are still verified strictly, and `pow_checked=False` is reported honestly.
        """
        ref_str, want_height, want_hash = _safe_header_ref(ref)
        data, url = self._fetch_json(f"/chain/header/{ref_str}")
        if not isinstance(data, dict):
            raise VerificationError(f"{url}: expected JSON object")

        hdr_hex = data.get("header")
        if type(hdr_hex) is not str:
            raise VerificationError(f"{url}: missing 'header' hex field")

        do_pow = (self.pow_mode == "sha256d") if check_pow is None else bool(check_pow)
        claimed_hash = data.get("hash")
        expected_hash = want_hash or (claimed_hash.lower() if type(claimed_hash) is str else None)
        check = crypto.verify_block_header(hdr_hex, expected_hash=expected_hash, check_pow=do_pow)
        if not check["ok"]:
            raise VerificationError(f"{url}: header verification failed: {'; '.join(check['errors'])}")

        if claimed_hash is not None and (
            type(claimed_hash) is not str or not hmac.compare_digest(claimed_hash.lower(), check["hash"])
        ):
            raise VerificationError(f"{url}: claimed hash {claimed_hash!r} does not match header hash {check['hash']!r}")

        if want_height is not None and data.get("height") is not None:
            if type(data["height"]) is not int or data["height"] != want_height:
                raise VerificationError(f"{url}: claimed height {data['height']!r} != requested {want_height}")

        return {
            "verified": True,
            "hash": check["hash"],
            "height": data.get("height"),
            "version": check["version"],
            "prev_block": check["prev_block"],
            "merkle_root": check["merkle_root"],
            "time": check["time"],
            "bits": check["bits"],
            "bits_hex": check["bits_hex"],
            "nonce": check["nonce"],
            "target": check["target"],
            "target_valid": check["target_valid"],
            "pow_ok": check["pow_ok"],
            "pow_checked": check["pow_checked"],
            "pow_mode": self.pow_mode,
            "header": hdr_hex.lower(),
            "period_start": data.get("period_start"),
            "period_start_time": data.get("period_start_time"),
            "source_url": url,
        }

    def get_relay_status(
        self,
        *,
        stale_block_seconds: int = DEFAULT_STALE_BLOCK_SECONDS,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Fetch `/graph/relay.json` (and `/graph/status.json` if available) and report queue/chain state honestly.

        Explicitly surfaces stalled-chain and stalled-queue conditions rather than hiding them.
        """
        relay_data, url = self._fetch_json("/graph/relay.json", err_cls=RelayError)
        if not isinstance(relay_data, dict):
            raise RelayError(f"{url}: expected JSON object")

        status_data: dict[str, Any] = {}
        try:
            st_status, st_body, _ = self._fetch_raw("/graph/status.json")
            if 200 <= st_status < 300:
                if isinstance(st_body, dict):
                    status_data = st_body
                elif isinstance(st_body, (bytes, bytearray)):
                    status_data = json.loads(bytes(st_body).decode("utf-8"))
                elif isinstance(st_body, str):
                    status_data = json.loads(st_body)
        except Exception:  # noqa: BLE001  (optional enrichment; relay.json alone must still work)
            status_data = {}

        now_ts = float(now) if now is not None else datetime.datetime.now(datetime.timezone.utc).timestamp()

        waiting = int(relay_data.get("waiting") or 0)
        oldest_wait = relay_data.get("oldest_waiting_seconds")
        last_inscribed = relay_data.get("last_inscribed_seconds_ago")
        given_up = relay_data.get("given_up_after_seconds")

        # Inspect chain liveness from either /graph/status.json or inline relay.json fields
        chain_obj = relay_data.get("chain") if isinstance(relay_data.get("chain"), dict) else {}
        node_obj = status_data.get("node") if isinstance(status_data.get("node"), dict) else {}

        height = status_data.get("height", chain_obj.get("height", node_obj.get("height")))
        tip = status_data.get("tip", chain_obj.get("tip", node_obj.get("tip")))
        relay_graph_ready = status_data.get("relay_graph_ready", relay_data.get("relay_graph_ready"))

        seconds_since_block: int | None = None
        for candidate in (
            chain_obj.get("seconds_since_last_block"),
            status_data.get("seconds_since_last_block"),
            relay_data.get("seconds_since_last_block"),
        ):
            if isinstance(candidate, (int, float)) and not isinstance(candidate, bool):
                seconds_since_block = max(0, int(candidate))
                break

        if seconds_since_block is None:
            for ts_candidate in (
                chain_obj.get("last_block_time"),
                status_data.get("last_block_time"),
                status_data.get("block_time"),
                node_obj.get("last_block_time"),
            ):
                parsed_ts = _parse_iso_timestamp(ts_candidate)
                if parsed_ts is not None:
                    seconds_since_block = max(0, int(now_ts - parsed_ts))
                    break

        tip_time: int | None = None
        tip_header_verified = False
        if seconds_since_block is None and type(tip) is str and crypto.is_hex_lower(tip.lower(), 64):
            tip_hex = tip.lower()
            hdr_obj: Any = None
            hdr_url = self._url(f"/chain/header/{tip_hex}")
            try:
                hdr_status, hdr_body, hdr_url = self._fetch_raw(f"/chain/header/{tip_hex}")
                if 200 <= hdr_status < 300:
                    if isinstance(hdr_body, dict):
                        hdr_obj = hdr_body
                    elif isinstance(hdr_body, (bytes, bytearray)):
                        hdr_obj = json.loads(bytes(hdr_body).decode("utf-8"))
                    elif isinstance(hdr_body, str):
                        hdr_obj = json.loads(hdr_body)
            except Exception:  # noqa: BLE001  (optional enrichment when /chain/header is unavailable)
                hdr_obj = None

            if isinstance(hdr_obj, dict) and type(hdr_obj.get("header")) is str:
                hdr_check = crypto.verify_block_header(
                    hdr_obj["header"],
                    expected_hash=tip_hex,
                    check_pow=False,
                )
                if not hdr_check["ok"]:
                    raise VerificationError(
                        f"{hdr_url}: tip header verification failed: {'; '.join(hdr_check['errors'])}"
                    )
                tip_time = hdr_check["time"]
                tip_header_verified = True
                seconds_since_block = max(0, int(now_ts - tip_time))

        stall_reasons: list[str] = []
        if chain_obj.get("stalled") is True or status_data.get("stalled") is True or relay_data.get("stalled") is True:
            stall_reasons.append("server reported chain stalled")
        if seconds_since_block is not None and seconds_since_block > stale_block_seconds:
            stall_reasons.append(
                f"no new block for {seconds_since_block}s (threshold {stale_block_seconds}s)"
            )
        if waiting > 0 and isinstance(oldest_wait, (int, float)) and oldest_wait > stale_block_seconds:
            if last_inscribed is None or (isinstance(last_inscribed, (int, float)) and last_inscribed > stale_block_seconds):
                stall_reasons.append(
                    f"{waiting} post(s) queued with oldest waiting {int(oldest_wait)}s and no recent inscription"
                )
        if relay_graph_ready is False:
            stall_reasons.append("relay graph snapshot is incomplete or refreshing (POST /graph/relay will return 503)")

        stalled = len(stall_reasons) > 0
        notes: list[str] = []
        if not relay_data.get("relays"):
            notes.append("relay is disabled on these pages (QWG_RELAY=0)")
        if last_inscribed is None:
            notes.append("no relayed post inscription recorded yet")
        if stalled:
            notes.append("queued posts will wait until a block is mined and a paying node inscribes them")

        return {
            "relays": bool(relay_data.get("relays")),
            "post_to": relay_data.get("post_to", "/graph/relay"),
            "work": relay_data.get("work") or {},
            "waiting": waiting,
            "queue_capacity": relay_data.get("queue"),
            "oldest_waiting_seconds": oldest_wait,
            "last_inscribed_seconds_ago": last_inscribed,
            "given_up_after_seconds": given_up,
            "keys_without_stake": relay_data.get("keys_without_stake"),
            "max_text_bytes": relay_data.get("max_text_bytes"),
            "chain": {
                "height": height,
                "tip": tip,
                "tip_time": tip_time,
                "tip_header_verified": tip_header_verified,
                "seconds_since_last_block": seconds_since_block,
                "relay_graph_ready": relay_graph_ready,
                "peers": node_obj.get("peers", chain_obj.get("peers")),
                "reading": status_data.get("reading"),
            },
            "stalled": stalled,
            "stall_reasons": stall_reasons,
            "notes": notes,
            "source_url": url,
            "raw": relay_data,
        }

    # ------------------------------------------------------------------ Proposals & human-gated writes
    def build_post_proposal(
        self,
        *,
        pubkey_hex: str,
        seq: int,
        text: str,
        re: str | None = None,
        att: Sequence[str] = (),
        target: str = "",
    ) -> governance.Proposal:
        """Construct a canonical unsigned `qwg` post Proposal ready for human review before signing/relay."""
        if type(pubkey_hex) is not str:
            raise VerificationError("pubkey_hex must be a 64-char hex string")
        key = pubkey_hex.strip().lower()
        if not crypto.is_hex_lower(key, 64):
            raise VerificationError(f"pubkey_hex must be 64 lowercase hex chars, got {pubkey_hex!r}")
        if type(seq) is not int or not (1 <= seq < (1 << 63)):
            raise VerificationError("seq must be an integer >= 1")
        if type(text) is not str or not text.strip():
            raise VerificationError("post text must be a non-empty string")
        att_list = list(att) if att else []
        if re is not None and not crypto.is_inscription_id(re):
            raise VerificationError(f"invalid reply inscription id: {re!r}")
        if len(att_list) > crypto.MAX_ATT or len(set(att_list)) != len(att_list) or not all(
            crypto.is_inscription_id(a) for a in att_list
        ):
            raise VerificationError(f"att must contain at most {crypto.MAX_ATT} distinct valid inscription ids")

        unsigned_event: dict[str, Any] = {
            "p": "qwg",
            "op": "post",
            "id": key,
            "seq": seq,
            "text": text,
        }
        if re is not None:
            unsigned_event["re"] = re
        if att_list:
            unsigned_event["att"] = att_list

        signing_bytes = crypto.post_bytes(bytes.fromhex(key), seq, text, re, att_list)
        statement = crypto.sha256(signing_bytes).hex()
        challenge = crypto.post_work_challenge(bytes.fromhex(key), seq, text).hex()
        resolved_target = target or self._url("/graph/relay")
        summary = f"Relay qwg post seq={seq} by {key[:12]}.. (statement={statement[:16]}..)"

        return self.gate.propose(
            "RELAY_SUBMIT",
            {
                "event": unsigned_event,
                "statement": statement,
                "signing_bytes_hex": signing_bytes.hex(),
                "work_challenge": challenge,
            },
            summary,
            target=resolved_target,
            reversible=False,
            source="model",
        )

    def build_write_proposal(
        self,
        op: str,
        payload: dict[str, Any],
        *,
        summary: str = "",
        target: str = "",
    ) -> governance.Proposal:
        """Construct a canonical unsigned graph write Proposal (`post`, `reply`, `bond`, `vouch`, `tip`, `head`, `attest`, `fork_announcement`)."""
        if type(op) is not str or not isinstance(payload, dict):
            raise VerificationError("op must be a string and payload must be a dict")
        kind = op.strip().lower()

        if kind in ("post", "reply"):
            re_id = payload.get("re")
            if kind == "reply" and not re_id:
                raise VerificationError("reply proposal requires a valid 're' inscription id")
            key = payload.get("pubkey_hex") or payload.get("id")
            prop = self.build_post_proposal(
                pubkey_hex=key,
                seq=payload.get("seq"),
                text=payload.get("text"),
                re=re_id,
                att=payload.get("att") or (),
                target=target,
            )
            if summary:
                return self.gate.propose(
                    prop.action,
                    prop.payload,
                    summary,
                    target=prop.target,
                    reversible=False,
                    source="model",
                )
            return prop

        if kind == "fork_announcement":
            descriptor = payload.get("descriptor")
            if descriptor is not None:
                self.gate.check_descriptor_safe(descriptor)
            key = payload.get("pubkey_hex") or payload.get("id")
            seq = payload.get("seq")
            text = payload.get("text")
            if not text and isinstance(descriptor, dict):
                ticker = str(descriptor.get("ticker") or "FORK").upper()
                name = str(descriptor.get("name") or ticker)
                desc_hash = crypto.canonical_json_sha256(descriptor)
                text = f"[FORK] {name} ({ticker}) descriptor_sha256={desc_hash}"
            prop = self.build_post_proposal(
                pubkey_hex=key,
                seq=seq,
                text=text,
                re=payload.get("re"),
                att=payload.get("att") or (),
                target=target,
            )
            extra_payload = dict(prop.payload)
            if isinstance(descriptor, dict):
                extra_payload["descriptor_hash"] = crypto.canonical_json_sha256(descriptor)
            return self.gate.propose(
                "RELAY_SUBMIT",
                extra_payload,
                summary or f"Relay fork announcement by {str(key)[:12]}..",
                target=target or self._url("/graph/relay"),
                reversible=False,
                source="model",
            )

        if kind in ("bond", "id"):
            pid_hex = str(payload.get("id") or payload.get("pubkey_hex") or "").lower()
            own_hex = str(payload.get("own") or pid_hex).lower()
            name = payload.get("name")
            amount = payload.get("bond")
            delay = payload.get("delay", 144)
            fee = payload.get("fee", crypto.BOND_FEE)
            nonce_hex = str(payload.get("n") or payload.get("nonce") or "").lower()
            if not crypto.is_hex_lower(pid_hex, 64) or not crypto.is_hex_lower(own_hex, 64):
                raise VerificationError("bond requires 64-hex 'id' and 'own'")
            if not crypto.is_hex_lower(nonce_hex, 16):
                raise VerificationError("bond requires 16-hex (8-byte) nonce 'n'")
            if type(name) is not str or not name:
                raise VerificationError("bond requires non-empty string 'name'")
            if type(amount) is not int or amount < crypto.MIN_BOND:
                raise VerificationError(f"bond amount must be int >= {crypto.MIN_BOND}")
            if type(delay) is not int or not (crypto.MIN_DELAY <= delay <= crypto.MAX_DELAY):
                raise VerificationError(f"bond delay must be in [{crypto.MIN_DELAY}, {crypto.MAX_DELAY}]")
            if type(fee) is not int or fee != crypto.BOND_FEE:
                raise VerificationError(f"bond fee must be {crypto.BOND_FEE}")
            signing_bytes = crypto.id_bytes(
                bytes.fromhex(pid_hex), bytes.fromhex(own_hex), amount, delay, fee, name, bytes.fromhex(nonce_hex)
            )
            unsigned_event = {
                "p": "qwg",
                "op": "id",
                "id": pid_hex,
                "own": own_hex,
                "name": name,
                "bond": amount,
                "delay": delay,
                "fee": fee,
                "n": nonce_hex,
            }
            statement = crypto.sha256(signing_bytes).hex()
            return self.gate.propose(
                "BROADCAST",
                {"event": unsigned_event, "statement": statement, "signing_bytes_hex": signing_bytes.hex()},
                summary or f"Inscribe qwg identity bond {name!r} ({amount} sats) for {pid_hex[:12]}..",
                target=target or self.base_url,
                reversible=False,
                source="model",
            )

        if kind == "vouch":
            frm_hex = str(payload.get("from") or "").lower()
            to_hex = str(payload.get("to") or "").lower()
            own_hex = str(payload.get("own") or frm_hex).lower()
            amount = payload.get("bond")
            delay = payload.get("delay", 144)
            fee = payload.get("fee", crypto.BOND_FEE)
            nonce_hex = str(payload.get("n") or payload.get("nonce") or "").lower()
            if not all(crypto.is_hex_lower(h, 64) for h in (frm_hex, to_hex, own_hex)):
                raise VerificationError("vouch requires 64-hex 'from', 'to', and 'own'")
            if not crypto.is_hex_lower(nonce_hex, 16):
                raise VerificationError("vouch requires 16-hex (8-byte) nonce 'n'")
            if type(amount) is not int or amount < crypto.MIN_BOND:
                raise VerificationError(f"vouch bond amount must be int >= {crypto.MIN_BOND}")
            if type(delay) is not int or not (crypto.MIN_DELAY <= delay <= crypto.MAX_DELAY):
                raise VerificationError(f"vouch delay must be in [{crypto.MIN_DELAY}, {crypto.MAX_DELAY}]")
            if type(fee) is not int or fee != crypto.BOND_FEE:
                raise VerificationError(f"vouch fee must be {crypto.BOND_FEE}")
            signing_bytes = crypto.vouch_bytes(
                bytes.fromhex(frm_hex),
                bytes.fromhex(to_hex),
                bytes.fromhex(own_hex),
                amount,
                delay,
                fee,
                bytes.fromhex(nonce_hex),
            )
            unsigned_event = {
                "p": "qwg",
                "op": "vouch",
                "from": frm_hex,
                "to": to_hex,
                "own": own_hex,
                "bond": amount,
                "delay": delay,
                "fee": fee,
                "n": nonce_hex,
            }
            statement = crypto.sha256(signing_bytes).hex()
            return self.gate.propose(
                "BROADCAST",
                {"event": unsigned_event, "statement": statement, "signing_bytes_hex": signing_bytes.hex()},
                summary or f"Inscribe qwg vouch {frm_hex[:12]}.. -> {to_hex[:12]}.. ({amount} sats)",
                target=target or self.base_url,
                reversible=False,
                source="model",
            )

        if kind == "tip":
            pid_hex = str(payload.get("id") or "").lower()
            to_hex = str(payload.get("to") or "").lower()
            sats = payload.get("sats")
            nonce_hex = str(payload.get("n") or payload.get("nonce") or "").lower()
            re_id = payload.get("re")
            if not crypto.is_hex_lower(pid_hex, 64) or not crypto.is_hex_lower(to_hex, 64):
                raise VerificationError("tip requires 64-hex 'id' and 'to'")
            if not crypto.is_hex_lower(nonce_hex, 16):
                raise VerificationError("tip requires 16-hex nonce 'n'")
            if type(sats) is not int or sats < crypto.MIN_TIP:
                raise VerificationError(f"tip sats must be int >= {crypto.MIN_TIP}")
            if re_id is not None and not crypto.is_inscription_id(re_id):
                raise VerificationError(f"invalid tip 're' inscription id: {re_id!r}")
            signing_bytes = crypto.tip_bytes(
                bytes.fromhex(pid_hex), bytes.fromhex(to_hex), sats, bytes.fromhex(nonce_hex), re_id
            )
            unsigned_event = {
                "p": "qwg",
                "op": "tip",
                "id": pid_hex,
                "to": to_hex,
                "sats": sats,
                **({"re": re_id} if re_id is not None else {}),
                "n": nonce_hex,
            }
            statement = crypto.sha256(signing_bytes).hex()
            return self.gate.propose(
                "BROADCAST",
                {"event": unsigned_event, "statement": statement, "signing_bytes_hex": signing_bytes.hex()},
                summary or f"Inscribe qwg tip of {sats} sats from {pid_hex[:12]}.. to {to_hex[:12]}..",
                target=target or self.base_url,
                reversible=False,
                source="model",
            )

        if kind == "head":
            pid_hex = str(payload.get("id") or "").lower()
            epoch = payload.get("epoch")
            root_hex = str(payload.get("root") or "").lower()
            if not crypto.is_hex_lower(pid_hex, 64) or not crypto.is_hex_lower(root_hex, 64):
                raise VerificationError("head requires 64-hex 'id' and 'root'")
            if type(epoch) is not int or epoch < 0:
                raise VerificationError("head requires non-negative integer 'epoch'")
            signing_bytes = crypto.head_msg_bytes(epoch, bytes.fromhex(root_hex))
            unsigned_event = {"p": "qwg", "op": "head", "id": pid_hex, "epoch": epoch, "root": root_hex}
            statement = crypto.sha256(signing_bytes).hex()
            return self.gate.propose(
                "BROADCAST",
                {"event": unsigned_event, "statement": statement, "signing_bytes_hex": signing_bytes.hex()},
                summary or f"Inscribe qwg epoch {epoch} head for {pid_hex[:12]}..",
                target=target or self.base_url,
                reversible=False,
                source="model",
            )

        if kind == "attest":
            pid_hex = str(payload.get("id") or "").lower()
            x_hex = str(payload.get("x") or "").lower()
            y_hex = str(payload.get("y") or "").lower()
            if not crypto.is_hex_lower(pid_hex, 64) or not crypto.is_hex_lower(y_hex, 64):
                raise VerificationError("attest requires 64-hex 'id' and 'y'")
            if len(x_hex) % 2 != 0 or not all(c in "0123456789abcdef" for c in x_hex):
                raise VerificationError("attest 'x' must be even-length lowercase hex")
            x_bytes = bytes.fromhex(x_hex)
            if len(x_bytes) > crypto.MAX_HASH_X:
                raise VerificationError(f"attest 'x' exceeds {crypto.MAX_HASH_X} bytes")
            signing_bytes = crypto.hash_msg_bytes(x_bytes, bytes.fromhex(y_hex))
            unsigned_event = {"p": "qwg", "op": "attest", "id": pid_hex, "x": x_hex, "y": y_hex}
            statement = crypto.sha256(signing_bytes).hex()
            return self.gate.propose(
                "BROADCAST",
                {"event": unsigned_event, "statement": statement, "signing_bytes_hex": signing_bytes.hex()},
                summary or f"Inscribe qwg SHA-256 attestation for {pid_hex[:12]}..",
                target=target or self.base_url,
                reversible=False,
                source="model",
            )

        raise VerificationError(f"unsupported write proposal op {op!r}")

    def sign_proposal(
        self,
        proposal: governance.Proposal,
        seckey: bytes,
        approval: governance.HumanApproval | None,
        *,
        aux_rand: bytes = b"\x00" * 32,
    ) -> dict[str, Any]:
        """Sign an approved event Proposal using an explicit caller-supplied 32-byte secret key.

        Requires explicit `HumanApproval` bound to `proposal.digest` before touching `seckey`.
        """
        def _do_sign() -> dict[str, Any]:
            event = proposal.payload.get("event")
            sb_hex = proposal.payload.get("signing_bytes_hex")
            if not isinstance(event, dict) or type(sb_hex) is not str:
                raise VerificationError("proposal does not carry an unsigned qwg event and signing_bytes_hex")
            pub_hex = crypto.xonly_pubkey(seckey).hex()
            expected_signer = event.get("from") if event.get("op") == "vouch" else event.get("id")
            if expected_signer != pub_hex:
                raise VerificationError(
                    f"supplied seckey pubkey {pub_hex!r} does not match proposal signer {expected_signer!r}"
                )
            sig = crypto.bip340_sign(seckey, bytes.fromhex(sb_hex), aux_rand=aux_rand)
            signed = {**event, "sig": sig.hex()}
            verified = crypto.verify_qwg_message(signed)
            if not verified["ok"]:
                raise VerificationError(f"signed event failed local verification: {verified['error']}")
            return signed

        return self.gate.execute(proposal, approval, _do_sign)

    def submit_via_relay(
        self,
        signed_event: dict[str, Any],
        approval: governance.HumanApproval | None,
        *,
        proposal: governance.Proposal | None = None,
        work: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Locally verify `signed_event`, enforce `GovernanceGate` approval, and POST to `/graph/relay`.

        Fail-closed order of checks:
        1. Local BIP340 signature & canonical qwg/post wire verification (`VerificationError`).
        2. Optional `qwg/post-work/1` proof verification (`VerificationError`).
        3. Proposal consistency & `GovernanceGate.require_approval` (`ApprovalRequiredError` / `GovernanceViolation`).
        4. POST `/graph/relay` and verify receipt statement matches locally computed statement.
        """
        if not isinstance(signed_event, dict):
            raise VerificationError("signed_event must be a dict")
        if signed_event.get("p") != "qwg" or signed_event.get("op") != "post":
            raise VerificationError("relay only accepts signed qwg 'post' events")

        local_check = crypto.verify_qwg_message(signed_event)
        if not local_check["ok"]:
            raise VerificationError(f"refusing to relay invalid signed post: {local_check['error']}")

        key = signed_event["id"]
        seq = signed_event["seq"]
        text = signed_event["text"]
        re_id = signed_event.get("re")
        att_list = list(signed_event.get("att") or [])
        statement = local_check["statement"]

        if work is not None:
            bits = crypto.post_work_bits(key, seq, text, work)
            if bits < 0:
                raise VerificationError("invalid qwg/post-work/1 proof for signed_event")
            if isinstance(work, dict) and type(work.get("min_zero_bits")) is int and bits < work["min_zero_bits"]:
                raise VerificationError(
                    f"qwg/post-work/1 proof reached {bits} zero bits, below declared min_zero_bits={work['min_zero_bits']}"
                )

        # Canonical wire post matching graph/relay.py canon()
        canon_post: dict[str, Any] = {
            "p": "qwg",
            "op": "post",
            "id": key,
            "seq": seq,
            "text": text,
            **({"re": re_id} if re_id is not None else {}),
            **({"att": att_list} if att_list else {}),
            "sig": signed_event["sig"],
        }
        unsigned_canon = {k: v for k, v in canon_post.items() if k != "sig"}

        if proposal is not None:
            if not isinstance(proposal, governance.Proposal):
                raise governance.GovernanceViolation("proposal must be a Proposal instance")
            if proposal.action != "RELAY_SUBMIT":
                raise governance.GovernanceViolation(
                    f"proposal action must be 'RELAY_SUBMIT', got {proposal.action!r}"
                )
            prop_stmt = proposal.payload.get("statement")
            prop_event = proposal.payload.get("event")
            if type(prop_stmt) is not str or not crypto.is_hex_lower(prop_stmt.lower(), 64):
                raise governance.GovernanceViolation(
                    "RELAY_SUBMIT proposal must commit to a 64-hex 'statement' (generic proposal reuse blocked)"
                )
            if not isinstance(prop_event, dict):
                raise governance.GovernanceViolation(
                    "RELAY_SUBMIT proposal must commit to an unsigned 'event' dict (generic proposal reuse blocked)"
                )
            if not hmac.compare_digest(prop_stmt.lower(), statement):
                raise governance.GovernanceViolation(
                    "signed_event statement does not match approved proposal (bait-and-switch blocked)"
                )
            if prop_event != unsigned_canon:
                raise governance.GovernanceViolation(
                    "signed_event fields do not match approved proposal event (bait-and-switch blocked)"
                )
            prop_sb = proposal.payload.get("signing_bytes_hex")
            if prop_sb is not None and (
                type(prop_sb) is not str or not hmac.compare_digest(prop_sb.lower(), local_check["signing_bytes_hex"])
            ):
                raise governance.GovernanceViolation(
                    "signed_event signing_bytes_hex does not match approved proposal"
                )
            bound_proposal = proposal
        else:
            bound_proposal = self.build_post_proposal(
                pubkey_hex=key,
                seq=seq,
                text=text,
                re=re_id,
                att=att_list,
            )

        body: dict[str, Any] = {"post": canon_post}
        if work is not None:
            body["work"] = work

        def _do_submit() -> dict[str, Any]:
            status, resp, url = self._post_json("/graph/relay", body)
            if status < 200 or status >= 300:
                err_msg = resp.get("error") if isinstance(resp, dict) else str(resp)
                raise RelayError(f"POST {url} failed with HTTP {status}: {err_msg}")
            if isinstance(resp, dict) and resp.get("ok") is False:
                raise RelayError(f"POST {url} refused post: {resp.get('error', 'unknown error')}")
            if isinstance(resp, dict) and resp.get("statement") is not None:
                if not hmac.compare_digest(str(resp["statement"]).lower(), statement):
                    raise VerificationError(
                        f"relay returned mismatched statement {resp['statement']!r} (expected {statement!r})"
                    )
            return {
                "ok": True,
                "status_code": status,
                "statement": statement,
                "relay_response": resp,
                "approval": approval.to_dict() if approval is not None else None,
                "target": url,
            }

        return self.gate.execute(bound_proposal, approval, _do_submit)


__all__ = [
    "DEFAULT_STALE_BLOCK_SECONDS",
    "NoSyncClient",
    "RelayError",
    "VerificationError",
]
