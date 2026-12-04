"""Bitcoin and Qwencoin read from public servers, shaped like a node's RPC, so hashfun's own anchor code
(descriptor.btc_anchor_from_rpc, check_anchor, check_qwen_anchor) runs on them unchanged. No node, no sync.

Bitcoin: two Esplora servers run by different operators (mempool.space, blockstream.info). Quorum asks them all
and returns an answer only where they agree, so one lying server cannot hand a fork a made-up anchor; every
header also has to hash to the block hash it is given for. Qwencoin: a public Qwencoin node's ord endpoints
(/r/blockheight, /r/blockhash, /r/blockinfo): the header is rebuilt from blockinfo and must hash to the block's
hash. Add your own node (QWFORK_QWEN_RPC) or more servers (QWFORK_BTC_ESPLORA, QWFORK_QWEN_PUBLIC) to raise
the quorum.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import urllib.request
from typing import List, Optional

UA = {"User-Agent": "qwfork/0.1"}
BTC_ESPLORA = ("https://mempool.space/api", "https://blockstream.info/api")
QWEN_PUBLIC = ("https://aichat.fyi",)


class ChainError(RuntimeError):
    pass


def _get(url: str, timeout: float = 30.0, tries: int = 3) -> bytes:
    """A public server's answer; a 5xx or a dropped connection is asked again (twice), a 4xx is not."""
    import time
    import urllib.error
    for k in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
                return r.read(4 << 20)
        except urllib.error.HTTPError as e:
            if e.code < 500 or k == tries - 1:
                raise
        except OSError:
            if k == tries - 1:
                raise
        time.sleep(1.5 * (k + 1))
    raise ChainError(f"{url}: no answer")


def sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def header_hash(header: bytes) -> str:
    return sha256d(header)[::-1].hex()


class Esplora:
    """A Bitcoin Esplora server (mempool.space, blockstream.info) as getblockcount/getblockhash/getblockheader."""

    def __init__(self, base: str):
        self.base = base.rstrip("/")
        self.name = self.base

    def getblockcount(self) -> int:
        return int(_get(f"{self.base}/blocks/tip/height").strip())

    def getblockhash(self, height: int) -> str:
        h = _get(f"{self.base}/block-height/{int(height)}").decode().strip()
        if len(h) != 64:
            raise ChainError(f"{self.base}: no block at height {height}")
        return h

    def getblockheader(self, block_hash: str, verbose: bool = True):
        if not verbose:
            hx = _get(f"{self.base}/block/{block_hash}/header").decode().strip()
            if header_hash(bytes.fromhex(hx)) != block_hash:
                raise ChainError(f"{self.base}: the header it gave does not hash to {block_hash}")
            return hx
        j = json.loads(_get(f"{self.base}/block/{block_hash}"))
        return {"hash": j["id"], "height": j["height"], "time": j["timestamp"], "bits": j["bits"]}


class QwenPublic:
    """A public Qwencoin node's ord recursive endpoints as the same three calls."""

    def __init__(self, base: str):
        self.base = base.rstrip("/")
        self.name = self.base

    def getblockcount(self) -> int:
        return int(json.loads(_get(f"{self.base}/r/blockheight")))

    def getblockhash(self, height: int) -> str:
        h = json.loads(_get(f"{self.base}/r/blockhash/{int(height)}"))
        if not isinstance(h, str) or len(h) != 64:
            raise ChainError(f"{self.base}: no block at height {height}")
        return h

    def _info(self, block_hash: str) -> dict:
        return json.loads(_get(f"{self.base}/r/blockinfo/{block_hash}"))

    def _header(self, block_hash: str) -> Optional[dict]:
        """The site's own /chain/header (the node's header and period start, cheap); None where the site has no
        such route (an older site: ord's blockinfo instead). A busy node (503) is asked again, then given up on."""
        import urllib.error
        try:
            j = json.loads(_get(f"{self.base}/chain/header/{block_hash}", tries=5))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise ChainError(f"{self.base}: its node did not answer for {block_hash[:16]}.. (HTTP {e.code}); try again") from None
        except (OSError, ValueError):  # no answer at all, or not JSON: an older site
            return None
        if not isinstance(j, dict) or header_hash(bytes.fromhex(j.get("header", ""))) != block_hash:
            raise ChainError(f"{self.base}: /chain/header gave a header that does not hash to {block_hash}")
        return j

    def getblockheader(self, block_hash: str, verbose: bool = True):
        j = self._header(block_hash)
        if j is not None:
            return j["header"] if not verbose else {"hash": j["hash"], "height": j["height"], "time": int(j["time"])}
        i = self._info(block_hash)
        if not verbose:
            hdr = (struct.pack("<I", int(i["version"]) & 0xFFFFFFFF) + bytes.fromhex(i["previous_block"] or "00" * 32)[::-1]
                   + bytes.fromhex(i["merkle_root"])[::-1] + struct.pack("<III", int(i["timestamp"]), int(i["bits"]), int(i["nonce"])))
            if header_hash(hdr) != block_hash:
                raise ChainError(f"{self.base}: the block info it gave does not rebuild a header hashing to {block_hash}")
            return hdr.hex()
        return {"hash": i["hash"], "height": i["height"], "time": int(i["timestamp"]), "bits": i["bits"]}


class NodeRPC:
    """Your own node (bitcoind or qwencoind): URL http://user:pass@host:port."""

    def __init__(self, url: str):
        from urllib.parse import urlsplit
        u = urlsplit(url)
        self.url = f"{u.scheme}://{u.hostname}:{u.port}{u.path or '/'}"
        self.auth = base64.b64encode(f"{u.username}:{u.password}".encode()).decode() if u.username else None
        self.name = f"{u.hostname}:{u.port}"

    def _call(self, method: str, *params):
        hdrs = {"Content-Type": "application/json", **UA}
        if self.auth:
            hdrs["Authorization"] = "Basic " + self.auth
        body = json.dumps({"jsonrpc": "1.0", "id": "qwfork", "method": method, "params": list(params)}).encode()
        with urllib.request.urlopen(urllib.request.Request(self.url, data=body, headers=hdrs), timeout=30) as r:
            out = json.loads(r.read())
        if out.get("error"):
            raise ChainError(f"{self.name}: {out['error']}")
        return out["result"]

    def getblockcount(self):
        return int(self._call("getblockcount"))

    def getblockhash(self, height):
        return self._call("getblockhash", int(height))

    def getblockheader(self, block_hash, verbose=True):
        return self._call("getblockheader", block_hash, bool(verbose))


class Quorum:
    """Several sources of one chain. Every answer must be the same from at least `need` of them (by default all
    that answered, and at least two where two are configured); the tip is the lowest tip any of them reports,
    so a height asked for exists on all of them."""

    def __init__(self, sources: List, need: Optional[int] = None, label: str = ""):
        self.sources, self.label = list(sources), label
        self.need = need if need is not None else min(2, len(self.sources))
        self.seen: List[str] = []

    def _ask(self, what: str, fn):
        answers, errors = [], []
        for s in self.sources:
            try:
                answers.append((s.name, fn(s)))
            except Exception as e:  # noqa: BLE001  (a source that cannot answer does not vote)
                errors.append(f"{s.name}: {type(e).__name__}: {str(e)[:120]}")
        if len(answers) < self.need:
            raise ChainError(f"{self.label} {what}: {len(answers)} of {len(self.sources)} sources answered, "
                             f"need {self.need}" + (f" ({'; '.join(errors)})" if errors else ""))
        return answers

    def getblockcount(self) -> int:
        answers = self._ask("tip", lambda s: s.getblockcount())
        self.seen = [n for n, _ in answers]
        return min(v for _, v in answers)

    def _same(self, what: str, fn):
        answers = self._ask(what, fn)
        vals = {json.dumps(v, sort_keys=True) for _, v in answers}
        if len(vals) != 1:
            raise ChainError(f"{self.label} {what}: the sources disagree: " + "; ".join(f"{n}={str(v)[:24]}" for n, v in answers))
        return answers[0][1]

    def getblockhash(self, height: int) -> str:
        return self._same(f"block {height}", lambda s: s.getblockhash(height))

    def getblockheader(self, block_hash: str, verbose: bool = True):
        if verbose:
            return self._same(f"header {block_hash[:16]}..", lambda s: {"time": s.getblockheader(block_hash, True)["time"]})
        return self._same(f"header {block_hash[:16]}..", lambda s: s.getblockheader(block_hash, False))


def _list(env: str, default) -> list:
    v = os.environ.get(env)
    return [x.strip() for x in v.split(",") if x.strip()] if v else list(default)


def bitcoin() -> Quorum:
    return Quorum([Esplora(u) for u in _list("QWFORK_BTC_ESPLORA", BTC_ESPLORA)]
                  + ([NodeRPC(os.environ["QWFORK_BTC_RPC"])] if os.environ.get("QWFORK_BTC_RPC") else []), label="bitcoin")


def qwencoin() -> Quorum:
    srcs = [QwenPublic(u) for u in _list("QWFORK_QWEN_PUBLIC", QWEN_PUBLIC)]
    if os.environ.get("QWFORK_QWEN_RPC"):
        srcs.append(NodeRPC(os.environ["QWFORK_QWEN_RPC"]))
    return Quorum(srcs, label="qwencoin")
