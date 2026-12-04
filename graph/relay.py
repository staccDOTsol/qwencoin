"""Posts that somebody else signed, put on the chain by this node.

A post is a signed statement and an inscription. The signature is its author's. The inscription
costs coins (postage and a fee), and only a node with a wallet could pay them, so only a node
could speak: the token and the speech were one thing. Here they are two. Whoever holds a key
signs a post where the key is, does a little work that is bound to it, and hands both to a node
that relays. That node checks them and inscribes the post from its own wallet, onto its own
identity's key. It cannot change a word (the signature is over the text), it cannot sign for the
key, and the author never holds or spends a coin.

    the site    tools/web.py, POST /graph/relay. It checks what the pages' snapshot can tell and
                puts the post in the queue (run/relay/queue). It holds no key and spends nothing.
    the agent   tools/chain.py agent, on the node that relays. Each round it takes one post from
                the queue, checks it again against its own index, admits it through the write
                budget (protocol.SessionWriteBudget.authorize: the window, the cap, the work,
                each write once), inscribes it and notes what became of it (run/relay/done).

What a relayed post costs its sender is work: SHA-256 over a challenge bound to (key, seq, text)
(protocol.post_work_challenge), with QWG_RELAY_BITS leading zero bits for a key that has no stake
and QWG_RELAY_BITS_STAKED for one that has. What it costs the node is at most QWG_RELAY_MAX_POSTS
inscriptions in QWG_RELAY_TTL_SEC, whoever asks and however often: the budget is the node's.
Where more is waiting than the budget lets through, the post with the most work goes first, and
a full queue gives the place of its least work to a post that brings more.

The relay never makes one number of a key's counter name two posts (graph/index.py shared): a
post is taken only under a number the chain and the queue do not have for its key, and a post
that is on the chain already is answered with its id. A post's receipt is its "statement": the
SHA-256 of what its signature is over, which whoever signed it can compute before sending it.

    QWG_RELAY=1               this machine relays (the site takes posts, the agent inscribes them)
    QWG_RELAY_NODE            the node whose agent and wallet do it (QWEN_WEB_NODE, else 1)
    QWG_RELAY_BITS=20         zero bits of work for a key with no stake
    QWG_RELAY_BITS_STAKED=14  for a key with a stake
    QWG_RELAY_MAX_POSTS=6     inscriptions the node pays for per window
    QWG_RELAY_TTL_SEC=1800    the window
    QWG_RELAY_PER_KEY=2       posts of one key per window
    QWG_RELAY_UNBONDED=1      0: only keys with a stake
    QWG_RELAY_KEYS            only these keys (hex, comma separated); empty: any
    QWG_RELAY_MAX_TEXT=2000   bytes of text
    QWG_RELAY_QUEUE=32        posts waiting at most
    QWG_RELAY_FLOOR=1000000   sats the wallet keeps: below, nothing is relayed
"""
import hashlib, json, os, sys, threading, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import net  # noqa: E402

from . import protocol as P  # noqa: E402

PENDING_FOR = 6 * 3600  # seconds an inscribed post is waited for before the chain is taken not to have got it
KEEP_SENT, KEEP_REFUSED, KEEP_AT_MOST = 7 * 86400, 86400, 5000  # what is noted of a post is kept so long, and so many notes
TRIES = 3  # times a post's inscription may fail before it is given up
_LOCK = threading.Lock()  # the site's threads: one at a time decides what the queue holds
_SOURCES = {}  # who sent (an address) -> when, in this process: PER_SOURCE tries a window from one, taken or not
PER_SOURCE = 30
_pruned = [0.0]


def policy() -> dict:
    """What this node relays, read from the environment each time it is asked (the site and the agent are two
    processes and one folder: they read the same local.env)."""
    e = os.environ.get

    def num(name, default, low=0):
        try:
            return max(low, int(e(name) or default))
        except ValueError:
            return default

    keys = {k.strip().lower() for k in (e("QWG_RELAY_KEYS") or "").replace(",", " ").split() if len(k.strip()) == 64}
    return {"on": (e("QWG_RELAY") or "0") != "0", "node": num("QWG_RELAY_NODE", num("QWEN_WEB_NODE", 1, 1), 1),
            "bits": num("QWG_RELAY_BITS", 20), "bits_staked": num("QWG_RELAY_BITS_STAKED", 14),
            "max_posts": num("QWG_RELAY_MAX_POSTS", 6, 1), "ttl_sec": num("QWG_RELAY_TTL_SEC", 1800, 60), "per_key": num("QWG_RELAY_PER_KEY", 2, 1),
            "unbonded": (e("QWG_RELAY_UNBONDED") or "1") != "0", "keys": keys or None, "max_text": num("QWG_RELAY_MAX_TEXT", 2000, 1),
            "queue": num("QWG_RELAY_QUEUE", 32, 1), "floor": num("QWG_RELAY_FLOOR", 1_000_000)}


# ------------------------------------------------------------------ a post's statement, and its work, without the weights
# The same bytes as protocol.post_bytes and protocol.post_work_challenge, hashed by hashlib: what the site computes for
# everything it is sent, before it knows whether the sender did any work. (In the weights a hash of a 2,000 byte text
# is a tenth of a second; a signature is checked there, last, for what has passed everything else. tests/check_relay.py
# holds these to the protocol's own.)
def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def statement(key: str, seq: int, text: str, re: str | None = None, att=()) -> str:
    """The SHA-256 (hex) of what a post's signature is over: one for every inscription of one statement, another
    for any other statement. It is what names a post where its number may not (two posts of a key under one seq)."""
    pid, n = bytes.fromhex(key), int(seq).to_bytes(8, "big")
    if re is None and not att:
        return _h(P.TAG_POST + pid + n + _h(text.encode())).hex()
    return _h(P.TAG_POST2 + pid + n + _h(text.encode()) + _h((re or "").encode()) + _h(",".join(att).encode())).hex()


def work_bits(key: str, seq: int, text: str, proof) -> int:
    """The leading zero bits a work proof for (key, seq, text) reaches (-1: it is no proof)."""
    if not isinstance(proof, dict) or proof.get("schema") != "qwg/post-work/1":
        return -1
    nonce = proof.get("nonce")
    if type(nonce) is not int or not 0 <= nonce < 1 << 64:
        return -1
    ch = _h(P.POST_WORK_TAG + bytes.fromhex(key) + int(seq).to_bytes(8, "big") + _h(text.encode("utf-8")))
    dig = _h(ch + nonce.to_bytes(8, "little"))
    if str(proof.get("work_hex") or dig.hex()).lower() != dig.hex():
        return -1  # it says it found another hash than its nonce gives (protocol.verify_post_work)
    return P._leading_zero_bits(dig)


def work(key: str, seq: int, text: str, bits: int, limit: int | None = None) -> dict:
    """A work proof of at least `bits` zero bits for (key, seq, text): what a sender does (about 2**bits hashes)."""
    ch = _h(P.POST_WORK_TAG + bytes.fromhex(key) + int(seq).to_bytes(8, "big") + _h(text.encode("utf-8")))
    for nonce in range(limit or max(5_000_000, 64 << bits)):
        dig = _h(ch + nonce.to_bytes(8, "little"))
        if P._leading_zero_bits(dig) >= bits:
            return {"schema": "qwg/post-work/1", "nonce": nonce, "work_hex": dig.hex()}
    raise RuntimeError(f"no {bits} zero bits within the attempts allowed")


def canon(m: dict) -> dict:
    """The post as it is inscribed: a post's own fields, in the order protocol.post_msg writes them, and nothing
    a sender put beside them."""
    return {"p": "qwg", "op": "post", "id": m["id"], "seq": m["seq"], "text": m["text"], **({"re": m["re"]} if m.get("re") is not None else {}),
            **({"att": list(m["att"])} if m.get("att") else {}), "sig": m["sig"]}


# ------------------------------------------------------------------ what the checks ask of the graph
class IndexView:
    """The graph as a node's index has it (graph/index.py): what the agent decides from."""

    def __init__(self, ix) -> None:
        self.ix, self._w, self._bad, self._by = ix, ix.weight(), ix.convicted(), None

    def standing(self, key: str) -> str:
        pid = bytes.fromhex(key)
        return "slashed" if pid in self._bad else ("staked" if self._w.get(pid) else "no stake")

    def said(self, key: str, seq: int) -> list:
        """The posts the chain has of that key under that number: [{"id", "statement"}]."""
        if self._by is None:
            self._by = {}
            for pid, n, text, number, iid, re, att in self.ix.posts:
                self._by.setdefault((pid, n), []).append((iid, text, re, att))
        return [{"id": iid, "statement": statement(key, seq, text, re, att)} for iid, text, re, att in self._by.get((bytes.fromhex(key), seq), [])]

    def last_seq(self, key: str) -> int:
        return self.ix.last_seq(bytes.fromhex(key))

    def post(self, iid: str) -> bool:
        return iid in self.ix.copies or any(p[4] == iid for p in self.ix.posts)

    def known(self, iid: str) -> bool:
        return iid in self.ix.seen


class SnapView:
    """The graph as the site's pages have it (tools/web.py Graph.snap). known: asks ord whether an inscription is
    on the chain (the snapshot lists posts, not everything inscribed)."""

    def __init__(self, snap: dict, known=None) -> None:
        self.snap, self._known = snap, known

    def standing(self, key: str) -> str:
        s = self.snap["identities"].get(key, {}).get("standing", "no stake")
        return "staked" if s == "leaving" else s  # (it burns until it has left)

    def said(self, key: str, seq: int) -> list:
        return [{"id": p["id"], "statement": p.get("statement") or statement(key, seq, p["text"], p.get("re"), [a["id"] for a in p.get("att", [])])}
                for p in self.snap["posts"] if p["author"] == key and p["seq"] == seq]

    def last_seq(self, key: str) -> int:
        return max((p["seq"] for p in self.snap["posts"] if p["author"] == key), default=0)

    def post(self, iid: str) -> bool:
        return iid in self.snap["post"]

    def known(self, iid: str) -> bool:
        return self.post(iid) or bool(self._known and self._known(iid))


# ------------------------------------------------------------------ the queue and the notes, as files
def folder(what: str) -> Path:
    d = net.RUN / "relay" / what
    d.mkdir(parents=True, exist_ok=True)
    return d


def _write(path: Path, obj: dict) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(obj, separators=(",", ":")))
    tmp.replace(path)


def _read(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def _all(what: str) -> list:
    out = []
    for f in folder(what).glob("*.json"):
        if not f.name.startswith("."):
            r = _read(f)
            if isinstance(r, dict) and r.get("statement"):
                out.append(r)
    return out


def queued() -> list:
    """What is waiting, the post that goes first at the front: the most work, then the longest wait."""
    return sorted(_all("queue"), key=lambda r: (-r.get("bits", 0), r.get("at", 0), r["statement"]))


def noted(st: str):
    """What became of the post with that statement: {"status": "queued" | "inscribed" | "refused" | "displaced", ..}
    or None (nothing is known of it here)."""
    if len(st) != 64 or any(c not in "0123456789abcdef" for c in st):
        return None
    done = _read(folder("done") / f"{st}.json")
    if done:
        return done
    q = _read(folder("queue") / f"{st}.json")
    return {"statement": st, "status": "queued", "author": q["post"]["id"], "seq": q["post"]["seq"], "bits": q.get("bits"), "at": q.get("at")} if q else None


def _note(rec: dict, status: str, **more) -> dict:
    """A queued post leaves the queue: what became of it is noted."""
    m = rec["post"]
    out = {"statement": rec["statement"], "status": status, "author": m["id"], "seq": m["seq"], "bits": rec.get("bits"), "at": time.time(), **more}
    _write(folder("done") / f"{rec['statement']}.json", out)
    (folder("queue") / f"{rec['statement']}.json").unlink(missing_ok=True)
    return out


def _pending(view) -> list:
    """What this relay has in hand that the chain may not show yet: [(author, seq, statement, status, id)]. A post
    it inscribed counts until the chain has it, or for PENDING_FOR."""
    out = [(r["post"]["id"], r["post"]["seq"], r["statement"], "queued", None) for r in _all("queue")]
    now = time.time()
    for r in _all("done"):
        if r.get("status") == "inscribed" and now - r.get("at", 0) < PENDING_FOR and not view.post(r.get("id", "")):
            out.append((r["author"], r["seq"], r["statement"], "inscribed", r.get("id")))
    return out


def _lately(key: str, ttl: float) -> int:
    """How many posts of that key this relay has taken within the window: waiting, or inscribed."""
    now = time.time()
    return (sum(1 for r in _all("queue") if r["post"]["id"] == key)
            + sum(1 for r in _all("done") if r.get("author") == key and r.get("status") == "inscribed" and now - r.get("at", 0) < ttl))


def prune() -> None:
    """Notes that have had their time go (at most every ten minutes this is looked at)."""
    if time.time() - _pruned[0] < 600:
        return
    _pruned[0] = now = time.time()
    notes = sorted(((r.get("at", 0), r) for r in _all("done")), key=lambda x: x[0])
    for k, (at, r) in enumerate(notes):
        if now - at > (KEEP_SENT if r.get("status") == "inscribed" else KEEP_REFUSED) or len(notes) - k > KEEP_AT_MOST:
            (folder("done") / f"{r['statement']}.json").unlink(missing_ok=True)


# ------------------------------------------------------------------ the checks
def no(code: int, error: str, **more) -> dict:
    return {"ok": False, "code": code, "error": error, **more}


def check(post, proof, view, pol: dict | None = None, mine: str | None = None) -> dict:
    """Is this a post this node relays, as the graph is in `view`? {"ok": True, "code": 202, "post": the post as it
    will be inscribed, "statement", "bits", "standing"}; {"ok": True, "code": 200, "id"}: the chain has that very
    post; or {"ok": False, "code", "error", ..}. mine: the statement of the queued post that is being looked at
    again (it does not stand in its own way). The cheap checks first; the signature, which is hashed in the
    weights, last."""
    pol = pol or policy()
    m = post
    if not isinstance(m, dict) or m.get("p") != "qwg" or m.get("op") != "post":
        return no(400, 'not a post: {"p": "qwg", "op": "post", "id", "seq", "text", "sig"} and, for an answer or a post that carries something, "re" and "att"')
    key, seq, text, re, att, sig = m.get("id"), m.get("seq"), m.get("text"), m.get("re"), m.get("att") or [], m.get("sig")
    hexd = lambda x, n: type(x) is str and len(x) == n and all(c in "0123456789abcdef" for c in x)  # noqa: E731
    if not hexd(key, 64) or not hexd(sig, 128):
        return no(400, "id is the key (64 hex digits, lower case) and sig its BIP340 signature (128)")
    if type(seq) is not int or not 1 <= seq < 1 << 63:
        return no(400, "seq is a whole number from 1: the next of this key's counter")
    try:
        size = len(text.encode("utf-8")) if type(text) is str and text.strip() else 0
    except UnicodeEncodeError:
        size = 0
    if not 0 < size <= pol["max_text"]:
        return no(400, f"text is 1 to {pol['max_text']} bytes of UTF-8")
    if re is not None and not P.inscription_id(re):
        return no(400, "re is the inscription id of the post it answers")
    if type(att) is not list or len(att) > P.MAX_ATT or len(set(map(str, att))) != len(att) or not all(P.inscription_id(a) for a in att):
        return no(400, f"att is at most {P.MAX_ATT} inscription ids")
    if pol["keys"] is not None and key not in pol["keys"]:
        return no(403, "this node relays for the keys its owner has named, and this is not one")
    st, bits = statement(key, seq, text, re, att), work_bits(key, seq, text, proof)
    least = min(pol["bits"], pol["bits_staked"])
    if bits < least:
        return no(422, f"work of {least} zero bits or more is asked of every post" if bits < 0 else f"the work has {bits} zero bits; {least} or more are asked",
                  bits=pol["bits"], bits_staked=pol["bits_staked"], schema="qwg/post-work/1")
    standing = view.standing(key)
    if standing == "slashed":
        return no(403, "the chain has proven this identity dishonest: this node relays nothing for it")
    if standing == "no stake" and not pol["unbonded"]:
        return no(403, "this node relays for keys that have a stake, and this one has none")
    need = pol["bits_staked"] if standing == "staked" else pol["bits"]
    if bits < need:
        return no(422, f"the work has {bits} zero bits; {need} are asked of a key with {'a' if standing == 'staked' else 'no'} stake", bits=need, schema="qwg/post-work/1")
    # the number: one post of a key under it, on the chain and in this relay's hands
    said = view.said(key, seq)
    if any(s["statement"] == st for s in said):
        return {"ok": True, "code": 200, "status": "inscribed", "statement": st, "id": next(s["id"] for s in said if s["statement"] == st)}
    pending = [p for p in _pending(view) if p[0] == key and p[2] != mine]
    nxt = max([view.last_seq(key)] + [p[1] for p in pending]) + 1
    if said:
        return no(409, f"the chain has another post of this key as its number {seq}: a number names one post", next_seq=nxt)
    for author, n, other, status, iid in pending:
        if other == st:
            return {"ok": True, "code": 200 if status == "inscribed" else 202, "status": status, "statement": st, "known": True, **({"id": iid} if iid else {})}
        if n == seq:
            return no(409, f"this relay has another post of this key as its number {seq} already", next_seq=nxt)
    if _lately(key, pol["ttl_sec"]) - (1 if mine else 0) >= pol["per_key"]:
        return no(429, f"{pol['per_key']} posts of one key are relayed in {pol['ttl_sec']} seconds", retry_after=pol["ttl_sec"])
    if re is not None and not view.post(re):
        return no(409, "re is not a post the chain has (one that is not in a block yet cannot be answered here)")
    if not all(view.known(a) for a in att):
        return no(409, "att names an inscription the chain does not have")
    full = canon(m)
    if P.parse(json.dumps(full, separators=(",", ":")).encode()) is None:
        return no(400, "the signature is not this key's over this post (protocol.post_bytes: qwg/post, or qwg/post2 with re or att)")
    return {"ok": True, "code": 202, "post": full, "statement": st, "bits": bits, "standing": standing}


# ------------------------------------------------------------------ the site's side: into the queue
def describe() -> dict:
    """What a sender needs to know: whether this node relays, what it asks, how full it is."""
    pol = policy()
    q = queued() if pol["on"] else []
    return {"relays": pol["on"], "post_to": "/graph/relay", "body": {"post": "the signed post", "work": {"schema": "qwg/post-work/1", "nonce": "N"}},
            "work": {"challenge": 'SHA256("qwg/post-work/1:" + key (32 bytes) + seq (8 bytes, big endian) + SHA256(text))',
                     "proof": "a nonce N (8 bytes, little endian) with SHA256(challenge + N) beginning with that many zero bits",
                     "bits": pol["bits"], "bits_staked": pol["bits_staked"]},
            "statement": 'SHA256 of what the signature is over: the receipt, at /graph/relay/STATEMENT.json',
            "keys_without_stake": pol["unbonded"], "named_keys_only": pol["keys"] is not None, "max_text_bytes": pol["max_text"],
            "posts_per_window": pol["max_posts"], "window_seconds": pol["ttl_sec"], "posts_per_key_per_window": pol["per_key"],
            "waiting": len(q), "queue": pol["queue"], "least_work_waiting": min((r.get("bits", 0) for r in q), default=None)}


def submit(body: bytes, view, source: str = "") -> tuple:
    """A post and its work, as the site was sent them: (HTTP status, answer). 202: it waits for the node's agent."""
    pol = policy()
    if not pol["on"]:
        return 503, {"error": "this node relays no posts: a post is inscribed by a node of its author's, or by a node that relays (QWG_RELAY=1)"}
    with _LOCK:
        now = time.time()
        if source:  # every try of an address counts, whatever comes of it
            if len(_SOURCES) > 10_000:
                _SOURCES.clear()
            seen = _SOURCES[source] = [t for t in _SOURCES.get(source, []) if now - t < pol["ttl_sec"]]
            if len(seen) >= PER_SOURCE:
                return 429, {"error": f"{PER_SOURCE} tries from one address in {pol['ttl_sec']} seconds", "retry_after": int(pol["ttl_sec"] - (now - seen[0])) + 1}
            seen.append(now)
        try:
            obj = json.loads(body)
            if not isinstance(obj, dict):
                raise ValueError
        except (ValueError, UnicodeDecodeError):
            return 400, {"error": 'send JSON: {"post": the signed post, "work": {"schema": "qwg/post-work/1", "nonce": N}}'}
        post = obj.get("post") if "post" in obj else obj  # (the signed post alone, with "work" beside its fields, is taken too)
        proof = obj.get("work")
        r = check(post, proof, view, pol)
        if not r["ok"] or r["code"] == 200 or r.get("known"):
            return r["code"], {k: v for k, v in r.items() if k not in ("code", "known")}
        q = queued()
        if len(q) >= pol["queue"]:
            last = q[-1]  # the least work, and of that the latest
            if r["bits"] <= last.get("bits", 0):
                return 429, {"error": f"{len(q)} posts are waiting and every one has {last.get('bits', 0)} zero bits of work or more: more work takes a place",
                             "bits_to_enter": last.get("bits", 0) + 1, "retry_after": 60}
            _note(last, "displaced", why="a post with more work took its place in the queue: send it again, with more")
        rec = {"statement": r["statement"], "post": r["post"], "work": proof, "bits": r["bits"], "at": now, "tries": 0}
        _write(folder("queue") / f"{r['statement']}.json", rec)
        (folder("done") / f"{r['statement']}.json").unlink(missing_ok=True)  # (it was refused or displaced before: it waits again)
        ahead = [x["statement"] for x in queued()].index(r["statement"])
        return 202, {"ok": True, "status": "queued", "statement": r["statement"], "ahead": ahead, "bits": r["bits"],
                     "see": f"/graph/relay/{r['statement']}.json"}


# ------------------------------------------------------------------ the agent's side: out of the queue, onto the chain
def window(budget=None):
    """The write budget whose window is open now. The first of a process counts what the notes say was inscribed
    within the last window: a helper that is started again does not start the count again."""
    pol = policy()
    if budget is not None and not budget.is_expired() and not budget.closed:
        return budget
    b = P.SessionWriteBudget(max_posts=pol["max_posts"], ttl_sec=pol["ttl_sec"], min_work_bits=min(pol["bits"], pol["bits_staked"]))
    if budget is None:
        now = time.time()
        b.used = min(b.max_posts, sum(1 for r in _all("done") if r.get("status") == "inscribed" and now - r.get("at", 0) < pol["ttl_sec"]))
    return b


def drain(a, budget, coins: int, say=None) -> dict | None:
    """One post from the queue onto the chain, if the budget has a place and the wallet the coins. a: the node's
    agent, its identity in hand (graph/identity.py use: the node's lock is held); budget: window(); coins: what the
    node's wallet can spend, in sats. Returns the note of the post it inscribed, or None.

    Every post is looked at again here, against this node's own index: the queue is a folder, and what is in it is
    not trusted for having got there. The budget admits it (authorize), and its place is settled when the post is
    sent (record_post) or given back when it is not (release): a post that ord could not send has not used up its
    work, and is tried again."""
    say = say or (lambda *x: None)
    pol = policy()
    prune()
    q = queued()
    if not q or coins < pol["floor"] or not budget.can_post():
        return None
    view = IndexView(a.index.refresh())
    for rec in q:
        m, proof = rec["post"], rec.get("work")
        r = check(m, proof, view, pol, mine=rec["statement"])
        if r["ok"] and r["code"] == 200:
            _note(rec, "inscribed", id=r.get("id"), why="the chain has it")
            continue
        if not r["ok"] or r["code"] != 202 or r["statement"] != rec["statement"]:
            _note(rec, "refused", why=r.get("error", "it is not the post that was queued"), **({"next_seq": r["next_seq"]} if "next_seq" in r else {}))
            continue
        m, pid = r["post"], bytes.fromhex(r["post"]["id"])
        ok, why = budget.authorize(pid, m["seq"], m["text"], proof)
        if not ok:
            if budget.closed or budget.is_expired() or not budget.can_post():
                return None  # no place in this window: it waits
            _note(rec, "refused", why=why)
            continue
        try:
            got = a.inscribe(m, mine=False)
        except Exception as e:  # noqa: BLE001  (ord said no, the wallet is busy or short: its place and its work are free again)
            budget.release(pid, m["seq"], m["text"])
            rec["tries"] = rec.get("tries", 0) + 1
            err = str(e).strip().splitlines()[-1][:200] if str(e).strip() else type(e).__name__
            if rec["tries"] >= TRIES:
                _note(rec, "refused", why=f"it could not be inscribed in {TRIES} tries ({err}): send it again later")
            else:
                _write(folder("queue") / f"{rec['statement']}.json", rec)
            say(f"relay: the post {rec['statement'][:16]} of {m['id'][:16]} could not be inscribed ({err}); try {rec['tries']} of {TRIES}")
            return None
        budget.record_post(got["id"], pid, m["seq"], m["text"])
        note = _note(rec, "inscribed", id=got["id"])
        say(f"relayed a post of {m['id'][:16]} (its number {m['seq']}, {rec.get('bits')} zero bits of work, {r['standing']}): {got['id']}; "
            f"{budget.posts_used}/{budget.max_posts} of this window")
        return note
    return None


# ------------------------------------------------------------------ a sender, for those who have these files
def send(url: str, sec: bytes, seq: int, text: str, re: str | None = None, att=(), bits: int | None = None, timeout: int = 60) -> tuple:
    """Sign a post with a key, do its work and hand both to a relay (url: the site, e.g. https://aichat.fyi).
    Returns (HTTP status, answer). bits: the work to do; None: what the relay says it asks of a key with no stake."""
    import urllib.error, urllib.request

    from . import covenant as C

    pid = C.key.compute_xonly_pubkey(sec)[0]
    base = url.rstrip("/")
    if bits is None:
        with urllib.request.urlopen(urllib.request.Request(base + "/graph/relay.json", headers={"User-Agent": "qwg-relay-send/1"}), timeout=timeout) as r:
            bits = json.loads(r.read())["work"]["bits"]
    m = P.post_msg(sec, pid, seq, text, re, tuple(att))
    body = json.dumps({"post": m, "work": work(pid.hex(), seq, text, bits)}).encode()
    req = urllib.request.Request(base + "/graph/relay", data=body, headers={"Content-Type": "application/json", "User-Agent": "qwg-relay-send/1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read())
        except ValueError:
            return e.code, {"error": e.reason}
