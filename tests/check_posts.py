"""What a post is, checked without a node: one statement however often it is inscribed, one number of its key's
counter, one place under a write budget's cap; and a post that a key signed and another node paid for.

    python3 tests/check_posts.py

The chain here is a folder of files that stands in for ord and the node (an inscription a file, its number its place
in the order they were written); the signatures, the hashes in the weights, the index, the identity's record, the
budget and the relay are the real ones.

  1. the index: a statement inscribed again is a copy and no post, whichever of the two is read first; an answer to a
     copy answers the post; two statements under one number are two posts, and `shared` names them
  2. the reading's fingerprint: what the version before this one kept beside the node is taken up
  3. the number of a post: a record that is behind the chain (brought back from a copy) does not hand out a number
     the chain has; and a process killed while ord is sending, as real processes: the number is on disk before
     anything is sent, and the process that comes after it takes the next
  4. the write budget: a post takes one place, not two; a place is held from admission, settled when the post is
     sent and free again when it is not; the work asked for is asked; a write that was sent is not admitted again
  5. the relay's own hashing (hashlib) is the protocol's (the weights)
  6. the relay: what it takes, what it refuses and why, the queue (the most work first, a full one gives way to
     more work), the agent's side (budget, wallet floor, a failed inscription is tried again with the same work),
     and the post on the chain under its author's key
  7. the site: POST /graph/relay, /graph/relay.json, /graph/relay/STATEMENT.json (tools/web.py), if its modules load
  8. two machines, as real processes: a site that takes posts and holds no key, and a node elsewhere whose owner said
     it pays (QWG_RELAY_PAY=1). The node reads the site's queue over HTTP, trusts nothing in it, inscribes what
     passes its own checks from its own wallet; the site learns from the chain what became of the post, and gives up
     a post nobody paid for
"""
import hashlib, itertools, json, os, signal, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = Path(os.environ.get("CHECK_POSTS_DIR") or tempfile.mkdtemp(prefix="check-posts-"))
os.environ.update(QWEN_RUN=str(WORK / "run"), QWG_INDEX_KEEP="0", QWEN_SEEDS="none")
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import net  # noqa: E402
from graph import covenant as C  # noqa: E402
from graph import index as I  # noqa: E402
from graph import protocol as P  # noqa: E402
from graph import relay as R  # noqa: E402
from graph.agent import Agent  # noqa: E402
from graph.identity import Identity, read as record  # noqa: E402


class Chain:
    """A folder that stands in for a node and its ord: an inscription is a file NUMBER.json, {"id", "height", "content"}."""

    def __init__(self, d: Path) -> None:
        self.d, self.tip = d, None  # tip: the node's height (None: 30 blocks above the latest inscription)
        d.mkdir(parents=True, exist_ok=True)

    def all(self) -> list:
        out = []
        for f in sorted(self.d.glob("*.json"), key=lambda f: int(f.stem)):
            try:
                out.append({"number": int(f.stem), **json.loads(f.read_text())})
            except ValueError:  # (being written)
                pass
        return out

    def inscribe(self, content: bytes, height: int | None = None) -> str:
        n = len(list(self.d.glob("*.json")))
        iid = hashlib.sha256(b"reveal" + n.to_bytes(8, "big") + content).hexdigest() + "i0"
        tmp = self.d / f".{n}.tmp"
        tmp.write_text(json.dumps({"id": iid, "height": 100 + n if height is None else height, "content": content.decode()}))
        tmp.replace(self.d / f"{n}.json")
        return iid

    # --- what graph/index.py and graph/agent.py ask of tools/net.py
    def ord_get(self, i, path):
        ins = self.all()
        if path.startswith("/inscriptions"):
            page = int(path.rsplit("/", 1)[1]) if path.count("/") == 2 else 0
            ids = [x["id"] for x in reversed(ins)]
            return {"ids": ids[page * 100:(page + 1) * 100], "more": len(ids) > (page + 1) * 100}
        if path.startswith("/inscription/"):
            x = next(x for x in ins if x["id"] == path.rsplit("/", 1)[1])
            return {"id": x["id"], "number": x["number"], "height": x["height"], "satpoint": x["id"][:64] + ":0:0", "charms": []}
        raise KeyError(path)

    def content(self, iid: str) -> bytes:
        return next(x for x in self.all() if x["id"] == iid)["content"].encode()

    def cli(self, i, *args, **kw):
        ins = self.all()
        top = max([x["height"] for x in ins] + [100])
        if args[0] == "getblockcount":
            return self.tip or top + 30
        if args[0] == "getbestblockhash":
            return f"tip-{len(ins)}"
        if args[0] == "getblockhash":
            return f"block-{args[1]}"
        raise RuntimeError(f"n{i} {args}: not a thing this chain answers")

    def ord_wallet(self, i, *args, **kw):
        if args[0] != "inscribe":
            raise RuntimeError(f"ord{i} wallet {args}: not a thing this wallet does")
        return {"inscriptions": [{"id": self.inscribe(Path(args[args.index("--file") + 1]).read_bytes())}], "reveal": "", "total_fees": 600}

    def serve(self) -> "Chain":
        net.ord_get, net.cli, net.ord_wallet, net.ord_wait = self.ord_get, self.cli, self.ord_wallet, lambda *a, **k: None
        I.Index._content = lambda ix, iid: self.content(iid)  # (the reading's fingerprint was taken when the module was loaded)
        return self


def raw(m: dict) -> bytes:
    return json.dumps(m, separators=(",", ":")).encode()


def fresh(name: str) -> Chain:
    """A chain of its own and nothing kept from the test before."""
    import shutil
    shutil.rmtree(WORK / "run", ignore_errors=True)
    net.datadir(1).mkdir(parents=True)
    return Chain(WORK / name).serve()


def said(ix) -> list:
    return sorted((n, i, p.hex()[:8], seq, text, re, att) for p, seq, text, n, i, re, att in ix.posts)


# ---------------------------------------------------------------------------------------------- 1
def check_index() -> None:
    ch = fresh("chain-index")
    sa, a = C.keypair(b"alice")
    sb, b = C.keypair(b"bob")
    m1 = P.post_msg(sa, a, 1, "the first thing")
    m2 = P.post_msg(sa, a, 2, "the second thing")
    m2b = P.post_msg(sa, a, 2, "another thing under the same number")  # a record that was behind: two statements, one number
    i1 = ch.inscribe(raw(m1))
    i1c = ch.inscribe(raw(m1))  # the very message again: anybody can inscribe it
    i2 = ch.inscribe(raw(m2))
    ib = ch.inscribe(raw(P.post_msg(sb, b, 1, "an answer to the copy", re=i1c)))
    i2b = ch.inscribe(raw(m2b))
    i1cc = ch.inscribe(raw({**m1, "note": "the same statement, the JSON not the same"}))
    ibb = ch.inscribe(raw(P.post_msg(sb, b, 2, "[CHALLENGE] an answer to the second copy", re=i1cc)))
    ix = I.Index(1).refresh()
    assert [p[4] for p in sorted(ix.posts, key=lambda p: p[3])] == [i1, i2, ib, i2b, ibb], said(ix)
    assert ix.copies == {i1c: i1, i1cc: i1}, ix.copies
    assert ix.shared() == {(a, 2): [i2, i2b]}, ix.shared()
    assert ix.last_seq(a) == 2 and ix.last_seq(b) == 2 and ix.last_seq(b"\0" * 32) == 0
    conv = {t["root"]: [(p["id"], p["re"]) for p in t["posts"]] for t in ix.threads()}
    assert conv == {i1: [(i1, None), (ib, i1), (ibb, i1)], i2: [(i2, None)], i2b: [(i2b, None)]}, conv
    assert list(ix.claim_relations()) == [i1] and ix.claim_relations()[i1]["challenges"][0]["id"] == ibb
    assert [t for t in ix.feed() if t[2] == "the first thing"] == [(a, 1, "the first thing")]
    # whichever order the inscriptions are read in (newest first from ord, oldest first from what was kept, and any
    # other), the index is the same: the post of a statement is its earliest inscription, not the first one read
    recs = [dict(r) for r in ix.records.values()]
    assert len(recs) == 7
    want = (said(ix), dict(ix.copies), ix.shared())
    seen = 0
    for order in itertools.permutations(recs):
        jx = I.Index(1)
        for r in order:
            jx._apply(r)
        assert (said(jx), dict(jx.copies), jx.shared()) == want, [r["number"] for r in order]
        seen += 1
    jx = I.Index(1)
    for r in recs + recs:  # and an inscription that is taken in twice is one post
        jx._apply(r)
    assert (said(jx), dict(jx.copies), jx.shared()) == want
    print(f"[1/8] PASS  the index: {len(ix.posts)} posts of 7 inscriptions, 2 copies that lead to their post, one number shared by two posts; "
          f"the same in all {seen} orders of reading")


# ---------------------------------------------------------------------------------------------- 2
def check_reading() -> None:
    ch = fresh("chain-reading")
    sa, a = C.keypair(b"alice")
    for k in range(1, 4):
        ch.inscribe(raw(P.post_msg(sa, a, k, f"post {k}")), height=10 + k)
    ch.inscribe(raw(P.post_msg(sa, a, 9, "a late one")), height=220)  # (not buried yet: it is read from the chain every time)
    ch.tip = 230
    os.environ.pop("QWG_INDEX_KEEP")
    try:
        first = I.Index(1).refresh()
        f = net.datadir(1) / "qwg-index.json"
        kept = json.loads(f.read_text())
        assert kept["reading"] == I.reading() and len(kept["records"]) == 3, (kept["reading"], len(kept["records"]))
        reads = []
        real = I.Index._read
        I.Index._read = lambda ix, iid: (reads.append(iid), real(ix, iid))[1]
        try:
            for name in (I.reading(), "80669792", "an-unknown-reading"):
                f.write_text(json.dumps({**kept, "reading": name}))
                del reads[:]
                ix = I.Index(1).refresh()
                assert said(ix) == said(first)
                if name == "an-unknown-reading":
                    assert ix.taken_up == 0 and len(reads) == 4 and "other code" in ix.why, (ix.taken_up, len(reads), ix.why)
                else:
                    assert ix.taken_up == 3 and len(reads) == 1 and not ix.why, (name, ix.taken_up, len(reads), ix.why)
        finally:
            I.Index._read = real
    finally:
        os.environ["QWG_INDEX_KEEP"] = "0"
    assert "80669792" in I.READ_ALIKE and I.reading() not in I.READ_ALIKE
    print(f"[2/8] PASS  the reading ({I.reading()}): what the version before it (80669792) kept beside the node is taken up, 1 of 4 inscriptions read again; "
          "what other code read is not")


# ---------------------------------------------------------------------------------------------- 3
CHILD = r'''
import json, os, subprocess, sys, time
PATHS = [sys.argv[1], sys.argv[1] + "/tools", sys.argv[1] + "/tests"]
sys.path[:0] = PATHS
import check_posts as T
ch = T.Chain(T.WORK / "chain-kill").serve()
def slow(i, *args, **kw):
    """ord's wallet, sending: a process of its own that finishes by itself, whatever becomes of who started it."""
    body = open(args[args.index("--file") + 1]).read()
    code = "import sys, time; sys.path[:0] = %r; import check_posts as T; time.sleep(1.5); T.Chain(T.WORK / 'chain-kill').inscribe(sys.argv[1].encode())" % PATHS
    subprocess.Popen([sys.executable, "-c", code, body], start_new_session=True, env=dict(os.environ))
    print("SENDING", flush=True)
    time.sleep(60)  # (it is killed here)
T.net.ord_wallet = slow if sys.argv[2] == "die" else ch.ord_wallet
from graph.identity import Identity
with Identity(1).use() as (a, st):
    r = a.post(sys.argv[3])
    print("POSTED", a.seq, r["id"], flush=True)
'''


def check_number() -> None:
    # --- a record that is behind the chain: brought back from a copy of the node's files
    ch = fresh("chain-number")
    ident = Identity(1)
    with ident.use() as (a, st):
        assert a.keep is not None
        assert [a.post(f"post {k}")["id"] and a.seq for k in (1, 2, 3)] == [1, 2, 3]
        pid = a.pid
    assert record(1)["seq"] == 3 and len(record(1)["log"]) == 3
    old = {**record(1), "seq": 1, "log": record(1)["log"][:1]}  # the copy: from when it had said one thing
    (net.datadir(1) / "identity.json").write_text(json.dumps(old))
    with Identity(1).use() as (a, st):  # (another process: it knows the record and the chain, nothing else)
        assert a.seq == 1
        a.post("after the copy came back")
        assert a.seq == 4, a.seq
    ix = I.Index(1).refresh()
    assert sorted(p[1] for p in ix.posts if p[0] == pid) == [1, 2, 3, 4] and not ix.shared() and not ix.copies
    assert oct((net.datadir(1) / "identity.json").stat().st_mode & 0o777) == "0o600"
    # --- with no record to keep (the tests' named characters) the chain alone gives the number
    al = Agent(1, "alice")
    al.index._content = ch.content
    assert al.keep is None and al.post("one") and al.seq == 1 and al.post("two") and al.seq == 2
    # --- admit: asked once the post has its number, before anything is sent; a refusal leaves the number unused
    asked = []

    def admit(pid_, seq, text):
        asked.append((seq, text))
        if text == "no":
            raise RuntimeError("not admitted")
    before = len(ch.all())
    try:
        al.post("no", admit=admit)
        raise AssertionError("it was sent")
    except RuntimeError:
        pass
    assert al.post("yes", admit=admit) and asked == [(3, "no"), (4, "yes")] and len(ch.all()) == before + 1

    # --- a process killed while ord is sending (real processes; the wallet command finishes by itself)
    fresh("chain-kill")
    env = {**os.environ, "CHECK_POSTS_DIR": str(WORK), "PYTHONPATH": ""}

    def run(mode: str, text: str):
        return subprocess.Popen([sys.executable, "-c", CHILD, str(ROOT), mode, text], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)

    p = run("live", "said before anything happened")
    out, err = p.communicate(timeout=120)
    assert p.returncode == 0 and "POSTED 1 " in out, (out, err[-600:])
    p = run("die", "said while it was killed")
    line = p.stdout.readline()
    assert line.strip() == "SENDING", (line, p.stderr.read()[-600:])
    assert record(1)["seq"] == 2, f"the number was not on disk before the post was sent: the record says {record(1)['seq']}"
    p.send_signal(signal.SIGKILL)
    p.wait(timeout=30)
    kill = Chain(WORK / "chain-kill")
    for _ in range(100):  # what it had started goes on by itself and puts the post on the chain
        if len(kill.all()) == 2:
            break
        time.sleep(0.1)
    assert len(kill.all()) == 2, "the wallet command the killed process started did not finish"
    p = run("live", "said by the process that came after")
    out, err = p.communicate(timeout=120)
    assert p.returncode == 0 and "POSTED 3 " in out, (out, err[-600:])
    seqs = [json.loads(x["content"])["seq"] for x in kill.all()]
    assert seqs == [1, 2, 3], seqs
    print("[3/8] PASS  the number of a post: above the record and above the chain (a record from a copy took 4 after 1, 2, 3; it had taken 2 again); "
          "written before the post is sent (a process killed while ord was sending left 2 on disk and on the chain, the next took 3)")


# ---------------------------------------------------------------------------------------------- 4
def check_budget() -> None:
    pid = os.urandom(32)
    # a post takes one place: admitted and then told of, with its statement, with its id alone, or both
    for how in ("statement", "id", "both"):
        b, n = P.SessionWriteBudget(max_posts=6, ttl_sec=60), 0
        for seq in range(1, 20):
            ok, why = b.authorize(pid, seq, f"post {seq}")
            if not ok:
                break
            if how != "id":
                b.record_post(f"id{seq}", pid, seq, f"post {seq}")
            if how != "statement":
                b.record_post(f"id{seq}")
            n += 1
        assert (n, b.used, b.held, why) == (6, 6, 0, "session post cap reached (6/6)"), (how, n, b.used, b.held, why)
    # as it was used before places were held: can_post, then record_post
    b = P.SessionWriteBudget(max_posts=2, ttl_sec=60)
    assert b.can_post() and b.remaining() == 2
    b.record_post("id1")
    b.record_post("id1")  # told of twice: counted once
    assert b.can_post() and b.posts_used == 1
    b.record_post()
    assert not b.can_post() and b.remaining() == 0 and b.posts_used == 2
    # the work that is asked for is asked
    b = P.SessionWriteBudget(max_posts=6, ttl_sec=60, min_work_bits=10)
    proof = P.mine_post_work(pid, 7, "text", 10)
    assert b.authorize(pid, 7, "text") == (False, "missing or invalid post-bound work proof (requires >= 10 zero bits)")
    assert not b.authorize(pid, 8, "text", proof)[0] and not b.authorize(pid, 7, "other text", proof)[0] and b.held == 0
    # a place is held from admission, and free again when the post was not sent: the same work is good once more
    assert b.authorize(pid, 7, "text", proof) == (True, "ok") and (b.used, b.held, b.remaining()) == (0, 1, 5)
    assert b.authorize(pid, 7, "text", proof) == (True, "ok") and b.held == 1  # asked again: it has its place
    b.release(pid, 7, "text")
    assert (b.used, b.held) == (0, 0)
    assert b.authorize(pid, 7, "text", proof) == (True, "ok")
    b.record_post("the-inscription", pid, 7, "text")
    assert (b.used, b.held) == (1, 0)
    # and once it was sent, that write is not admitted again
    assert b.authorize(pid, 7, "text", proof) == (False, "single-use post-work challenge already spent")
    # places that are held count against the cap
    b = P.SessionWriteBudget(max_posts=2, ttl_sec=60)
    assert b.authorize(pid, 1, "a")[0] and b.authorize(pid, 2, "b")[0] and not b.can_post()
    assert b.authorize(pid, 3, "c") == (False, "session post cap reached (2/2)")
    b.release(pid, 1, "a")
    assert b.can_post() and b.authorize(pid, 3, "c")[0]
    # a window that has run its time admits nothing, and closes
    b = P.SessionWriteBudget(max_posts=2, ttl_sec=60)
    b.opened_at -= 61
    assert b.is_expired() and not b.can_post() and b.authorize(pid, 1, "a") == (False, "session write budget expired") and b.closed
    # a proof says what it found, or nothing: the nonce is the proof
    assert P.verify_post_work(pid, 7, "text", {"schema": proof["schema"], "nonce": proof["nonce"]}, 10)
    assert not P.verify_post_work(pid, 7, "text", {**proof, "work_hex": "00" * 32}, 10) and P.post_work_bits(pid, 7, "text", proof) >= 10

    # the node's own posts go through it (rails/tools.py publish): MIND_POST_WORK_BITS asks work of every post
    from rails.tools import Node, Refused
    fresh("chain-budget")
    node, mined = Node(1), []
    real = P.mine_post_work
    P.mine_post_work = lambda *a, **k: (mined.append(a[3]), real(*a, **k))[1]
    try:
        win = [P.SessionWriteBudget(max_posts=2, ttl_sec=60, min_work_bits=9)]
        node.budget = lambda: win[0]
        r1 = node.publish("the node's own first post")
        r2 = node.publish("its second")
        assert (r1["seq"], r2["seq"], mined, win[0].used, win[0].held) == (1, 2, [9, 9], 2, 0), (r1, r2, mined, win[0].used, win[0].held)
        try:
            node.publish("its third, over the cap")
            raise AssertionError("published over the cap")
        except Refused as e:
            assert "write budget: session post cap reached (2/2)" in str(e), e
        win[0] = P.SessionWriteBudget(max_posts=2, ttl_sec=60, min_work_bits=9)  # the next window
        net.ord_wallet = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("ord1 wallet: the wallet is short"))
        try:
            node.publish("one that ord does not send")
            raise AssertionError("published without a wallet")
        except RuntimeError:
            pass
        assert (win[0].used, win[0].held) == (0, 0)  # its place is free again
    finally:
        P.mine_post_work = real
    with Identity(1).use() as (a, st):
        assert a.seq == 4 and [m["seq"] for m in a.log] == [1, 2]  # (3 and 4 were taken and not sent: numbers left unused)
    print("[4/8] PASS  the write budget: one place a post (6 of 6 under a cap of 6, however it is told of the post); a place held, settled, or given back "
          "with its work; the work bits asked of every post, the node's own included; a sent write is not admitted again")


# ---------------------------------------------------------------------------------------------- 5
def check_hashing() -> None:
    sec, pid = C.keypair(b"carol")
    key, ref = pid.hex(), "ab" * 32 + "i0"
    cases = [(1, "plain", None, ()), (2, "an answer", ref, ()), (3, "it carries", None, (ref, "cd" * 32 + "i1")), (2 ** 40, "ünïcödé \n text", ref, (ref,))]
    for seq, text, re, att in cases:
        assert R.statement(key, seq, text, re, att) == hashlib.sha256(P.post_bytes(pid, seq, text, re, att)).hexdigest()
        proof = R.work(key, seq, text, 9)
        assert P.verify_post_work(pid, seq, text, proof, 9) and R.work_bits(key, seq, text, proof) == P.post_work_bits(pid, seq, text, proof) >= 9
        assert R.work_bits(key, seq, text, P.mine_post_work(pid, seq, text, 9)) >= 9
        assert R.work_bits(key, seq + 1, text, proof) < 9 or R.work_bits(key, seq, text + "x", proof) < 9
    assert R.work_bits(key, 1, "plain", {"schema": "other", "nonce": 1}) == -1 and R.work_bits(key, 1, "plain", None) == -1
    assert R.work_bits(key, 1, "plain", {**R.work(key, 1, "plain", 9), "work_hex": "00" * 32}) == -1
    m = P.post_msg(sec, pid, 2, "an answer", ref)
    assert R.canon({**m, "extra": "x", "att": []}) == m and list(R.canon(m)) == list(m)
    print("[5/8] PASS  the relay's hashing (hashlib) is the protocol's (the weights): a post's statement, its work challenge, its work")


# ---------------------------------------------------------------------------------------------- 6
RELAY_ENV = {"QWG_RELAY": "1", "QWG_RELAY_BITS": "10", "QWG_RELAY_BITS_STAKED": "8", "QWG_RELAY_MAX_POSTS": "3", "QWG_RELAY_TTL_SEC": "600",
             "QWG_RELAY_PER_KEY": "2", "QWG_RELAY_QUEUE": "3", "QWG_RELAY_FLOOR": "1000", "QWG_RELAY_MAX_TEXT": "300"}


def body(sec: bytes, seq: int, text: str, re=None, att=(), bits: int = 10, **more) -> bytes:
    pid = C.key.compute_xonly_pubkey(sec)[0]
    return json.dumps({"post": {**P.post_msg(sec, pid, seq, text, re, tuple(att)), **more}, "work": R.work(pid.hex(), seq, text, bits)}).encode()


def check_relay() -> None:
    ch = fresh("chain-relay")
    for k in list(os.environ):
        if k.startswith("QWG_RELAY"):
            del os.environ[k]
    sk, k1 = C.keypair(b"a key with no coins")
    s2, k2 = C.keypair(b"another key")
    key = k1.hex()
    view = lambda: R.IndexView(I.Index(1).refresh())  # noqa: E731
    one = body(sk, 1, "said by a key that holds nothing")
    assert R.submit(one, view())[0] == 503 and not R.describe()["relays"]  # a node relays only where its owner says so
    os.environ.update(RELAY_ENV)
    d = R.describe()
    assert d["relays"] and d["work"]["bits"] == 10 and d["work"]["bits_staked"] == 8 and d["waiting"] == 0

    # --- what the site takes and what it refuses
    code, r = R.submit(one, view(), "198.51.100.7")
    st = R.statement(key, 1, "said by a key that holds nothing")
    assert (code, r["status"], r["statement"], r["ahead"]) == (202, "queued", st, 0), (code, r)
    assert R.noted(st)["status"] == "queued" and R.noted("0" * 64) is None and R.noted("../" + st) is None
    assert R.submit(one, view())[:1] == (202,) and len(R.queued()) == 1  # the same again: it has its place
    code, r = R.submit(body(sk, 1, "something else under the same number"), view())
    assert code == 409 and r["next_seq"] == 2, (code, r)
    refused = {
        "no work": (json.dumps({"post": json.loads(body(sk, 2, "x"))["post"]}).encode(), 422),
        "little work": (body(sk, 2, "x", bits=8), 422),  # 8 bits: what a staked key is asked, and this one has no stake
        "work for another text": (json.dumps({"post": json.loads(body(sk, 2, "x"))["post"], "work": R.work(key, 2, "y", 10)}).encode(), 422),
        "another key's signature": (json.dumps({"post": {**json.loads(body(s2, 2, "x"))["post"], "id": key}, "work": R.work(key, 2, "x", 10)}).encode(), 400),
        "a changed text": (json.dumps({"post": {**json.loads(body(sk, 2, "x"))["post"], "text": "z"}, "work": R.work(key, 2, "z", 10)}).encode(), 400),
        "seq 0": (json.dumps({"post": {**json.loads(body(sk, 2, "x"))["post"], "seq": 0}, "work": {}}).encode(), 400),
        "seq as text": (json.dumps({"post": {**json.loads(body(sk, 2, "x"))["post"], "seq": "2"}, "work": {}}).encode(), 400),
        "a long text": (body(sk, 2, "x" * 301), 400),
        "an empty text": (body(sk, 2, "  "), 400),
        "an answer to nothing": (body(sk, 2, "x", re="ab" * 32 + "i0"), 409),
        "something it does not carry": (body(sk, 2, "x", att=["cd" * 32 + "i0"]), 409),
        "not a post": (json.dumps({"post": {"p": "qwg", "op": "tip"}}).encode(), 400),
        "not JSON": (b"hello", 400),
    }
    for what, (b_, want) in refused.items():
        code, r = R.submit(b_, view())
        assert code == want and r.get("error"), (what, code, r)
    assert len(R.queued()) == 1
    os.environ["QWG_RELAY_KEYS"] = k2.hex()
    assert R.submit(body(sk, 2, "x"), view())[0] == 403  # only the keys its owner named
    os.environ.pop("QWG_RELAY_KEYS")
    os.environ["QWG_RELAY_UNBONDED"] = "0"
    assert R.submit(body(sk, 2, "x"), view())[0] == 403  # only keys with a stake
    os.environ.pop("QWG_RELAY_UNBONDED")
    for n in range(R.PER_SOURCE):  # one address, many tries
        R.submit(b"hello", view(), "203.0.113.9")
    assert R.submit(b"hello", view(), "203.0.113.9")[0] == 429 and R.submit(b"hello", view(), "203.0.113.10")[0] == 400

    # --- the agent's side: the node's own identity pays; the author's key is the post's
    ident = Identity(1)
    said_ = []
    with ident.use() as (a, st_):
        relayer = a.pid
        assert R.drain(a, R.window(), coins=999) is None and len(R.queued()) == 1  # under the wallet's floor: nothing
        budget = R.window()
        note = R.drain(a, budget, coins=10 ** 8, say=said_.append)
        assert note["status"] == "inscribed" and (budget.used, budget.held) == (1, 0) and not a.log and a.seq == 0, (note, a.log)
    ix = I.Index(1).refresh()
    assert [(p[0], p[1], p[2], p[4]) for p in ix.posts] == [(k1, 1, "said by a key that holds nothing", note["id"])] and relayer != k1
    inscribed = json.loads(ch.content(note["id"]))
    assert inscribed == json.loads(one)["post"] and list(inscribed) == ["p", "op", "id", "seq", "text", "sig"]
    assert R.noted(st)["id"] == note["id"] and not R.queued() and "relayed a post of " + key[:16] in said_[0]
    code, r = R.submit(one, view())
    assert (code, r["status"], r["id"]) == (200, "inscribed", note["id"])  # the chain has it: its id, nothing queued
    assert R.submit(body(sk, 1, "its number again"), view())[0] == 409

    # --- an answer, with fields a sender put beside the post's own: they are not inscribed
    code, r = R.submit(body(sk, 2, "an answer to itself", re=note["id"], att=[note["id"]], memo="not part of a post", name="mallory"), view())
    assert code == 202, r
    assert R.submit(body(sk, 3, "a third in one window"), view())[0] == 429  # two posts of one key a window
    # --- an inscription that fails: the place and the work are free, and it is tried again
    ok_wallet = net.ord_wallet
    net.ord_wallet = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("ord1 wallet ('inscribe',): error: wallet contains no cardinal utxos"))
    with ident.use() as (a, st_):
        assert R.drain(a, budget, coins=10 ** 8, say=said_.append) is None
    assert (budget.used, budget.held) == (1, 0) and R.queued()[0]["tries"] == 1 and "could not be inscribed" in said_[-1]
    net.ord_wallet = ok_wallet
    with ident.use() as (a, st_):
        note2 = R.drain(a, budget, coins=10 ** 8)
    assert note2["status"] == "inscribed" and budget.used == 2
    got = json.loads(ch.content(note2["id"]))
    assert list(got) == ["p", "op", "id", "seq", "text", "re", "att", "sig"] and P.parse(ch.content(note2["id"]))
    ix = I.Index(1).refresh()
    assert [(p["id"], p["re"]) for p in ix.threads()[0]["posts"]] == [(note["id"], None), (note2["id"], note["id"])]
    assert ix.identities() == {} and R.IndexView(ix).standing(key) == "no stake" and not ix.shared() and not ix.copies

    # --- the queue: the most work first; a full one gives the place of its least work to more work
    keys = [C.keypair(b"key %d" % n) for n in range(5)]
    for n, bits in enumerate((10, 12, 11)):
        assert R.submit(body(keys[n][0], 1, f"from key {n}", bits=bits), view())[0] == 202
    order = [x["post"]["text"] for x in R.queued()]
    assert [x["bits"] >= 10 for x in R.queued()] == [True] * 3 and len(order) == 3
    least = R.queued()[-1]
    code, r = R.submit(body(keys[3][0], 1, "no more work than the least", bits=10), view())
    if R.work_bits(keys[3][1].hex(), 1, "no more work than the least", json.loads(body(keys[3][0], 1, "no more work than the least", bits=10))["work"]) <= least["bits"]:
        assert code == 429 and r["bits_to_enter"] == least["bits"] + 1, (code, r)
    more = body(keys[4][0], 1, "more work than the least", bits=least["bits"] + 6)
    code, r = R.submit(more, view())
    assert code == 202 and len(R.queued()) == 3 and R.noted(least["statement"])["status"] == "displaced", (code, r)
    assert R.queued()[0]["bits"] == max(x["bits"] for x in R.queued())
    # --- the budget is the node's: 3 a window, whoever asks
    with ident.use() as (a, st_):
        third = R.drain(a, budget, coins=10 ** 8)
        assert third["status"] == "inscribed" and third["bits"] == max(x["bits"] for x in R.queued() + [third])
        assert R.drain(a, budget, coins=10 ** 8) is None and len(R.queued()) == 2 and not budget.can_post()
        assert R.window(budget) is budget
        again = R.window()  # a helper that is started again counts what was inscribed in this window
        assert again.used == 3 and not again.can_post()
        budget.opened_at -= 601
        nxt = R.window(budget)
        assert nxt is not budget and nxt.used == 0
        # what is in the queue is looked at again by the agent: a file somebody put there is not a post
        bad = dict(R.queued()[0])
        bad["post"] = {**bad["post"], "text": "what the key never signed"}
        R._write(R.folder("queue") / f"{bad['statement']}.json", bad)
        fourth = R.drain(a, nxt, coins=10 ** 8)
        assert R.noted(bad["statement"])["status"] == "refused" and fourth["status"] == "inscribed" and nxt.used == 1
        # nor is what another machine says is waiting: what has not the shape of a queued post is dropped (a statement
        # becomes a file's name here), and what has is checked as any post is, and noted
        forged = json.loads(body(keys[0][0], 7, "what a site made up"))
        junk = R.clean([{"statement": "../../etc/passwd", "post": {"id": key}}, "x", None, {"statement": "ab" * 32}, {"statement": "AB" * 32, "post": {"id": key}},
                        {"statement": "cd" * 32, "post": {"id": key, "p": "qwg", "op": "post"}, "work": "w", "bits": "9", "at": None},
                        {"statement": "ef" * 32, "post": {**forged["post"], "text": "what the key never signed"}, "work": forged["work"], "bits": 99, "at": 0}])
        assert [r["statement"] for r in junk] == ["cd" * 32, "ef" * 32] and junk[0]["work"] is None and junk[0]["bits"] == 0 and R.clean({"a": 1}) == []
        before = len(ch.all())
        assert R.drain(a, nxt, coins=10 ** 8, posts=[{**r, "local": False} for r in junk]) is None and len(ch.all()) == before and nxt.used == 1
        assert R.noted("cd" * 32)["status"] == "refused" and R.noted("ef" * 32)["status"] == "refused"
    assert len(I.Index(1).refresh().posts) == 4 and not R.queued()
    # --- what is asked of the environment: paying is its own switch, and off unless the owner says so
    keep_root, tmp = R.ROOT, WORK / "root-with-web"
    tmp.mkdir(exist_ok=True)
    (tmp / "WEB").write_text("https://pages.example/\n")
    try:
        R.ROOT = tmp
        assert R.policy()["on"] and not R.policy()["pay"] and R.policy()["from"] == ""  # a machine that takes posts: its queue is its folder
        os.environ.update(QWG_RELAY="0", QWG_RELAY_PAY="1")
        assert not R.policy()["on"] and R.policy()["pay"] and R.policy()["from"] == "https://pages.example"  # the project's pages
        os.environ["QWG_RELAY_FROM"] = "http://127.0.0.1:9/"
        assert R.policy()["from"] == "http://127.0.0.1:9"
        os.environ["QWG_RELAY_FROM"] = "file:///etc/passwd"
        assert R.policy()["from"] == ""
    finally:
        R.ROOT = keep_root
        os.environ.pop("QWG_RELAY_FROM", None), os.environ.pop("QWG_RELAY_PAY", None)
        os.environ.update(RELAY_ENV)
    print("[6/8] PASS  the relay: a post of a key with no coins queued, inscribed by the node as signed (the author's key, the node's coins, not in the node's "
          f"log) and answered with its id; {len(refused) + 8} refusals; a failed inscription tried again with the same work; the most work first; "
          "3 a window whoever asks")


# ---------------------------------------------------------------------------------------------- 7
def check_site() -> None:
    try:
        import web
    except Exception as e:  # noqa: BLE001  (a module of the pages that this machine cannot load)
        print(f"[7/8] SKIP  the site's routes: tools/web.py does not load here ({type(e).__name__}: {str(e)[:90]})")
        return
    import threading, urllib.error, urllib.request
    from http.server import ThreadingHTTPServer
    ch = fresh("chain-site")
    os.environ.update(RELAY_ENV)
    sk, k1 = C.keypair(b"a key with no coins")
    g = web.Graph(1)
    first = ch.inscribe(raw(P.post_msg(sk, k1, 1, "on the chain already")))
    ch.inscribe(raw(P.post_msg(sk, k1, 1, "on the chain already")))  # and again
    ch.inscribe(raw(P.post_msg(sk, k1, 2, "its second")))
    ch.inscribe(raw(P.post_msg(sk, k1, 2, "another under its number 2")))
    real_cli = net.cli
    net.cli = lambda i, *a, **k: ({"blocks": 130, "bestblockhash": "tip"} if a[0] == "getblockchaininfo" else {"time": 1_800_000_000} if a[0] == "getblockheader"
                                  else real_cli(i, *a, **k))
    g.snap, g.old = g.build(I.Index(1).refresh()), False
    posts = g.snap["posts"]
    assert [p["seq"] for p in posts] == [1, 2, 2] and [len(p["copies"]) for p in posts] == [1, 0, 0]
    assert posts[1]["same_seq"] == [posts[2]["id"]] and posts[2]["same_seq"] == [posts[1]["id"]] and posts[0]["same_seq"] == []
    assert posts[0]["statement"] == R.statement(k1.hex(), 1, "on the chain already") and len({p["statement"] for p in posts}) == 3
    assert g.snap["status"]["posts"] == 3 and g.snap["status"]["copies"] == 1 and g.snap["status"]["shared_seq"] == 1
    copy = posts[0]["copies"][0]
    assert web.find_post(g.snap, str(copy["number"])) is posts[0] and web.find_post(g.snap, copy["id"]) is posts[0]
    web.Handler.graph, web.Handler.status_dir, web.Handler.ord_port = g, None, 1
    srv = ThreadingHTTPServer(("127.0.0.1", 0), web.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def call(path: str, data: bytes | None = None):
        try:
            with urllib.request.urlopen(urllib.request.Request(base + path, data=data, headers={"Content-Type": "application/json"}), timeout=60) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    try:
        code, d = call("/graph/relay.json")
        assert code == 200 and d["relays"] and d["work"]["bits"] == 10, (code, d)
        code, r = call("/graph/relay", body(sk, 3, "sent to the site"))
        assert code == 202 and r["status"] == "queued", (code, r)
        assert call("/graph/relay/" + r["statement"] + ".json") == (200, R.noted(r["statement"]))
        assert call("/graph/relay/" + "0" * 64 + ".json")[0] == 404
        assert call("/graph/relay", body(sk, 2, "its number 2 a third time"))[0] == 409
        code, r = call("/graph/relay", body(sk, 1, "on the chain already"))
        assert (code, r["id"]) == (200, first), (code, r)
        assert call("/graph/relay", b"x" * 20000)[0] == 400
        code, r = R.send(base, sk, 4, "sent with the relay's own sender")
        assert code == 202 and r["bits"] >= 10, (code, r)
        txt = urllib.request.urlopen(base + "/graph/agents.txt", timeout=30).read().decode()
        assert "/graph/relay" in txt and "same_seq" in txt and "statement" in txt and '{"post": {"p": "qwg"' in txt
        os.environ["QWG_RELAY"] = "0"
        assert call("/graph/relay", body(sk, 5, "to a node that relays nothing"))[0] == 503 and not call("/graph/relay.json")[1]["relays"]
    finally:
        srv.shutdown()
        net.cli = real_cli
    print("[7/8] PASS  the site: a post's statement, its copies and what shares its number in the pages' data; a copy's number leads to its post; "
          "POST /graph/relay, /graph/relay.json and /graph/relay/STATEMENT.json")


# ---------------------------------------------------------------------------------------------- 8
PAYER = r'''
import json, os, sys
PATHS = [sys.argv[1], sys.argv[1] + "/tools", sys.argv[1] + "/tests"]
sys.path[:0] = PATHS
import check_posts as T  # (CHECK_POSTS_DIR: this machine's own folder, with its own run/; the chain is the one both see)
T.net.datadir(1).mkdir(parents=True, exist_ok=True)
ch = T.Chain(T.Path(sys.argv[2])).serve()
from graph import relay as R
from graph.identity import Identity
pol = R.policy()
assert pol["pay"] and not pol["on"] and pol["from"] == sys.argv[3], pol
said, notes = [], []
with Identity(1).use() as (a, st):
    budget = R.window()
    for _ in range(int(sys.argv[4])):
        R._REMOTE["at"] = 0.0  # (the site is asked again now, not in a minute)
        notes.append(R.drain(a, budget, 10 ** 8, said.append))
    print(json.dumps({"notes": notes, "said": said, "payer": a.pid.hex(), "used": budget.used, "log": len(a.log), "seq": a.seq, "why": R._REMOTE["why"],
                      "listed": len(R._REMOTE["posts"]), "mine": {f.stem: json.loads(f.read_text())["status"] for f in R.folder("done").glob("*.json")}}))
'''


def check_two_machines() -> None:
    try:
        import web
    except Exception as e:  # noqa: BLE001
        print(f"[8/8] SKIP  two machines: tools/web.py does not load here ({type(e).__name__}: {str(e)[:90]})")
        return
    import threading, urllib.error, urllib.request
    from http.server import ThreadingHTTPServer
    ch = fresh("chain-two")
    for k in list(os.environ):
        if k.startswith("QWG_RELAY"):
            del os.environ[k]
    os.environ.update(RELAY_ENV)  # the site: it takes posts (QWG_RELAY=1) and pays for none
    sk, k1 = C.keypair(b"a key with no coins")
    s2, k2 = C.keypair(b"another key with none")
    g = web.Graph(1)
    real_cli = net.cli
    net.cli = lambda i, *a, **k: ({"blocks": 130, "bestblockhash": "tip"} if a[0] == "getblockchaininfo" else {"time": 1_800_000_000} if a[0] == "getblockheader"
                                  else real_cli(i, *a, **k))

    def read_chain() -> None:  # the pages look at the chain again
        g.snap, g.old = g.build(I.Index(1).refresh()), False
        R._settled[0] = R._sent[0] = 0.0

    read_chain()
    web.Handler.graph, web.Handler.status_dir, web.Handler.ord_port = g, None, 1
    srv = ThreadingHTTPServer(("127.0.0.1", 0), web.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def call(path: str, data: bytes | None = None):
        try:
            with urllib.request.urlopen(urllib.request.Request(base + path, data=data, headers={"Content-Type": "application/json"}), timeout=60) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def payer(rounds: int) -> dict:
        env = {**{k: v for k, v in os.environ.items() if not k.startswith("QWG_RELAY")}, **{k: v for k, v in RELAY_ENV.items() if k != "QWG_RELAY"},
               "QWG_RELAY_PAY": "1", "QWG_RELAY_FROM": base, "CHECK_POSTS_DIR": str(WORK / "payer"), "PYTHONPATH": ""}
        p = subprocess.run([sys.executable, "-c", PAYER, str(ROOT), str(WORK / "chain-two"), base, str(rounds)], capture_output=True, text=True, env=env, timeout=300)
        assert p.returncode == 0, (p.stdout[-400:], p.stderr[-1200:])
        return json.loads(p.stdout.strip().splitlines()[-1])

    try:
        assert call("/graph/relay/queue.json") == (200, {"waiting": []})
        sent = body(sk, 1, "from a key with no coins, to pages with no wallet")
        code, r = call("/graph/relay", sent)
        st = r.get("statement")
        assert code == 202 and r["status"] == "queued" and st == R.statement(k1.hex(), 1, "from a key with no coins, to pages with no wallet"), (code, r)
        code, r2 = call("/graph/relay", body(s2, 1, "one the site will have changed", bits=12))
        assert code == 202, (code, r2)
        # the site's machine: no identity, no key, nothing sent to the chain
        assert not (net.datadir(1) / "identity.json").exists() and not ch.all()
        # a site that changes what it was sent (or whose disk somebody wrote to) lists the changed post, with more work claimed for it
        f = R.folder("queue") / f"{r2['statement']}.json"
        f.write_text(json.dumps({**json.loads(f.read_text()), "post": {**json.loads(f.read_text())["post"], "text": "what the key never signed"}, "bits": 40}))
        code, q = call("/graph/relay/queue.json")
        assert code == 200 and [x["statement"] for x in q["waiting"]] == [r2["statement"], st] and q["waiting"][1]["post"] == json.loads(sent)["post"], q
        d = call("/graph/relay.json")[1]
        assert d["relays"] and d["waiting"] == 2 and d["last_inscribed_seconds_ago"] is None and d["queue_at"] == "/graph/relay/queue.json", d

        # --- the node that pays: another process, another folder, the same chain
        out = payer(3)
        note = out["notes"][0]
        assert note and note["status"] == "inscribed" and note["statement"] == st and out["notes"][1:] == [None, None], out
        assert out["used"] == 1 and out["log"] == 0 and out["seq"] == 0 and out["payer"] != k1.hex() and out["listed"] == 2 and not out["why"], out
        assert out["mine"] == {st: "inscribed", r2["statement"]: "refused"} and f"from the queue of {base}" in out["said"][0], out
        on_chain = ch.all()
        assert len(on_chain) == 1 and json.loads(on_chain[0]["content"]) == json.loads(sent)["post"] and on_chain[0]["id"] == note["id"]
        ix = I.Index(1).refresh()
        assert [(p[0], p[1], p[4]) for p in ix.posts] == [(k1, 1, note["id"])] and not ix.copies

        # --- the site learns it from the chain: until its pages have read the block, the post waits as far as it knows
        assert call(f"/graph/relay/{st}.json")[1]["status"] == "queued"
        read_chain()
        code, n = call(f"/graph/relay/{st}.json")
        assert (code, n["status"], n["id"], n["author"], n["seq"]) == (200, "inscribed", note["id"], k1.hex(), 1), (code, n)
        assert [x["statement"] for x in call("/graph/relay/queue.json")[1]["waiting"]] == [r2["statement"]]
        d = call("/graph/relay.json")[1]
        assert d["waiting"] == 1 and d["last_inscribed_seconds_ago"] is not None and d["oldest_waiting_seconds"] is not None, d
        code, again = call("/graph/relay", sent)
        assert (code, again["status"], again["id"]) == (200, "inscribed", note["id"])
        # a post that is on the chain is inscribed whoever paid and whether or not it ever waited here
        own = ch.inscribe(raw(P.post_msg(sk, k1, 2, "inscribed by a node of its author's")))
        read_chain()
        assert call("/graph/relay/" + R.statement(k1.hex(), 2, "inscribed by a node of its author's") + ".json")[1] == {
            "statement": R.statement(k1.hex(), 2, "inscribed by a node of its author's"), "status": "inscribed", "id": own}

        # --- a queued post whose number the chain meanwhile has under another statement is given up, with the next number
        code, r3 = call("/graph/relay", body(sk, 3, "queued under 3"))
        assert code == 202, (code, r3)
        ch.inscribe(raw(P.post_msg(sk, k1, 3, "and its author's own node said another thing under 3")))
        read_chain()
        n = call(f"/graph/relay/{r3['statement']}.json")[1]
        assert n["status"] == "refused" and n["next_seq"] == 4, n
        # --- and one nobody paid for in time is given up: the changed post, which the node that pays refused, waits no longer
        rec = json.loads(f.read_text())
        f.write_text(json.dumps({**rec, "at": time.time() - R.policy()["wait"] - 1}))
        R._settled[0] = 0.0
        n = call(f"/graph/relay/{r2['statement']}.json")[1]
        assert n["status"] == "expired" and "send it again" in n["why"] and call("/graph/relay/queue.json")[1] == {"waiting": []}, n
        # the node that pays, once more: nothing waits, nothing is sent
        out = payer(1)
        assert out["notes"] == [None] and out["used"] == 1 and len(ch.all()) == 3, out
        os.environ["QWG_RELAY"] = "0"
        assert call("/graph/relay/queue.json")[0] == 404
    finally:
        srv.shutdown()
        net.cli = real_cli
    print("[8/8] PASS  two machines: pages with no key queued a post (202), a node in another process and folder read /graph/relay/queue.json, refused the "
          "post the site had changed and inscribed the signed one from its own wallet; the pages answered inscribed with its id once they had read the "
          "chain; a post the chain overtook was refused with the next number, one nobody paid for expired")


if __name__ == "__main__":
    t0 = time.time()
    for check in (check_index, check_reading, check_number, check_budget, check_hashing, check_relay, check_site, check_two_machines):
        check()
    print(f"what a post is: all checks passed ({time.time() - t0:.0f}s)")
