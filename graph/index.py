"""The graph, read from a node's own ord and bitcoind.

Nothing here is trusted state: stakes are checked against the chain (the inscription must sit on
exactly the covenant output its message describes), signatures are verified, and every attested
hash is recomputed in the weights. Scores are functions of sats that are provably at risk.

Sybil resistance. An identity's weight is the sats that burn if it misbehaves: its own bonds
plus the vouches others have locked on it. Each locked sat sits in one output and counts once,
so splitting a budget across any number of identities, or vouching in circles, creates no
weight: an attacker's total weight is its locked capital, however many names it wears. For a
personal view, `trust` is the max flow over vouch edges from the viewer to the target, which is
capped by the vouches honest identities have placed on the attacker's side.

A post is a statement, and a statement counts once too. Nothing ties a signed post to the output
it is inscribed on, so anybody can inscribe somebody's post again, and a node that lost its place
has written its own again. What the signature is over (the key, the number of the key's counter,
the text, the post it answers, what it carries) is the statement: the earliest inscription of it
is the post, a later one is a copy of it (`copies`), which answers to the post's id and is never
a post of its own. The number of the counter is no name for a post: nothing on the chain stops a
key from signing two statements under one number, and keys have done it (`shared` lists them, for
a reader who took the number for a name). A post's name is its inscription id.

"Counts once" is enforced here, not assumed. A stake is an id or vouch inscription that
  - was born on its bond: its reveal transaction carries that one inscription and its first
    output is the bond output, with the bond's value. Two messages revealed into one output, or
    inscriptions made elsewhere and moved into a bond-shaped output together, would each claim
    the same sats; neither is a stake.
  - is the earliest of the inscriptions born that way with its signature. Stake messages are
    signed over a nonce, so a second inscription with the same signature is a replay of
    somebody's message onto other coins. It never counts, even after the first has left.
    (Getting ahead of an honest reveal means locking the full amount under the victim's key.)
  - still sits, alone, on the bond output or on the unbonding output the covenant forces.
All three are read from the chain, so every node's index agrees. An id is signed by the identity
key itself, and a bond that names its own fee, a dust stake or a one-block delay is not a
message at all (protocol.bond_of).

What a node has verified it remembers. Reading an inscription (its content, its signature, for an
attestation the hash recomputed in the weights, for a stake or a tip the transaction it was born
in) is done once; the result for every inscription buried KEEP_DEPTH blocks or more is kept beside
the node (qwg-index.json) and taken up again by the next process, if the chain still has the block
it was kept under and the code that read it is the code here. Without that, every start of an
agent, a model's loop or the pages verified the whole history again: a quarter of an hour with a
thousand inscriptions, and longer with every block. QWG_INDEX_KEEP=0: nothing is kept or taken up.

Where a stake's inscription sits now is never kept between runs: it is read off the chain. An
inscription moves only when the output it sits on is spent, so a process that has found a stake
on an output asks its node, at every block, whether that output is still unspent (gettxout, the
node's own coins), and asks ord where the inscription went only when it is not. (Asking ord about
every stake at every refresh was most of what reading the graph took: two lookups a stake, and on
the public node, where ord takes two seconds to look an inscription up, the pages were a minute
and more behind the chain with nine stakes.) Likewise ord's list of inscriptions, newest first, is
read only as far as it has something new, once a process has read all of it.
"""
import json, os, sys, time, zlib
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import net  # noqa: E402

from . import covenant as C  # noqa: E402
from . import protocol as P  # noqa: E402
from .modelhash import sha256  # noqa: E402


@dataclass
class Stake:
    inscription: str
    kind: str  # "id" | "vouch"
    bond: C.Bond
    frm: bytes | None  # the voucher's identity (vouch only)
    name: str = ""
    number: int = 0  # ord's inscription number: the chain's order of inscriptions
    sig: bytes = b""
    born: bool = False  # its reveal put it, alone, on its bond output
    outpoint: str = ""
    stage: int | None = None
    status: str = "unknown"  # active | unbonding | slashed | exited | invalid | replay
    at: str = ""  # the output ord last found its inscription on: while the node has that output unspent, it has not moved
    burned: bool = False  # its inscription was burned (by a slash or by its owner): it moves no more

    @property
    def live(self) -> bool:
        return self.status in ("active", "unbonding")

    @property
    def sats(self) -> int:
        return self.bond.value(self.stage) if self.live else 0


@dataclass
class Proof:
    kind: str  # "equiv" | "lie"
    pid: bytes
    data: dict


KEEP_DEPTH = 24  # blocks under which what was read of an inscription is kept between runs


_reading = []  # the fingerprint, taken once, when this module is loaded (at its end)


def reading() -> str:
    """A fingerprint of the code that reads an inscription (Index._content, _read and _paid as they are written
    here, the protocol and the covenant): what another version read is not taken up. Of the code as this process
    loaded it: a process that runs on while the files are replaced under it goes on naming what it keeps by the
    code it runs, not by what is on the disk by then."""
    if not _reading:
        import inspect

        c = zlib.crc32("".join(inspect.getsource(f) for f in (Index._content, Index._read, Index._paid)).encode())
        for n in ("protocol.py", "covenant.py"):
            c = zlib.crc32((Path(__file__).parent / n).read_bytes(), c)
        _reading.append(f"{c:08x}")
    return _reading[0]


# Fingerprints of earlier versions that read an inscription word for word as this one does (the fingerprint then was
# of this whole file, and changed with every change to anything in it): what they kept is taken up. The second is
# what a process of that version called its reading while the files of the next were already on its disk (it took
# the fingerprint from the disk each time it kept something): a node whose file got that name in the half minute
# between the new files and the restart read the whole chain again, for longer than the next restart let it.
# The fourth is the version before a write budget's places were held and settled (protocol.py SessionWriteBudget:
# nothing that reads an inscription changed with it).
READ_ALIKE = ("b1fd6bb3", "7f22b15d", "ee86676b", "80669792")

NOTE = None  # a function that is told how far a long reading of the chain is (a loop's log)
LONG = 60  # seconds after which a reading says how far it is and keeps what it has, and every so many again


# A read ord leaves unanswered this many passes in a row is set aside for HOLD_FOR seconds, then asked again.
# Seen on the pod: two of 11475 reads (one stake's /inscription, one inscription's content) that ord answers in
# none of its tries, while every other read goes through; each of them alone kept the relay closed for hours.
HOLD_AFTER = 3
HOLD_FOR = 1800
SET_ASIDE = object()  # what _ask returns for a read it did not make because ord keeps failing it


@dataclass
class Index:
    node: int
    seen: dict = field(default_factory=dict)  # inscription id -> parsed message or None
    records: dict = field(default_factory=dict)  # inscription id -> what reading it gave (_read), as it is kept
    taken_up: int = 0  # how many of them came from the file kept beside the node
    why: str = ""  # why the file kept beside the node was not taken up, if there was one and it was not
    _kept: list = field(default_factory=lambda: [False, 0, 0.0])  # looked for the file; records in it; when it was last written
    _swept: bool = False  # ord's whole list of inscriptions has been read by this process, and no reading of it since was cut short
    _settled: str = ""  # the node's tip at which every stake was last found where the node's coins say it is
    gaps: list = field(default_factory=list)  # reads ord did not answer in the last pass (each is tried again in the next)
    held: dict = field(default_factory=dict)  # read -> [passes in a row ord left it unanswered, when it is asked again, what]
    set_aside: list = field(default_factory=list)  # reads not asked in the last pass because ord keeps failing them
    stakes: dict = field(default_factory=dict)  # inscription id -> Stake
    heads: dict = field(default_factory=dict)  # (pid, epoch) -> {root: sig}
    attests: list = field(default_factory=list)  # (pid, x, y, sig, checked)
    posts: list = field(default_factory=list)  # (pid, seq, text, number, inscription id, id of the post it answers or None, ids it carries)
    copies: dict = field(default_factory=dict)  # inscription id -> the id of the post it is another inscription of (_post)
    _said: dict = field(default_factory=dict)  # (pid, seq, text, re, att), what a post's signature is over -> where that post is in `posts`
    # {"id", "number", "from", "to", "sats", "re", "ok", "paid"}: ok once it is seen to be paid as it says; paid: the sats its
    # note was born on at the receiver's own key (whatever the note says: they are the receiver's to collect)
    tips: list = field(default_factory=list)
    hashes_checked: int = 0

    # ------------------------------------------------------------------ scan
    def refresh(self) -> "Index":
        net.ord_wait(self.node)
        if not self._kept[0]:
            self._kept[0] = True
            self._take_up()
        # ord lists the inscriptions newest first, a hundred a page. A process reads the whole list once; after
        # that, everything older than a page with nothing new on it has been read, and the reading stops there.
        # (A reading that was cut short may have left a gap further down: the next one reads the whole list again.)
        page, whole, self._swept, t0, mark = 0, not self._swept, False, time.time(), time.time()
        self.gaps, self.set_aside, cut = [], [], False
        while not cut:
            r = self._ask(net.ord_get, self.node, f"/inscriptions/{page}")
            if r is None:
                break
            new = [iid for iid in r["ids"] if iid not in self.seen]
            for iid in new:
                self._settled = ""  # something new is read: the stakes are looked at again (below)
                got = self._ask(self._ingest, iid, what=f"inscription {iid[:12]}", key=iid)
                if got is SET_ASIDE:
                    continue  # ord keeps failing this one: the rest is read, it is asked again when its wait ends
                if got is False:
                    cut = True  # read up to here; the next pass reads the whole list again (below)
                    break
                if time.time() - mark >= LONG:
                    # A long reading (a node that could take nothing up reads every inscription: half an hour and
                    # more on a busy machine) says how far it is and keeps what it has: the process that is
                    # started in its place goes on from there, not from the beginning.
                    mark = time.time()
                    self._keep(now=True)
                    if NOTE:
                        NOTE(f"reading the graph from the chain: {len(self.seen)} inscriptions so far ({time.time() - t0:.0f}s)"
                             + (f"; what was kept beside the node was not taken up: {self.why}" if self.why else ""))
            if cut or not r.get("more") or not (new or whole):
                break
            page += 1
        self._swept = not self.gaps and not any(v[2].startswith("inscription ") for v in self.held.values())
        first = {}  # signature -> the earliest inscription born on a bond with it
        for st in self.stakes.values():
            if st.born and (st.sig not in first or st.number < first[st.sig].number):
                first[st.sig] = st
        # Where each stake's inscription sits: looked at when the node's chain has moved, when something new was read,
        # and for as long as a stake is not where the node's coins say (ord's index a block behind the node) or a
        # look was cut short.
        tip = net.cli(self.node, "getbestblockhash", timeout=60)
        if tip != self._settled:
            self._settled, settled = "", True
            for st in self.stakes.values():
                if not st.born:
                    st.stage, st.status, st.at = None, "invalid", ""
                elif first[st.sig] is not st:
                    st.stage, st.status, st.at = None, "replay", ""
                else:
                    settled = self._ask(self._locate, st, what=f"stake {st.inscription[:12]}", key=st.inscription) is True and settled
            self._settled = tip if settled else ""
        # A tip counts if it was paid: its note was born, alone, on an output of exactly its sats that only the
        # receiver's own key can spend, and it is the first note with its signature born that way. (The receiver's
        # own key is the `own` of its bond, so this is decided once the receiver's bond is known.)
        owns, seen = self.owns(), set()
        for t in sorted(self.tips, key=lambda t: t["number"]):
            if t["ok"] is None and t["to"] in owns:
                self._ask(self._paid, t, owns[t["to"]], what=f"tip {t['id'][:12]}", key=t["id"])  # unanswered: ok stays None, asked next pass
            sig = self.seen[t["id"]]["sig"]
            if t["ok"] and sig in seen:
                t["ok"] = False  # the same signed note inscribed a second time
            if t["ok"]:
                seen.add(sig)
        self._keep(now=whole)
        return self

    def _ask(self, fn, *a, what: str = "", key: str = ""):
        """One read that needs ord. ord not answering (a timeout, a refused or dropped connection) is a gap in this
        pass, not the end of it: the gap is noted and False returned, what was read stands, and the next pass asks
        again (a stake keeps where it was last found, a tip stays unconfirmed, an unread inscription is read then).
        After three gaps in a pass ord is not asked again in it: an ord that is down would otherwise hold every
        stake for a minute and a half. Anything else (a malformed answer, a bug) still ends the pass."""
        key = key or what
        held = self.held.get(key) if key else None
        if held and held[0] >= HOLD_AFTER and time.time() < held[1]:
            # ord has left this one read unanswered HOLD_AFTER passes in a row: it is set aside, named, not a gap,
            # so it cannot hold every pass (and with it the relay) open for good; it is asked again at held[1].
            self.set_aside.append(f"{what}: ord left it unanswered {held[0]} passes in a row; asked again at "
                                  + time.strftime("%H:%M:%SZ", time.gmtime(held[1])))
            return SET_ASIDE
        if len(self.gaps) >= 3:
            self.gaps.append(f"{what or a[-1]}: not asked (ord did not answer three reads in this pass)")
            return False if what else None
        try:
            out = fn(*a)
            if key:
                self.held.pop(key, None)
            return True if out is None and what else out
        except OSError as e:  # TimeoutError, URLError, ConnectionResetError, RemoteDisconnected
            self.gaps.append(f"{what or a[-1]}: {type(e).__name__}: {str(e)[:80]}")
            if key:
                self.held[key] = [(held[0] if held else 0) + 1, time.time() + HOLD_FOR, what]
            return False if what else None

    # ------------------------------------------------------------------ what was read, kept between runs
    def _file(self) -> Path:
        return net.datadir(self.node) / "qwg-index.json"

    def _take_up(self) -> None:
        """What an earlier process read of the inscriptions that were buried then, if the chain still has the block
        it was kept under."""
        if os.environ.get("QWG_INDEX_KEEP") == "0":
            return
        if not self._file().exists():
            return
        try:
            k = json.loads(self._file().read_text())
            if k["reading"] not in (reading(), *READ_ALIKE):
                self.why = f"it was read by other code ({k['reading']}; this is {reading()})"
                return
            if net.cli(self.node, "getblockhash", k["anchor"][0]) != k["anchor"][1]:
                self.why = f"the chain does not have the block it was kept under ({k['anchor'][0]})"
                return
            legacy_v2 = k["reading"] in READ_ALIKE
            for rec in k["records"]:
                if rec["id"] not in self.seen:
                    if legacy_v2 and isinstance(rec.get("m"), dict) and rec["m"].get("op") in ("id", "vouch") and rec.get("born"):
                        rec.setdefault("bond_version", 2)
                        rec.setdefault("bond_p2a", False)
                    self._apply(rec)
            self.taken_up = self._kept[1] = len(k["records"])
        except Exception as e:  # noqa: BLE001  (another chain, a block that is not there, a file cut short: everything is read again)
            self.seen.clear(), self.records.clear(), self.stakes.clear(), self.heads.clear(), self.attests.clear()
            self.posts.clear(), self.tips.clear(), self.copies.clear(), self._said.clear()
            self.hashes_checked = self.taken_up = 0
            self.why = f"{type(e).__name__}: {str(e)[:80]}"

    def _keep(self, now: bool = False) -> None:
        """Write what was read of every inscription buried KEEP_DEPTH blocks or more, when there is more of it than
        the file has (at most every two minutes; now: whenever there is more). What is written in the middle of a
        long reading is not yet all of it: whoever takes it up reads ord's whole list once all the same."""
        if os.environ.get("QWG_INDEX_KEEP") == "0" or (not now and time.time() - self._kept[2] < 120):
            return
        try:
            anchor = net.cli(self.node, "getblockcount") - KEEP_DEPTH
            if anchor < 1:
                return
            deep = sorted((r for r in self.records.values() if r.get("height") is not None and r["height"] <= anchor),
                          key=lambda r: (r["number"], r["id"]))
            if len(deep) <= self._kept[1]:
                return
            self._kept[2] = time.time()
            try:  # another process of this node may have written more in the meantime (a file nobody takes up does not count)
                k = json.loads(self._file().read_text())
                if k.get("reading") in (reading(), *READ_ALIKE) and len(k.get("records", [])) >= len(deep):
                    return
            except Exception:  # noqa: BLE001
                pass
            tmp = self._file().with_suffix(f".{os.getpid()}.tmp")
            tmp.write_text(json.dumps({"reading": reading(), "anchor": [anchor, net.cli(self.node, "getblockhash", anchor)], "records": deep},
                                      separators=(",", ":")))
            tmp.replace(self._file())
            self._kept[1] = len(deep)
        except Exception:  # noqa: BLE001  (the node is busy, the disk is full: nothing is kept this time)
            pass

    def _content(self, iid: str) -> bytes:
        import urllib.request

        with urllib.request.urlopen(f"http://127.0.0.1:{net.ordport(self.node)}/content/{iid}", timeout=30) as r:
            return r.read()

    def _ingest(self, iid: str) -> None:
        self._apply(self._read(iid))

    def _read(self, iid: str) -> dict:
        """One inscription, read and verified: {"id", "number", "height", "m": the message or None} and, for a stake,
        "born" (its reveal put it, alone, on its bond output), for an attestation, "ok" (the hash, recomputed in
        this node's weights, is the one it claims)."""
        m = P.parse(self._content(iid))
        info = net.ord_get(self.node, f"/inscription/{iid}")
        rec = {"id": iid, "number": info["number"], "height": info.get("height"), "m": m}
        if m is None:
            return rec
        if m["op"] in ("id", "vouch"):
            cands = P.bond_candidates(m)
            reveal = net.ord_get(self.node, f"/tx/{iid[:64]}")
            out0 = reveal["transaction"]["output"][0]
            matched = None
            if iid[64:] == "i0" and reveal["inscription_count"] == 1:
                for cand in cands:
                    if out0["value"] == cand.amount and out0["script_pubkey"] == cand.spk(1).hex():
                        matched = cand
                        break
            rec["born"] = matched is not None
            if matched is not None:
                rec["bond_version"] = matched.version
                rec["bond_p2a"] = matched.p2a
        elif m["op"] == "attest":
            rec["ok"] = bool(sha256(bytes.fromhex(m["x"])) == bytes.fromhex(m["y"]))  # recomputed in this node's weights
        return rec

    def _paid(self, t: dict, own: bytes) -> None:
        """What a tip's note was born on, read off its reveal: "paid", the sats of its output if that is the
        receiver's own key and the note the reveal's first inscription, and "ok", paid exactly what it says with
        no other inscription in the reveal. Into the tip and into what is kept of its inscription."""
        reveal = net.ord_get(self.node, f"/tx/{t['id'][:64]}")
        out0 = reveal["transaction"]["output"][0]
        t["paid"] = out0["value"] if t["id"][64:] == "i0" and out0["script_pubkey"] == C.tip_spk(own).hex() else 0
        t["ok"] = bool(t["paid"] == t["sats"] and reveal["inscription_count"] == 1)
        self.records[t["id"]].update(paid=t["paid"], tip_ok=t["ok"])  # as read from the chain (a copy is told apart in refresh)

    def _apply(self, rec: dict) -> None:
        """Take what was read of an inscription into the index (nothing is asked of the node here)."""
        iid, m, number = rec["id"], rec["m"], rec["number"]
        self.records[iid] = rec
        self.seen[iid] = m
        if m is None:
            return
        pid = bytes.fromhex(m["id"] if m["op"] != "vouch" else m["to"])
        if m["op"] in ("id", "vouch"):
            frm = bytes.fromhex(m["from"]) if m["op"] == "vouch" else None
            bond = P.bond_of(m, version=rec.get("bond_version"), p2a=rec.get("bond_p2a"))
            self.stakes[iid] = Stake(iid, m["op"], bond, frm, m.get("name", ""), number, bytes.fromhex(m["sig"]), rec["born"])
        elif m["op"] == "head":
            self.heads.setdefault((pid, int(m["epoch"])), {})[bytes.fromhex(m["root"])] = bytes.fromhex(m["sig"])
        elif m["op"] == "attest":
            self.hashes_checked += 1
            self.attests.append((pid, bytes.fromhex(m["x"]), bytes.fromhex(m["y"]), bytes.fromhex(m["sig"]), rec["ok"]))
        elif m["op"] == "tip":
            self.tips.append({"id": iid, "number": number, "from": pid, "to": bytes.fromhex(m["to"]), "sats": m["sats"], "re": m.get("re"),
                              "ok": rec.get("tip_ok"), "paid": rec.get("paid", 0)})
        elif m["op"] == "post":
            # ord's inscription number is the chain's order of inscriptions: the order of the feed
            self._post((pid, int(m["seq"]), m["text"], number, iid, m.get("re"), tuple(m.get("att", []))))

    def _post(self, post: tuple) -> None:
        """A signed post into the index: the post, or a copy of one. Two inscriptions are one statement when what
        the signature is over is the same (not when the signature is: a key can sign the same bytes twice, and the
        bytes are what it said). The earlier on the chain is the post. Inscriptions are read newest first and taken
        up oldest first, so a copy may be read before its post: the post then takes its place, and whatever was a
        copy of the one is a copy of the other."""
        pid, seq, text, number, iid, re, att = post
        at = self._said.setdefault((pid, seq, text, re, att), len(self.posts))
        if at == len(self.posts):
            self.posts.append(post)
            return
        first = self.posts[at]
        if first[4] == iid:
            return  # one inscription, one post
        if (number, iid) < (first[3], first[4]):
            self.posts[at] = post
            for c, of in self.copies.items():
                if of == first[4]:
                    self.copies[c] = iid
            self.copies[first[4]] = iid
        else:
            self.copies[iid] = first[4]

    def last_seq(self, pid: bytes) -> int:
        """The highest number of its counter under which the chain has a post of that identity (0: none)."""
        return max((p[1] for p in self.posts if p[0] == pid), default=0)

    def shared(self) -> dict:
        """(pid, seq) -> the ids of the posts that identity signed under that one number of its counter, in the
        chain's order, wherever there is more than one. No rule of the chain is broken by it and nothing burns: a
        node whose record of itself was behind the chain (stopped between sending a post and noting it, or started
        from a copy of its files) signed its next post under a number it had used. Each of them is a post. Whoever
        reads the graph is shown that the number names more than one."""
        by = {}
        for p in sorted(self.posts, key=lambda p: (p[3], p[4])):
            by.setdefault((p[0], p[1]), []).append(p[4])
        return {k: v for k, v in by.items() if len(v) > 1}

    def _unspent(self, outpoint: str) -> bool:
        """Does the node's chain have that output unspent? (Its blocks only, as ord's index: not its mempool.)"""
        txid, vout = outpoint.split(":")
        try:
            return bool(net.cli(self.node, "gettxout", txid, vout, "false", timeout=60))
        except RuntimeError:
            return False  # the node does not say: ord is asked

    def _locate(self, st: Stake) -> bool:
        """Where a stake's inscription sits now (its confirmed location): on the bond, on the
        unbonding output, burned out of one of them by a slash, or gone with its owner. While the node has the
        output unspent on which ord last found it, it is where it was, and ord is not asked. True: where it was
        found is where the node's coins say it is (False: ord's index has yet to read the block that moved it)."""
        if st.burned:
            return True  # a burn is final
        if st.at and self._unspent(st.at):
            return True
        # _read established that this inscription was born alone on its stage-1 bond's
        # output zero. On startup, if that output is still unspent in the canonical
        # UTXO set, the inscription cannot have moved. Ask ord only if that proof fails.
        if not st.at and st.born:
            origin = st.inscription[:64] + ":0"
            if self._unspent(origin):
                st.outpoint = st.at = origin
                st.stage, st.status = 1, "active"
                return True
        info = net.ord_get(self.node, f"/inscription/{st.inscription}")
        outpoint = info["satpoint"].rsplit(":", 1)[0]
        if "burned" in info.get("charms", []):
            # slashed if the burn spent a bond output: the covenant leaves no other way to burn one
            tx = net.ord_get(self.node, f"/tx/{outpoint[:64]}")["transaction"]
            ptxid, pvout = tx["input"][0]["previous_output"].split(":")
            prev = net.ord_get(self.node, f"/tx/{ptxid}")["transaction"]["output"][int(pvout)]
            slashed = len(tx["input"]) == 1 and st.bond.stage_of(prev["script_pubkey"]) is not None
            st.stage, st.outpoint, st.status, st.at, st.burned = None, outpoint, "slashed" if slashed else "exited", "", True
            return True
        out = net.ord_get(self.node, f"/output/{outpoint}")
        stage = st.bond.stage_of(out["script_pubkey"])
        if stage and out["value"] == st.bond.value(stage) and out["inscriptions"] == [st.inscription]:
            st.outpoint, st.stage = outpoint, stage
            st.status = "active" if stage == 1 else "unbonding"
        else:
            st.stage, st.status = None, "exited"
        st.at = outpoint
        return self._unspent(outpoint)

    @property
    def attestations_checked(self) -> int:
        """Total SHA-256 attestations inspected (valid + invalid). Never conflate with mined hashes."""
        return len(self.attests)

    @property
    def attestations_valid(self) -> int:
        """SHA-256 attestations recomputed and verified true in this node's weights."""
        return sum(1 for a in self.attests if a[4])

    @property
    def attestations_false(self) -> int:
        """SHA-256 attestations proven false in this node's weights."""
        return sum(1 for a in self.attests if not a[4])

    def claim_relations(self) -> dict:
        """Reverse index mapping target post inscription_id -> {author_corrections, challenges, evidence}."""
        by_iid = {iid: (pid.hex(), seq, text, num, re_id, att) for pid, seq, text, num, iid, re_id, att in self.posts}
        out = {}
        for pid, seq, text, num, iid, re_id, att in self.posts:
            re_id = self.copies.get(re_id, re_id)  # an answer to a copy of a post answers the post
            if not re_id or re_id not in by_iid:
                continue
            target_author = by_iid[re_id][0]
            rel = P.classify_claim_relation(text, re_id, pid.hex(), target_author, att)
            if not rel:
                continue
            slot = out.setdefault(re_id, {"author_corrections": [], "challenges": [], "evidence": []})
            item = {"id": iid, "number": num, "author": pid.hex(), "snippet": " ".join(text.split())[:160]}
            if rel == "author_corrected":
                slot["author_corrections"].append(item)
            elif rel == "challenged":
                slot["challenges"].append(item)
            elif rel == "evidence_attached":
                slot["evidence"].append(item)
        return out

    def feed(self, count: int | None = None) -> list:
        """The signed posts, newest first: (identity, seq, text). Call refresh first."""
        out = [(p[0], p[1], p[2]) for p in sorted(self.posts, key=lambda p: -p[3])]
        return out if count is None else out[:count]

    def threads(self) -> list:
        """The posts as conversations, in the chain's order: [{"root": inscription id, "posts": [post, ..]}], a post
        being {"id", "pid", "seq", "text", "number", "re", "att"}. A post answers another only if that one is a post earlier
        on the chain (an answer to a copy of a post answers the post: re is the post's id there); an answer to anything
        else stands as the start of a conversation of its own (re None there).
        The conversations are ordered by their latest post, the one written in last at the end. Call refresh first."""
        by, root, out = {}, {}, {}
        for pid, seq, text, number, iid, re, att in sorted(self.posts, key=lambda p: p[3]):
            if iid in by:
                continue  # one inscription, one post
            re = self.copies.get(re, re)
            re = re if re in by else None
            by[iid] = {"id": iid, "pid": pid, "seq": seq, "text": text, "number": number, "re": re, "att": list(att)}
            root[iid] = root[re] if re else iid
            out.setdefault(root[iid], []).append(by[iid])
        return sorted(({"root": r, "posts": ps} for r, ps in out.items()), key=lambda t: t["posts"][-1]["number"])

    # ------------------------------------------------------------------ faults
    def proofs(self) -> list:
        """Every fault the chain's data proves: equivocations and false hash attestations."""
        out = []
        for (pid, epoch), roots in self.heads.items():
            if len(roots) >= 2:
                (ra, sa), (rb, sb) = sorted(roots.items())[:2]
                out.append(Proof("equiv", pid, {"epoch": epoch, "root_a": ra, "sig_a": sa, "root_b": rb, "sig_b": sb}))
        for pid, x, y, sig, ok in self.attests:
            if not ok:
                out.append(Proof("lie", pid, {"x": x, "y": y, "sig": sig}))
        return out

    def convicted(self) -> set:
        return {p.pid for p in self.proofs()}

    def slash_tx(self, st: Stake, proof: Proof):
        d = proof.data
        if proof.kind == "equiv":
            return st.bond.slash_equivocation(st.outpoint, st.stage, d["epoch"], d["root_a"], d["sig_a"],
                                              d["root_b"], d["sig_b"])
        if proof.kind == "p4i_fault":
            return st.bond.slash_p4i_fault(st.outpoint, st.stage, d["job_id_32"], d["claimed_32"], d["worker_sig"],
                                           d["expected_32"], d["verifier_sig"])
        return st.bond.slash_lie(st.outpoint, st.stage, d["x"], d["y"], d["sig"])

    # ------------------------------------------------------------------ scores
    def identities(self) -> dict:
        """pid -> name, for every identity with an id stake. The earliest id names it."""
        names = {}
        for s in sorted(self.stakes.values(), key=lambda s: s.number):
            if s.kind == "id" and s.status not in ("invalid", "replay"):
                names.setdefault(s.bond.pid, s.name)
        return names

    def owns(self) -> dict:
        """pid -> the identity's own key (the `own` of its earliest id stake): where a tip for it is paid."""
        out = {}
        for s in sorted(self.stakes.values(), key=lambda s: s.number):
            if s.kind == "id" and s.status not in ("invalid", "replay"):
                out.setdefault(s.bond.pid, s.bond.own)
        return out

    def given(self) -> list:
        """The tips that count, in the chain's order."""
        return sorted((t for t in self.tips if t["ok"]), key=lambda t: t["number"])

    def weight(self) -> dict:
        """pid -> sats that burn if pid misbehaves (own bonds plus vouches placed on it)."""
        w = {pid: 0 for pid in self.identities()}
        for s in self.stakes.values():
            if s.live:
                w[s.bond.pid] = w.get(s.bond.pid, 0) + s.sats
        return w

    def edges(self) -> dict:
        """(from, to) -> live vouch sats."""
        e = {}
        for s in self.stakes.values():
            if s.kind == "vouch" and s.live:
                e[s.frm, s.bond.pid] = e.get((s.frm, s.bond.pid), 0) + s.sats
        return e

    def trust(self, src: bytes, dst: bytes) -> int:
        """Max flow of vouch stake from src to dst; 0 for a convicted identity."""
        if dst in self.convicted():
            return 0
        if src == dst:
            return self.weight().get(dst, 0)
        cap = dict(self.edges())
        flow = 0
        while True:
            prev, queue = {src: None}, [src]
            while queue and dst not in prev:
                u = queue.pop(0)
                for (a, b), c in cap.items():
                    if a == u and c > 0 and b not in prev:
                        prev[b] = a
                        queue.append(b)
            if dst not in prev:
                return flow
            path, v = [], dst
            while prev[v] is not None:
                path.append((prev[v], v))
                v = prev[v]
            push = min(cap[e] for e in path)
            for a, b in path:
                cap[a, b] -= push
                cap[b, a] = cap.get((b, a), 0) + push
            flow += push


reading()  # now, of the files this process has just loaded
