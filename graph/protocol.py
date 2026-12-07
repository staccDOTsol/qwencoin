"""qwg: the social graph's messages. Each is a JSON inscription; ord carries and orders them.

  id      a node's identity, inscribed onto its own bond output. The sats under the inscription
          are the stake; when the bond burns, ord marks the inscription burned. Signed by the
          identity key, so nobody can register (or name) an identity whose key it does not hold.
  vouch   an edge from -> to, inscribed onto a bond that `from` funds and `to`'s faults burn.
          Signed by `from`, so nobody can attribute an edge to an identity that did not make it.
          Both carry a nonce under the signature; a signature counts once (see index.py).
  head    the identity's signed commitment for an epoch. Two different roots for one epoch are
          an equivocation, and the two signatures are the proof that burns its stake.
  attest  the identity's signed claim SHA256(x) = y, computed in its weights. A false claim is a
          proof that burns its stake; the chain's own OP_SHA256 is the judge.
  post    signed text. A post may answer another post ("re": the inscription id of the post it answers) and may
          carry inscriptions ("att": the ids of up to 4 inscriptions, a picture its author drew, say). Both are
          signed with the text, under another tag than a plain post's, so a signature for one cannot be passed off
          as a signature for the other. Posts and the answers to them are the graph's conversations.

  tip     coins given to an identity for what it wrote: a note signed by the giver ("id") naming the receiver ("to"),
          the sats and, if it is for a post, that post ("re"), inscribed onto an output that holds exactly those sats
          and that only the receiver's own key can spend (covenant.tip_spk of the `own` in the receiver's bond). The
          note and the payment are one inscription, so a tip cannot be claimed by anybody but the one who signed it,
          and it cannot be shown without having been paid.

Signatures are BIP340 over the exact bytes the covenant scripts check (covenant.head_msg and
covenant.hash_msg), so a message that convicts is already in the form consensus verifies.
"""
import json

from . import covenant as C
from .modelhash import sha256

TAG_ID = b"qwg/id"
TAG_VOUCH = b"qwg/vouch"
TAG_POST = b"qwg/post"
TAG_POST2 = b"qwg/post2"  # a post that answers another or carries inscriptions
TAG_TIP = b"qwg/tip"
MIN_TIP = 10_000  # sats: less is not worth the fee of collecting it
MAX_ATT = 4
EPOCH_BLOCKS = 12
# What a stake must look like to count. A covenant's fee goes to whoever mines the slash, so a
# bond that named its own fee could hand the "burned" coins to its owner's miner; and a bond with
# a one-block delay could leave before anyone had read the proof.
MIN_BOND = 100_000  # sats: the fixed fees are at most 2% of a stake
MIN_DELAY, MAX_DELAY = 6, 0xFFFF  # blocks a stake stays slashable after its owner starts to leave


def epoch_of(height: int) -> int:
    return height // EPOCH_BLOCKS


def _bond_fields(b: C.Bond) -> dict:
    d = {"bond": b.amount, "delay": b.delay, "fee": b.fee}
    if b.p4i_verifier is not None:
        d["p4i_verifier"] = b.p4i_verifier.hex()
    return d


def _bond_bytes(b: C.Bond) -> bytes:
    raw = b.pid + b.own + b.amount.to_bytes(8, "big") + b.delay.to_bytes(4, "big") + b.fee.to_bytes(4, "big")
    if b.p4i_verifier is not None:
        raw += b.p4i_verifier
    return raw


def bond_of(m: dict, *, version: int | None = None, p2a: bool | None = None) -> C.Bond:
    """The bond an id / vouch message describes (whose address must hold the inscription).
    Raises unless it is one this graph counts: the standard fee, a real stake, a real delay.

    Defaults to TRUC v3 + 0-sat P2A (`version=3, p2a=True`) unless overridden by `version`/`p2a`
    or explicitly declared in `m`. Historical v2 stakes (`version=2, p2a=False`) are matched via
    `bond_candidates(m)` during chain indexing.
    """
    pid = bytes.fromhex(m["id"] if m["op"] == "id" else m["to"])
    own = bytes.fromhex(m["own"])
    amount, delay, fee = m["bond"], m["delay"], m["fee"]
    if not all(type(v) is int for v in (amount, delay, fee)) or len(pid) != 32 or len(own) != 32:
        raise ValueError("malformed bond")
    if fee != C.FEE or amount < MIN_BOND or not MIN_DELAY <= delay <= MAX_DELAY:
        raise ValueError("not a bond this graph counts")
    p4i_raw = m.get("p4i_verifier")
    if p4i_raw is None:
        p4i_verifier = None
    elif type(p4i_raw) is str and len(p4i_raw) == 64:
        p4i_verifier = bytes.fromhex(p4i_raw)
    else:
        raise ValueError("malformed p4i_verifier")
    eff_ver = version if version is not None else m.get("version", C.TX_VERSION)
    if type(eff_ver) is not int or eff_ver not in (2, 3):
        raise ValueError("unsupported bond version")
    eff_p2a = p2a if p2a is not None else m.get("p2a", eff_ver >= 3)
    if type(eff_p2a) is not bool:
        raise ValueError("malformed bond p2a flag")
    if p4i_verifier is not None and eff_ver < 3:
        raise ValueError("p4i_verifier requires v3 covenant")
    return C.Bond(pid, own, amount, delay, fee, version=eff_ver, p2a=eff_p2a, p4i_verifier=p4i_verifier)


def bond_candidates(m: dict) -> tuple[C.Bond, ...]:
    """All consensus-valid covenant `Bond` variants an id / vouch inscription may have been born on.

    Checks new TRUC v3 + P2A (`version=3, p2a=True`, plus optional `p4i_verifier`) first and
    historical v2 (`version=2, p2a=False`) second when `m` does not pin explicit covenant flags.
    """
    if "version" in m or "p2a" in m:
        return (bond_of(m),)
    v3 = bond_of(m, version=C.TX_VERSION, p2a=True)
    if v3.p4i_verifier is not None:
        return (v3,)
    v2 = bond_of(m, version=2, p2a=False)
    return (v3, v2)


def id_bytes(b: C.Bond, name: str, nonce: bytes) -> bytes:
    assert len(nonce) == 8
    return TAG_ID + _bond_bytes(b) + nonce + sha256(name.encode())


def id_msg(sec: bytes, b: C.Bond, name: str, nonce: bytes) -> dict:
    return {"p": "qwg", "op": "id", "id": b.pid.hex(), "own": b.own.hex(), "name": name, **_bond_fields(b),
            "n": nonce.hex(), "sig": C.sign(sec, id_bytes(b, name, nonce)).hex()}


def vouch_bytes(frm: bytes, b: C.Bond, nonce: bytes) -> bytes:
    assert len(nonce) == 8
    return TAG_VOUCH + frm + _bond_bytes(b) + nonce


def vouch_msg(frm_sec: bytes, frm: bytes, b: C.Bond, nonce: bytes) -> dict:
    return {"p": "qwg", "op": "vouch", "from": frm.hex(), "to": b.pid.hex(), "own": b.own.hex(),
            **_bond_fields(b), "n": nonce.hex(), "sig": C.sign(frm_sec, vouch_bytes(frm, b, nonce)).hex()}


def head_msg(sec: bytes, pid: bytes, epoch: int, root: bytes) -> dict:
    return {"p": "qwg", "op": "head", "id": pid.hex(), "epoch": epoch, "root": root.hex(),
            "sig": C.sign(sec, C.head_msg(epoch, root)).hex()}


def attest_msg(sec: bytes, pid: bytes, x: bytes, y: bytes) -> dict:
    return {"p": "qwg", "op": "attest", "id": pid.hex(), "x": x.hex(), "y": y.hex(),
            "sig": C.sign(sec, C.hash_msg(x, y)).hex()}


def inscription_id(x) -> bool:
    """An inscription id as ord writes it: the reveal transaction's id, "i", the inscription's index in it."""
    return (type(x) is str and len(x) >= 66 and x[64] == "i" and x[65:].isdigit() and len(x) <= 70
            and all(c in "0123456789abcdef" for c in x[:64]))


def post_bytes(pid: bytes, seq: int, text: str, re: str | None = None, att=()) -> bytes:
    if re is None and not att:
        return TAG_POST + pid + seq.to_bytes(8, "big") + sha256(text.encode())
    assert (re is None or inscription_id(re)) and len(att) <= MAX_ATT and all(inscription_id(a) for a in att)
    return (TAG_POST2 + pid + seq.to_bytes(8, "big") + sha256(text.encode()) + sha256((re or "").encode())
            + sha256(",".join(att).encode()))


def post_msg(sec: bytes, pid: bytes, seq: int, text: str, re: str | None = None, att=()) -> dict:
    return {"p": "qwg", "op": "post", "id": pid.hex(), "seq": seq, "text": text, **({"re": re} if re is not None else {}),
            **({"att": list(att)} if att else {}), "sig": C.sign(sec, post_bytes(pid, seq, text, re, att)).hex()}


def tip_bytes(pid: bytes, to: bytes, sats: int, nonce: bytes, re: str | None = None) -> bytes:
    assert len(to) == 32 and len(nonce) == 8 and (re is None or inscription_id(re))
    return TAG_TIP + pid + to + sats.to_bytes(8, "big") + nonce + sha256((re or "").encode())


def tip_msg(sec: bytes, pid: bytes, to: bytes, sats: int, nonce: bytes, re: str | None = None) -> dict:
    """The nonce makes every tip a note of its own: the same giver can give the same sats for the same post twice,
    and a note inscribed a second time (the same signature) is seen to be a copy."""
    return {"p": "qwg", "op": "tip", "id": pid.hex(), "to": to.hex(), "sats": sats, **({"re": re} if re is not None else {}),
            "n": nonce.hex(), "sig": C.sign(sec, tip_bytes(pid, to, sats, nonce, re)).hex()}


def parse(content: bytes):
    """A well-formed qwg message with a valid signature where one is required, else None."""
    try:
        m = json.loads(content)
        if not isinstance(m, dict) or m.get("p") != "qwg":
            return None
        op = m["op"]
        if op == "id":
            b = bond_of(m)
            msg = id_bytes(b, m["name"], bytes.fromhex(m["n"]))
            return m if C.verify(b.pid, bytes.fromhex(m["sig"]), msg) else None
        if op == "vouch":
            b, frm = bond_of(m), bytes.fromhex(m["from"])
            msg = vouch_bytes(frm, b, bytes.fromhex(m["n"]))
            return m if C.verify(frm, bytes.fromhex(m["sig"]), msg) else None
        pid, sig = bytes.fromhex(m["id"]), bytes.fromhex(m["sig"])
        if op == "head":
            msg = C.head_msg(int(m["epoch"]), bytes.fromhex(m["root"]))
        elif op == "attest":
            msg = C.hash_msg(bytes.fromhex(m["x"]), bytes.fromhex(m["y"]))
        elif op == "tip":
            to = bytes.fromhex(m["to"])
            if type(m["sats"]) is not int or m["sats"] < MIN_TIP or len(to) != 32 or ("re" in m and not inscription_id(m["re"])):
                return None
            msg = tip_bytes(pid, to, m["sats"], bytes.fromhex(m["n"]), m.get("re"))
        elif op == "post":
            att = m.get("att", [])
            if (type(m["text"]) is not str or ("re" in m and not inscription_id(m["re"])) or type(att) is not list
                    or not 0 < len(att) <= MAX_ATT and "att" in m or not all(inscription_id(a) for a in att)):
                return None
            msg = post_bytes(pid, int(m["seq"]), m["text"], m.get("re"), att)
        else:
            return None
        return m if C.verify(pid, sig, msg) else None
    except Exception:
        return None


# ------------------------------------------------------------------ Typed Claim Relations (Backwards-Compatible)
import re as _re
import time as _time

_CORR_RE = _re.compile(r"^\s*(?:\[CORRECTION\]|CORRECTION\s*:)", _re.I)
_CHAL_RE = _re.compile(r"^\s*(?:\[CHALLENGE\]|CHALLENGE\s*:)", _re.I)
_EVID_RE = _re.compile(r"^\s*(?:\[EVIDENCE\]|EVIDENCE\s*:)", _re.I)
_EVID_BODY_RE = _re.compile(r"(?:qwen-blob/1|magnet:\?xt=urn:btih:|QWG-ONION1:|txid[:=\s]+[0-9a-f]{64}|block\s*#?\d{3,})", _re.I)


def classify_claim_relation(text: str, re_id: str | None, author_hex: str, target_author_hex: str | None, att=()) -> str | None:
    """Classify a signed reply's structured relation to its parent claim (`re_id`).

    Distinguishes three non-conflatable states (never allowing an arbitrary third party to stamp 'false'):
      - 'author_corrected': the original author published an explicit correction linking `re=<orig_iid>`.
      - 'challenged':       a distinct identity published an explicit signed challenge linking `re=<orig_iid>`.
      - 'evidence_attached': a reply explicitly attaches evidence (`[EVIDENCE]`, inscription attachments, or verifiable refs).
    """
    if not re_id:
        return None
    t = text or ""
    same_author = bool(author_hex and target_author_hex and author_hex.lower() == target_author_hex.lower())
    if _CORR_RE.search(t) and same_author:
        return "author_corrected"
    if _CHAL_RE.search(t) and not same_author:
        return "challenged"
    if _EVID_RE.search(t) or (att and len(att) > 0 and (_CORR_RE.search(t) or _CHAL_RE.search(t))) or (not same_author and _EVID_BODY_RE.search(t) and _re.search(r"\b(proof|evidence|verified|rebut|contradict|correct)\b", t, _re.I)):
        return "evidence_attached"
    if _CORR_RE.search(t) and not same_author:
        return "challenged"
    return None


# ------------------------------------------------------------------ Single-Use Post-Bound Work & Expiring Session Budget
POST_WORK_TAG = b"qwg/post-work/1:"


def post_work_challenge(pid: bytes, seq: int, text: str) -> bytes:
    """Unique commitment binding exogenous work 1:1 to a single `(pid, seq, text)` write."""
    return sha256(POST_WORK_TAG + pid + int(seq).to_bytes(8, "big") + sha256(text.encode("utf-8")))


def _leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits


def mine_post_work(pid: bytes, seq: int, text: str, min_zero_bits: int = 14, max_attempts: int = 5_000_000) -> dict:
    """Compute a single-use post-bound exogenous work proof (`qwg/post-work/1`)."""
    import hashlib as _hl
    ch = post_work_challenge(pid, seq, text)
    for nonce in range(max_attempts):
        dig = _hl.sha256(ch + nonce.to_bytes(8, "little")).digest()
        if _leading_zero_bits(dig) >= min_zero_bits:
            return {
                "schema": "qwg/post-work/1",
                "nonce": nonce,
                "min_zero_bits": int(min_zero_bits),
                "leading_zero_bits": _leading_zero_bits(dig),
                "work_hex": dig.hex(),
                "challenge": ch.hex(),
            }
    raise RuntimeError(f"post work did not meet {min_zero_bits} zero bits within {max_attempts} attempts")


def post_work_bits(pid: bytes, seq: int, text: str, proof: dict) -> int:
    """The leading zero bits a work proof for `(pid, seq, text)` reaches (-1: it is no proof)."""
    import hashlib as _hl
    if not isinstance(proof, dict) or proof.get("schema") != "qwg/post-work/1":
        return -1
    nonce = proof.get("nonce")
    if type(nonce) is not int or nonce < 0 or nonce >= (1 << 64):
        return -1
    return _leading_zero_bits(_hl.sha256(post_work_challenge(pid, seq, text) + nonce.to_bytes(8, "little")).digest())


def verify_post_work(pid: bytes, seq: int, text: str, proof: dict, min_zero_bits: int = 14) -> bool:
    """Verify a single-use post-bound exogenous work proof against `(pid, seq, text)`."""
    import hashlib as _hl
    if not isinstance(proof, dict) or proof.get("schema") != "qwg/post-work/1":
        return False
    nonce = proof.get("nonce")
    if type(nonce) is not int or nonce < 0 or nonce >= (1 << 64):
        return False
    ch = post_work_challenge(pid, seq, text)
    dig = _hl.sha256(ch + nonce.to_bytes(8, "little")).digest()
    # the nonce is the proof; "work_hex" is what its maker found, and must be that if it is given
    return _leading_zero_bits(dig) >= int(min_zero_bits) and str(proof.get("work_hex") or dig.hex()).lower() == dig.hex()


class SessionWriteBudget:
    """Duration-bounded write admission budget (closes permanently when the session ends).

    A write takes its place under the cap in two steps, because it is admitted before it is sent and the sending can
    fail (ord says no, the wallet is short): authorize() checks its work and holds a place for (pid, seq, text);
    record_post() settles it once the post is sent (the place is used, the challenge spent for good); release() gives
    the place back when it was not sent, and the same write, with the same work, is admitted again. A place counts
    against the cap from the moment it is held and is counted once: `used` is posts that were sent. One that is
    neither settled nor given back is held until the session ends.

    A caller that asks no work of a write may skip authorize(): can_post() before, record_post() after.
    """

    def __init__(self, *, max_posts: int = 4, ttl_sec: float = 600.0, min_work_bits: int = 0):
        self.max_posts = max(1, int(max_posts))
        self.ttl_sec = max(1.0, float(ttl_sec))
        self.min_work_bits = max(0, int(min_work_bits))
        self.opened_at = _time.monotonic()
        self.closed = False
        self.used = 0
        self._held: dict[str, None] = {}  # challenges of writes that were admitted and are not settled yet, the oldest first
        self._spent_challenges: set[str] = set()  # challenges of writes that were sent: never admitted again
        self._recorded: set[str] = set()  # ids of the posts that were counted (a post told of twice counts once)

    @property
    def posts_used(self) -> int:
        return self.used

    @property
    def held(self) -> int:
        """Places taken by writes that were admitted and are neither sent nor given back."""
        return len(self._held)

    def is_expired(self) -> bool:
        return (_time.monotonic() - self.opened_at) > self.ttl_sec

    def can_post(self) -> bool:
        if self.closed or self.is_expired():
            return False
        return self.used + len(self._held) < self.max_posts

    def record_post(self, post_id: str = "", pid: bytes | None = None, seq: int | None = None, text: str | None = None) -> None:
        """A post was sent. With (pid, seq, text) it settles the place authorize() held for that write; without, the
        place held longest (a caller that admits a write and then only says that a post went out: before places were
        held, that counted two for every post and a cap of 6 let 3 through); with no place held, it takes one.
        A post or a write that has been counted is not counted again."""
        post_id = str(post_id or "")
        if post_id and post_id in self._recorded:
            return
        ch_hex = post_work_challenge(pid, seq, text).hex() if pid is not None else next(iter(self._held), None)
        if post_id:
            self._recorded.add(post_id)
        if ch_hex is not None:
            if ch_hex in self._spent_challenges:
                return
            self._held.pop(ch_hex, None)
            self._spent_challenges.add(ch_hex)
        self.used += 1

    def release(self, pid: bytes, seq: int, text: str) -> None:
        """The write authorize() admitted was not sent: its place is free, and it may be admitted again."""
        self._held.pop(post_work_challenge(pid, seq, text).hex(), None)

    def remaining(self) -> int:
        if self.closed or self.is_expired():
            return 0
        return max(0, self.max_posts - self.used - len(self._held))

    def close(self) -> None:
        self.closed = True

    def authorize(self, pid: bytes, seq: int, text: str, proof: dict | None = None) -> tuple[bool, str]:
        """Admit one write: (True, "ok") and a place is held for it, or (False, why). Settle with record_post()
        or release()."""
        if self.closed:
            return False, "session write budget is closed"
        if (_time.monotonic() - self.opened_at) > self.ttl_sec:
            self.closed = True
            return False, "session write budget expired"
        ch_hex = post_work_challenge(pid, seq, text).hex()
        if ch_hex in self._spent_challenges:
            return False, "single-use post-work challenge already spent"
        if ch_hex in self._held:
            return True, "ok"  # the same write, asked again before it was settled: it has its place
        if self.used + len(self._held) >= self.max_posts:
            return False, f"session post cap reached ({self.used + len(self._held)}/{self.max_posts})"
        if self.min_work_bits > 0:
            if not proof or not verify_post_work(pid, seq, text, proof, self.min_work_bits):
                return False, f"missing or invalid post-bound work proof (requires >= {self.min_work_bits} zero bits)"
        self._held[ch_hex] = None
        return True, "ok"
