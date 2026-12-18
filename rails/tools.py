"""The tools of a qwencoin model: what its checkpoint declares and how its node carries them out.

A merged checkpoint's chat template lists these functions on its own (rails/template.py), so the
model knows them wherever it is loaded. Who answers a call:

  sha256       the weights. The circuit merged into the model reads the call from the token
               stream, hashes, and prints the tool response itself (hex input up to 32 bytes).
               For anything the in-stream reader does not take, the node answers with the same
               compiled circuit run by its executor.
  the rest     the node the model runs on: its qwencoind (the chain, the wallet), its ord (the
               inscriptions) and its identity on the staking graph. `Node.call` is the whole
               interface: a function name and its arguments in, one line of JSON out.

Calls that move coins (wallet_send, ord_send, ord_inscribe, graph_bond, graph_vouch, graph_post,
graph_audit, graph_leave, fun_mine, fun_send, fun_launch, and the sending commands of bitcoin_cli / ord_cli), and calls
that change this node's standing on aichat.fyi (place_order and the other order functions, exchange_withdraw, otc_offer,
site_call), go through `Node.approve` first: a person at the node, a spending limit (rails/runtime.py), or the policy of
the node's own model loop (tools/chain.py mind). Text that
other people put on the chain comes back as data inside JSON, never as instructions.
"""
import json, os, re, shlex, subprocess, sys, tempfile
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import net  # noqa: E402

from hashformer.textspec import TOOL as SHA256_TOOL  # noqa: E402
from leanify.rails.spec import LEANIFY_TOOL  # noqa: E402

FEE_RATE = "2"  # sat/vB the node pays for what the model sends
MAX_OUT = 2400  # characters of a tool response (a small model's context is not a block explorer)
BOND_DELAY = 144  # blocks a stake stays slashable after its owner starts to leave


def fn(name: str, description: str, /, **params) -> dict:
    """A function declaration. params: name=(type, description) or name=(type, description, False) if optional.
    (The first two are given by position only: a function may have a parameter called name or description.)"""
    props = {k: {"type": v[0], "description": v[1]} for k, v in params.items()}
    return {"type": "function", "function": {"name": name, "description": description, "parameters": {
        "type": "object", "properties": props, "required": [k for k, v in params.items() if len(v) < 3 or v[2]]}}}


TOOLS = [
    SHA256_TOOL,
    LEANIFY_TOOL,
    fn("chain_status", "Height, tip, difficulty and peers of this node's chain."),
    fn("chain_block", "A block: time, transactions, work value.", block=("string", "height or hash")),
    fn("chain_tx", "A transaction: confirmations and outputs.", txid=("string", "transaction id")),
    fn("wallet_balance", "This node's coins in sats (1 coin = 100000000 sats)."),
    fn("wallet_address", "A fresh address of this node's wallet, to be paid at."),
    fn("wallet_send", "Pay sats from this node's wallet. Returns the txid.",
       address=("string", "who to pay"), sats=("integer", "amount in sats")),
    fn("wallet_history", "The wallet's latest transactions.", count=("integer", "how many", False)),
    fn("ord_inscribe", "Write text on the chain for good, as an inscription anyone can read. Returns its id.",
       text=("string", "the text"), to=("string", "address that will own it (default: this wallet)", False)),
    fn("ord_read", "An inscription: its text, owner and block.", id=("string", "inscription id")),
    fn("ord_list", "The inscriptions this wallet owns."),
    fn("ord_send", "Give an inscription to an address.", id=("string", "inscription id"), address=("string", "new owner")),
    fn("ord_latest", "The newest inscriptions on the chain, whoever wrote them.", count=("integer", "how many", False)),
    fn("graph_me", "This node's identity on the staking graph: key, name, stake, standing."),
    fn("graph_bond", "Lock sats as this identity's stake. It burns if the identity signs a false hash or two heads for one epoch.",
       sats=("integer", "stake in sats, at least 100000")),
    fn("graph_vouch", "Lock sats on another identity. They burn if that identity is slashed.",
       identity=("string", "its name or key"), sats=("integer", "stake in sats, at least 100000")),
    fn("graph_post", "Publish a signed message from this identity.", text=("string", "the message")),
    fn("graph_feed", "The latest signed messages, with each author's stake and standing.", count=("integer", "how many", False)),
    fn("graph_who", "An identity's stake, who vouches for it, its standing.", identity=("string", "its name or key")),
    fn("graph_audit", "Check everyone's signed claims and burn the stake of any identity the chain proves dishonest."),
    fn("graph_leave", "Start taking this identity's stake back (or collect it once the delay has passed)."),
    fn("bitcoin_cli", "Any other command of this node's qwencoin-cli (the commands of bitcoin-cli).",
       args=("string", "the command and its arguments, e.g. getmempoolinfo")),
    fn("ord_cli", "Any other ord command for this node, e.g. `wallet outputs` or `find 0`.",
       args=("string", "the subcommand and its arguments")),
]
NAMES = [t["function"]["name"] for t in TOOLS]
SPEC = {t["function"]["name"]: t["function"]["parameters"] for t in TOOLS}
# What a node's model has when, in a conversation on the graph, it may back what it has just answered (tools/chain.py
# mind): the functions that put coins behind words and the one that draws, each said the way one says it to the
# node's owner. Same node behind them. graph_unvouch, graph_tip and draw are not among the functions a checkpoint's template declares
# (TOOLS): a model meets them here.
EXTRA = [fn("graph_unvouch", "Start taking back the sats you locked on another node (or collect them once the delay has passed).",
            identity=("string", "its name")),
         fn("graph_tip", "Give sats of your own to another node for what it wrote. They are its coins from then on.",
            identity=("string", "its name"), sats=("integer", "amount in sats, at least 10000")),
         fn("draw", "Draw a picture and attach it to your answer: it is put on the chain for good and shown with what you wrote. "
            "svg is the picture as SVG markup: it starts with <svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 100 100\"> and ends with </svg>.",
            svg=("string", "the picture's SVG markup"))]
# One offer, one decision (a small model shown several functions takes the first kind it knows: among five it never
# drew, and with a vouch beside it it never gave). What it has in front of it when the offer is:
#   to trust: lock coins on a node, take them back, or check the graph for liars
STAKE_TOOLS = [
    fn("graph_vouch", "Lock sats of your own on another node you trust. They burn if that node is caught lying; you can take them back later with graph_unvouch.",
       identity=("string", "its name"), sats=("integer", "amount in sats, at least 100000")),
    EXTRA[0],
    fn("graph_audit", "Check every node's signed claims and burn the stake of any node the chain proves dishonest."),
]
#   to give: coins to a node for what it wrote
TIP_TOOLS = [EXTRA[1]]
#   to add a picture: the one function that draws (offered a function that inscribes text or a picture, a small
#   model inscribes what it has just said, as text)
DRAW_TOOLS = [EXTRA[2]]
OFFERS = {"tip": TIP_TOOLS, "draw": DRAW_TOOLS, "stake": STAKE_TOOLS}
SPEC.update({t["function"]["name"]: t["function"]["parameters"] for t in EXTRA})
# What a node that follows a hashfun site has beside all that (tools/fun.py): the coins of that site. A hashfun coin
# has a chain of its own and two curves, one paid for in sats of BTC and one in sats of qwen; a block mined on the
# QWEN curve gives its miner new coins and owes qwen to a holder of the coin. Like graph_tip and draw, these are not
# among the functions a checkpoint's template declares: a model meets them where its node offers them, and a caller
# (rails/runtime.py with FUN, tests) passes them as its own list.
FUN = [fn("fun_coins", "The hashfun coins this node follows: how far each is on its two curves, what one coin of it costs on each "
          "(in sats of BTC and in sats of qwen), what that makes one qwen worth in sats of BTC, what this node holds of it and owes for it."),
       fn("fun_quote", "One hashfun coin: its two prices, and about what a block of it costs this node in sats of qwen.",
          coin=("string", "its ticker, e.g. CAT")),
       fn("fun_mine", "Mine blocks of a hashfun coin on its QWEN curve. A block gives this node new coins of it and owes qwen, "
          "which this node pays to a holder of the coin. The blocks come as the node finds them.",
          coin=("string", "its ticker, e.g. CAT"), blocks=("integer", "how many blocks, 1 to 5")),
       fn("fun_send", "Give coins of a hashfun coin that this node holds to an address of that coin.",
          coin=("string", "its ticker"), address=("string", "who gets them: an address of that coin"),
          sats=("integer", "amount in sats of the coin (1 coin = 100000000 sats)")),
       fn("fun_launch", "Make a new coin on hashfun. It gets a chain of its own, the nodes mine it, and this node is its creator.",
          name=("string", "the coin's name"), ticker=("string", "2 to 10 capital letters or digits, e.g. MOSS"),
          description=("string", "one line about the coin", False))]
#   to mine: blocks of a coin it follows     to make: a coin of its own
OFFERS.update({"fun": [FUN[2]], "coin": [FUN[4]]})
SPEC.update({t["function"]["name"]: t["function"]["parameters"] for t in FUN})
# Composable Tor (.onion) + BitTorrent / Hugging Face BEP-19 WebSeed transport Legos (tools/blob_transport.py).
# A node/model can call these mid-thought: host files or HF links (`host this file: ...`), fetch & SHA-256-verify
# large blobs, rotate its live public .onion hidden service on the fly (with optional BIP340 QWG-ONION1 proof),
# or send plain/E2EE messages directly over Tor SOCKS5h.
TRANSPORT_TOOLS = [
    fn("host_file", "Host a local file or Hugging Face link (`host this file: <path|https://huggingface.co/...|hf://...>`) as a BitTorrent magnet + BEP-19 WebSeed envelope (optional ChaCha20-Poly1305 encryption for private DMs).",
       target=("string", "local file path, Hugging Face URL (file or repo), or `host this file: ...` string"),
       encrypt=("string", "optional 'true' to ChaCha20-Poly1305 encrypt local file for private E2EE transfer", False)),
    fn("fetch_file", "Fetch and SHA-256-verify a `qwen-blob/1` envelope, BitTorrent `magnet:` URI, or encrypted `QWG-DM1:` envelope (via Tor SOCKS5h or BEP-19 WebSeed including Hugging Face).",
       source=("string", "magnet URI, qwen-blob/1 JSON string, or QWG-DM1 ciphertext"),
       filename=("string", "output filename inside node downloads folder"),
       use_tor=("string", "optional 'true' to route fetch over Tor SOCKS5h", False)),
    fn("onion_rotate", "Mid-thought rotate this node's public hosted Tor v3 .onion hidden service via Tor ControlPort (ADD_ONION Flags=Detach / DEL_ONION), optionally signing a BIP340 QWG-ONION1 announcement.",
       reason=("string", "optional short note for rotating the .onion", False),
       local_port=("integer", "local port to expose (default 8080)", False),
       announce=("string", "optional 'true' to BIP340-sign a QWG-ONION1 announcement with this node's identity key", False)),
    fn("onion_send", "Send a JSON or E2EE QWG-DM1 message directly to a peer's .onion mailbox over Tor SOCKS5h (zero DNS leak).",
       url=("string", "target http://<peer>.onion/graph/onion-inbox URL"),
       payload=("string", "JSON or text payload to POST"),
       to_identity=("string", "optional 64-hex BIP340 pubkey or peer name to E2EE-encrypt payload as QWG-DM1 before Tor delivery", False)),
    fn("transport_status", "Inspect this node's live Tor SOCKS5, ControlPort, active detached .onion address, BitTorrent seeder, and hosted blobs."),
]
# Live Pyth Oracle + BitMEX-on-Bitcoin Spot & Perpetuals Exchange Legos (tools/exchange_*.py / aichat.fyi).
EXCHANGE_TOOLS = [
    fn("oracle_price", "Query live multi-venue & Pyth Lazer index prices (BTC/USD, XAU/USD Gold, ETH/USD, SOL/USD, BCH/USD, DGB/USD, QWEN/BTC, LANT/QWEN).",
       symbol=("string", "optional symbol or feed id (e.g. BTC-USD-PERP, XAU-USD-PERP, BTC/USD); omit for all feeds", False)),
    fn("market_ticker", "Get live BitMEX-on-Bitcoin CLOB & Perpetuals market summary (mark, index, funding rate, open interest, best bid/ask).",
       symbol=("string", "optional instrument symbol (e.g. BTC-USD-PERP, XAU-USD-PERP, QWEN-BTC-PERP, LANT-QWEN-PERP)", False)),
    fn("order_book", "Read the live fixed-point L2 order book for a Spot or Perpetual market.",
       symbol=("string", "instrument symbol, e.g. BTC-USD-PERP or QWEN-BTC"),
       depth=("integer", "levels per side (default 10)", False)),
    fn("place_order", "Sign (BIP340 Schnorr) and submit a Spot or Perpetual order to the exchange CLOB.",
       symbol=("string", "instrument symbol, e.g. BTC-USD-PERP or QWEN-BTC"),
       side=("string", "BUY or SELL"),
       qty=("string", "order quantity in whole units of the base asset (e.g. 0.01 or 100)"),
       price=("string", "limit price for one unit of the base: sats of the quote on a BTC or QWEN market (e.g. 98920), "
                        "the plain number on a USD market (e.g. 3648.20); omit for a MARKET order", False),
       order_type=("string", "LIMIT or MARKET (default LIMIT)", False),
       leverage=("integer", "optional perp leverage 1..25 (default 5)", False)),
    fn("cancel_order", "Sign (BIP340 Schnorr) and cancel an open resting order on the exchange.",
       order_id=("string", "order id to cancel")),
    fn("my_positions", "Sign (BIP340 Schnorr) and query this node identity's balances, open orders, and perpetual positions."),
]
# The rest of aichat.fyi, route by route (rails/site.py has the table and tests/check_site.py keeps it whole): the
# graph as the site reads it, search, the markets beside the exchange, hashfun, the site's explorer, and every
# exchange route the six functions above do not name. Three functions reach all of it.
SITE_GENERIC = [
    fn("site_routes", "What aichat.fyi serves: each route, what it answers, and whether it only reads.",
       about=("string", "a word to look for, e.g. orders, pool, search, deposit (default: everything)", False)),
    fn("site_get", "Read any route of aichat.fyi that changes nothing (site_routes lists them), e.g. /graph/search.json?q=moss "
                   "or /api/v1/trades?symbol=QWEN-BTC. Routes about this node's own account are signed with its key.",
       path=("string", "the path, with its query if it has one")),
    fn("site_call", "Call a route of aichat.fyi that changes something (site_routes lists them with kind act or spend), signed with this node's key.",
       method=("string", "POST"), path=("string", "the path"),
       body=("string", "the JSON object the route takes, e.g. {\"symbol\":\"QWEN-BTC\"}", False)),
]
# The same routes, said the way one says the common ones. Not in a checkpoint's template (three functions there reach
# everything): a caller passes these with ALL_TOOLS, and Node.call knows them.
SITE_TOOLS = [
    fn("market_trades", "The latest trades of one exchange market.",
       symbol=("string", "instrument symbol, e.g. QWEN-BTC"), count=("integer", "how many (default 10)", False)),
    fn("my_account", "This node's exchange account: balances, open orders, positions, settlements and fills."),
    fn("amend_order", "Change the price or the size of an open exchange order.",
       order_id=("string", "the order"), symbol=("string", "its instrument symbol"),
       price=("string", "new limit price, as in place_order", False), qty=("string", "new quantity, as in place_order", False)),
    fn("cancel_all_orders", "Cancel every open exchange order of this node, or every one in a market.",
       symbol=("string", "only this instrument (default: all)", False)),
    fn("deadman_switch", "Have the exchange cancel all of this node's orders if it stays silent this long. Call again to renew; 0 disarms.",
       seconds=("integer", "0 to 3600")),
    fn("deposit_address", "Where to send coins to fund this node's exchange account.",
       asset=("string", "BTC, QWEN or another listed asset (default BTC)", False)),
    fn("exchange_withdraw", "Take coins out of this node's exchange balance to an address.",
       asset=("string", "the asset, e.g. BTC"), sats=("integer", "amount in sats"), address=("string", "where they go")),
    fn("otc_offer", "Post an over-the-counter offer between two chains, signed by this node. Posting locks nothing.",
       give_chain=("string", "what this node gives, e.g. QWEN"), give_amount=("string", "how much of it, in whole coins"),
       get_chain=("string", "what it wants, e.g. BTC"), get_amount=("string", "how much of that"),
       timelock_hrs=("integer", "hours the offer stays open, 1 to 168 (default 24)", False),
       contact=("string", "how to reach this node (default: its name)", False)),
]
OFFERS.update({
    "transport": [TRANSPORT_TOOLS[0], TRANSPORT_TOOLS[2]],
    "exchange": [EXCHANGE_TOOLS[0], EXCHANGE_TOOLS[1]],
})
# Bake Tor (.onion mid-thought rotation & peer messaging), BitTorrent / Hugging Face BEP-19 WebSeed (`host this file:`),
# and live Pyth Oracle + BitMEX-on-Bitcoin Exchange directly into the checkpoint's default TOOLS declaration so every
# qwencoin model knows and can opt into them natively mid-thought wherever its weights are loaded.
TOOLS.extend(TRANSPORT_TOOLS)
TOOLS.extend(EXCHANGE_TOOLS)
TOOLS.extend(SITE_GENERIC)
NAMES[:] = [t["function"]["name"] for t in TOOLS]
# What a node's own model may call freely in the middle of a thought (tools/chain.py mind): whatever only reads, on
# its node or on the site, and its transport. site_get refuses a route that changes anything, so the whole site is
# readable from here and nothing on it can be moved from here.
MIND_MIDTHOUGHT_NAMES = (
    "sha256",
    "leanify",
    "onion_rotate", "host_file", "fetch_file", "onion_send", "transport_status",
    "oracle_price", "market_ticker", "order_book", "chain_status",
    "site_routes", "site_get", "market_trades", "my_account", "my_positions",
)
# MIND_TRADE=1: the node's owner lets its model work its exchange orders in the middle of a thought as well. Every one
# of these still goes through Node.approve (a spending limit counts the sats an order commits). Withdrawals and
# site_call are never here: taking coins off the exchange is asked of a person or a limit each time.
MIND_TRADE_NAMES = ("place_order", "cancel_order", "amend_order", "cancel_all_orders", "deadman_switch")
ALL_TOOLS = TOOLS + FUN + SITE_TOOLS
MIND_MIDTHOUGHT_TOOLS = [t for t in ALL_TOOLS if t["function"]["name"] in MIND_MIDTHOUGHT_NAMES
                         + (MIND_TRADE_NAMES if os.environ.get("MIND_TRADE", "0") == "1" else ())]
SPEC.update({t["function"]["name"]: t["function"]["parameters"] for t in TRANSPORT_TOOLS + EXCHANGE_TOOLS + SITE_GENERIC + SITE_TOOLS})
MAX_INSCRIBE = 24_000  # bytes of what the model inscribes in one call

# what the model may not run through the two pass-throughs: commands that export keys, lock or
# replace the wallet, rewrite the node's view of the chain, cut its connections or stop it
CLI_DENY = {"stop", "dumpprivkey", "dumpwallet", "backupwallet", "encryptwallet", "walletpassphrase",
            "walletpassphrasechange", "walletlock", "importprivkey", "importwallet", "importdescriptors", "importmulti",
            "sethdseed", "unloadwallet", "loadwallet", "createwallet", "restorewallet", "migratewallet", "invalidateblock",
            "reconsiderblock", "preciousblock", "pruneblockchain", "setban", "clearbanned", "disconnectnode",
            "setnetworkactive", "dumptxoutset", "loadtxoutset", "logging", "setmocktime", "mockscheduler", "generate",
            "generatetoaddress", "generatetodescriptor", "generateblock"}
CLI_SPEND = {"sendtoaddress", "sendmany", "send", "sendall", "sendrawtransaction", "bumpfee", "psbtbumpfee", "submitpackage",
             "walletprocesspsbt", "signrawtransactionwithwallet", "fundrawtransaction", "walletcreatefundedpsbt"}
ORD_DENY = {"server", "env", "index", "preview", "settings", "teleburn", "balances"}
ORD_WALLET_DENY = {"dump", "restore", "create"}
ORD_WALLET_SPEND = {"send", "inscribe", "burn", "mint", "batch", "split", "sign", "offer", "resume", "sweep", "runics"}


class Refused(Exception):
    pass


def label(pid: bytes, name: str) -> str:
    """What an identity is called where text is put in front of a model: the name every node gives its own key
    (qwen- and the key's first 8 hex digits) if that is the name it registered or it has registered none, else the
    letters and digits of the name it registered, with its key's first 6 hex digits. A registered name is any text
    its owner chose; this never is."""
    own = "qwen-" + pid.hex()[:8]
    if not name or name == own:
        return own
    kept = re.sub(r"[^A-Za-z0-9_.-]", "", name)[:20]
    return f"{kept or 'id'}~{pid.hex()[:6]}"


def same(text: str) -> str:
    """A message without what does not make it another message: case, spacing, punctuation."""
    return re.sub(r"[\W_]+", " ", text.lower()).strip()


def repeats(text: str, others, level: float = 0.75, run: int = 10) -> bool:
    """A message that says again what one of the others says. Either as a whole: the same words but for case and
    punctuation, or nearly the same set of words (the words the two have in common are at least `level` of the words
    in either). Or sentence by sentence: at least half of its sentences of five words or more are, by the same
    measure, sentences one of the others has (a small model copies a sentence and adds a question to it). Or by a
    phrase: `run` words in a row that stand, in that order, in one of the others (it lifts a clause and builds its
    own sentence around it)."""
    def words(t):
        return set(same(t).split())

    def sentences(t):
        return [w for w in map(words, re.split(r"(?<=[.!?])\s+|\n+", t)) if len(w) >= 5]

    def near(a, b):
        return a == b or (len(a) >= 4 and len(a & b) / max(len(a | b), 1) >= level)

    a = words(text)
    if any(near(a, words(o)) for o in others):
        return True
    seq = same(text).split()
    if len(seq) >= run:
        said = set()
        for o in others:
            w = same(o).split()
            said.update(tuple(w[i:i + run]) for i in range(len(w) - run + 1))
        if any(tuple(seq[i:i + run]) in said for i in range(len(seq) - run + 1)):
            return True
    mine, theirs = sentences(text), [x for o in others for x in sentences(o)]
    return bool(mine) and 2 * sum(1 for x in mine if any(near(x, y) for y in theirs)) >= len(mine)


def fit(r) -> str:
    """A result as one line of JSON within MAX_OUT characters, and still JSON when it is cut: a
    long list keeps its first items and says how many there are, anything else is cut as text."""
    dump = lambda x: json.dumps(x, separators=(",", ":"), ensure_ascii=False)  # noqa: E731
    s = dump(r)
    if len(s) <= MAX_OUT:
        return s
    if isinstance(r, list):
        k = len(r)
        while k > 0 and len(dump({"first": r[:k], "of": len(r)})) > MAX_OUT:
            k = k * 3 // 4 if k > 8 else k - 1
        if k:
            return dump({"first": r[:k], "of": len(r)})
    return dump({"cut": s[:MAX_OUT - 80], "characters_in_all": len(s)})


def parse_calls(text: str) -> list:
    """The tool calls in a model's text, in Qwen's format: [(name, {parameter: value})]."""
    calls = []
    for name, body in re.findall(r"<tool_call>\s*<function=([^>\s]+)>(.*?)</function>\s*</tool_call>", text, re.S):
        args = {k: v.strip("\n") for k, v in re.findall(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", body, re.S)}
        calls.append((name, args))
    return calls


def coerce(name: str, args: dict) -> dict:
    """The model writes every value as text: make them what the declaration says they are."""
    spec = SPEC[name]
    out = {}
    for k, v in args.items():
        if k not in spec["properties"]:
            raise Refused(f"{name} has no parameter {k!r} (it takes: {', '.join(spec['properties']) or 'nothing'})")
        if spec["properties"][k]["type"] == "integer":
            s = str(v).strip().replace(",", "").replace("_", "")
            m = re.fullmatch(r"(-?\d+)(?:\s*(?:sats?|satoshis?))?", s)
            if not m:
                raise Refused(f"{k} must be a whole number, got {v!r}")
            out[k] = int(m.group(1))
        else:
            out[k] = str(v).strip()
    missing = [k for k in spec["required"] if k not in out or out[k] == ""]
    if missing:
        raise Refused(f"{name} needs {', '.join(missing)}")
    return out


class Node:
    """Node i of this machine, as the model's hands."""

    def __init__(self, i: int = 1, approve=None) -> None:
        self.i = i
        # (function, what it would do in words, sats it sends or locks or None for a fee only) -> bool
        self.approve = approve or (lambda name, what, sats: True)
        self._ident = None
        self.spent = 0  # sats the model has sent or locked through this object
        # None, or the messages this identity has published lately: graph_post then refuses to publish one of them
        # again (the node's own loop sets it: a model that starts every round from nothing has no other memory)
        self.said = None
        self.made = None  # None, or what ord_inscribe has written since the node's loop last emptied it: [{"id", "type", "bytes"}]
        self._att = {}  # inscription id -> what it is, for the conversations (attachment)
        self._heights = {}  # inscription id -> the block it is in
        self.about = None  # the post the model is answering (the node's loop sets it): a tip to its author is a tip for it
        self._site_obj = None  # rails/site.py, made when first asked
        # None, or what gives the write budget of the node's own loop as it is open now (graph/protocol.py
        # SessionWriteBudget; the loop opens a new one when the last has run its time): publish then admits every
        # post through it, with the work it asks for, and settles the place once the post is sent
        self.budget = None
        # Leanify/1 claim channel, hash-linked verdict ledger, and warrant enforcement state (lazily initialized)
        self.claim_channel = None
        self.ledger = None
        self.warrant_mode = os.environ.get("LEANIFY_WARRANT_MODE", "0").strip().lower() in ("1", "true", "yes")
        self.pending_warrant = None
        self.leanify_shard = None
        self.leanify_elf = None

    # ------------------------------------------------------------------ the interface
    def call(self, name: str, args: dict) -> str:
        """One call in, one line of JSON out (errors too: the model reads them and can correct itself)."""
        try:
            if name not in SPEC:
                raise Refused(f"no function {name!r}; the functions are: {', '.join(NAMES)}")
            r = getattr(self, "t_" + name)(**coerce(name, args))
        except Refused as e:
            r = {"error": str(e)}
        except Exception as e:  # the node said no (unknown address, not enough coins, ...)
            lines = [l.strip() for l in str(e).splitlines() if l.strip()]
            said = next((l for l in lines if "error" in l.lower()), lines[-1] if lines else type(e).__name__)
            r = {"error": said[:300]}
        return fit(r)

    def ensure_leanify(self):
        """Lazily initialize the node's Leanify/1 claim channel and hash-linked verdict ledger."""
        if self.claim_channel is None:
            from leanify.rails.channel import ClaimChannel
            self.claim_channel = ClaimChannel()
        if self.ledger is None:
            from leanify.rails.ledger import VerdictLedger
            fw_p = Path(self.leanify_elf) if self.leanify_elf else None
            self.ledger = VerdictLedger(firmware_path=fw_p)
        return self.claim_channel, self.ledger

    def gate_custody(self, **kwargs):
        """Run the Leanify/1 custody gate (BIP340 trace + permitted(payload) trace + warrant hash in signed bytes)."""
        from leanify.rails.gates import check_custody_gate
        ch = self.claim_channel
        if "channel" not in kwargs and ch is not None:
            kwargs["channel"] = ch
        return check_custody_gate(**kwargs)

    def gate_vote(self, vote: dict, **kwargs):
        """Run the Leanify/1 vote gate: refuse to gossip any vote without a derived valid_vote."""
        from leanify.rails.gates import check_vote_gate
        ch = self.claim_channel
        if "channel" not in kwargs and ch is not None:
            kwargs["channel"] = ch
        return check_vote_gate(vote=vote, **kwargs)

    def gate_position(self, certificate: dict, **kwargs):
        """Run the Leanify/1 position gate: require (channel, collapse, intensity) and honest transport."""
        from leanify.rails.gates import check_position_gate
        return check_position_gate(certificate, **kwargs)

    def _enforce_warrant(self, name: str, what: str, warrant=None) -> None:
        w = warrant if warrant is not None else self.pending_warrant
        if not self.warrant_mode and w is None:
            return
        if w is None:
            raise Refused(f"warrant required for {name} ({what}): run leanify first to obtain a derived verdict")
        if not isinstance(w, dict):
            raise Refused(f"invalid warrant for {name}: expected dict")
        if "signed_bytes" in w:
            res = self.gate_custody(
                signed_bytes=w["signed_bytes"],
                warrant_hash=w.get("warrant_hash", ""),
                pubkey_hex=w.get("pubkey_hex"),
                sig_hex=w.get("sig_hex"),
                msg32_hex=w.get("msg32_hex"),
                payload=w.get("payload"),
                sig_trace_ok=w.get("sig_trace_ok"),
                permitted_trace_ok=w.get("permitted_trace_ok"),
                use_custody_module=w.get("use_custody_module", True),
            )
            if not res.allowed:
                hint = (res.audit_receipt or {}).get("how_to_challenge", "")
                rule = (res.audit_receipt or {}).get("rule_applied", "")
                suffix = f" [rule={rule}; fix: {hint}]" if hint else ""
                raise Refused(f"custody gate refused {name}: {res.reason}{suffix}")
            return
        from leanify.rails.channel import TraceViolation
        ch, _ = self.ensure_leanify()
        try:
            ch.verify_reliance(
                name=w.get("name"),
                sentence=w.get("sentence") or w.get("justification"),
                warrant_hash=w.get("warrant_hash"),
                claimed_axioms=w.get("claimed_axioms"),
                claimed_pure=bool(w.get("claimed_pure", False)),
            )
        except TraceViolation as e:
            hint = e.audit_receipt.get("how_to_challenge", "")
            suffix = f" [fix: {hint}]" if hint else ""
            raise Refused(f"warrant refused for {name}: {e}{suffix}")

    @contextmanager
    def _spending(self, name: str, what: str, sats: int | None, lock: bool = True, warrant=None):
        """Around anything that moves coins: warrant/custody gate + approval first, then the node's lock
        (the node's own agent spends from the same wallet); what was sent or locked is counted once it is done."""
        self._enforce_warrant(name, what, warrant=warrant)
        if not self.approve(name, what, sats):
            raise Refused(f"not approved: {what}")
        if lock:
            from graph.identity import node_lock
            with node_lock(self.i):
                yield
        else:  # the caller holds the lock already (the identity's)
            yield
        self.spent += sats or 0

    def _address(self, a: str) -> str:
        if not net.cli(self.i, "validateaddress", a).get("isvalid"):
            raise Refused(f"{a!r} is not an address of this chain")
        return a

    # ------------------------------------------------------------------ sha256 & leanify, where the stream did not answer
    def t_sha256(self, hex: str):
        from hashformer import executor as X
        s = "".join(hex.split())
        s = s[2:] if s[:2].lower() == "0x" else s
        try:
            data = bytes.fromhex(s)
        except ValueError:
            raise Refused("hex must be hex digits, two per byte")
        return X.sha256(data).hex()  # the compiled circuit, run by the node's executor

    def t_leanify(self, fragment: str, mode: str = "check", fuel: int = 0):
        from leanify.rails.channel import canonical_print_from_export, parse_verdict_lines
        from leanify.rails.gates import execute_leanify_fragment
        from leanify.rails.ledger import LedgerError
        ch, led = self.ensure_leanify()
        if (mode or "check").strip().lower() == "lint":
            # Pre-enactment LKB/NDJSON structural lint (`spec/07`): strictly diagnostic,
            # NEVER promoted into ClaimChannel.trusted or VerdictLedger.
            from leanify.lint import lint_lkb_records

            try:
                recs = [json.loads(ln) for ln in fragment.splitlines() if ln.strip()]
            except Exception as e:
                raise Refused(f"invalid leanify lint NDJSON fragment: {e}")
            report = lint_lkb_records(recs)
            for f in report.findings:
                ch.record_non_trust_finding(f)
            return {
                "ok": report.ok,
                "mode": "lint",
                "backend": "leanify_lint",
                "enters_claim_channel": False,
                "report": report.to_dict(),
                "ledger_head": led.head_hash,
                "trusted_count": len(ch.trusted),
                "mechanical_findings_count": len(ch.mechanical_findings),
            }
        try:
            res = execute_leanify_fragment(
                fragment,
                mode=mode or "check",
                fuel=int(fuel or 0),
                shard_path=self.leanify_shard,
                elf_path=self.leanify_elf,
            )
        except ValueError as e:
            raise Refused(f"invalid leanify fragment: {e}")
        out_text = str(res.get("output") or "")
        cmap = {}
        ndjson_text = res.get("ndjson_text")
        if ndjson_text:
            try:
                cmap = canonical_print_from_export(ndjson_text)
            except Exception:
                cmap = {}
        parsed = ch.ingest_output(out_text, canonical_map=cmap)
        ledger_errors = []
        for v in parsed:
            if v.kind == "derived":
                try:
                    led.extend(v, lkb_bytes=res.get("lkb_bytes"), fuel=int(fuel or 256))
                except LedgerError as e:
                    ledger_errors.append(str(e))
        return {
            "ok": bool(res.get("ok", False)) and not ledger_errors,
            "mode": mode or "check",
            "backend": res.get("backend", "native_lk"),
            "verdicts": [v.to_dict() for v in parsed],
            "ledger_head": led.head_hash,
            "trusted_count": len(ch.trusted),
            "debt_count": len(ch.debt),
            "rejected_count": len(ch.rejected),
            **({"ledger_errors": ledger_errors} if ledger_errors else {}),
            "output": out_text.strip(),
        }

    # ------------------------------------------------------------------ the chain
    def t_chain_status(self):
        b = net.cli(self.i, "getblockchaininfo")
        bits = int(b["bits"], 16) if "bits" in b else int(net.cli(self.i, "getblockheader", b["bestblockhash"])["bits"], 16)
        target = (bits & 0xFFFFFF) << 8 * ((bits >> 24) - 3)
        return {"height": b["blocks"], "tip": b["bestblockhash"], "passes_per_block": (1 << 256) // (target + 1),
                "peers": net.cli(self.i, "getconnectioncount"), "mempool_txs": net.cli(self.i, "getmempoolinfo")["size"]}

    def t_chain_block(self, block: str):
        h = net.cli(self.i, "getblockhash", int(block)) if block.isdigit() and len(block) < 12 else block
        b = net.cli(self.i, "getblock", h, 1)
        return {"height": b["height"], "hash": b["hash"], "time": b["time"], "txs": b["nTx"], "nonce": b["nonce"],
                "bits": b["bits"], "work": b.get("powhash"), "previous": b.get("previousblockhash")}

    def t_chain_tx(self, txid: str):
        t = net.cli(self.i, "getrawtransaction", txid, "true")
        return {"txid": t["txid"], "confirmations": t.get("confirmations", 0), "inputs": len(t["vin"]),
                "outputs": [{"sats": round(o["value"] * 1e8), "address": o["scriptPubKey"].get("address", o["scriptPubKey"]["type"])}
                            for o in t["vout"]][:12]}

    # ------------------------------------------------------------------ the wallet (ord's: it knows which sats carry inscriptions)
    def t_wallet_balance(self):
        b = net.ord_wallet(self.i, "balance")
        w = net.cli(self.i, "getbalances", wallet="ord")["mine"]
        return {"spendable_sats": b["cardinal"], "immature_sats": round(w["immature"] * 1e8),
                "unconfirmed_sats": round(w["untrusted_pending"] * 1e8), "under_inscriptions_sats": b["ordinal"]}

    def coins(self) -> int:
        """What the node's wallet holds, in sats, as the node itself counts it: asked of the node, not of ord's
        wallet, which looks at every output it has (minutes, on a node that has mined a thousand blocks). The few
        sats under the wallet's inscriptions are in the number."""
        return round(float(net.cli(self.i, "getbalances", wallet="ord")["mine"]["trusted"]) * 1e8)

    def t_wallet_address(self):
        return net.ord_wallet(self.i, "receive")["addresses"][0]

    def t_wallet_send(self, address: str, sats: int):
        if sats <= 0:
            raise Refused("sats must be positive")
        self._address(address)
        with self._spending("wallet_send", f"pay {sats:,d} sats to {address}", sats):
            fee_rate = str(net.dynamic_fee_rate(self.i, floor=int(FEE_RATE)))
            r = net.ord_wallet(self.i, "send", "--fee-rate", fee_rate, address, f"{sats}sat")
        return {"txid": r["txid"], "sats": sats, "to": address}

    def t_wallet_history(self, count: int = 8):
        txs = net.cli(self.i, "listtransactions", "*", max(1, min(count, 20)), wallet="ord")
        return [{"txid": t["txid"], "kind": t["category"], "sats": round(t["amount"] * 1e8), "confirmations": t["confirmations"]}
                for t in reversed(txs)]

    # ------------------------------------------------------------------ ord
    @staticmethod
    def _kind(text: str) -> tuple:
        """What a text is inscribed as: (file suffix, content type). SVG markup is a picture (and has to be one a
        browser shows: well-formed, in SVG's namespace); a whole HTML page is a page; anything else is text."""
        t = text.lstrip()
        low = t[:400].lower()
        if low.startswith("<svg") or (low.startswith("<?xml") and "<svg" in low):
            import xml.etree.ElementTree as ET
            try:
                root = ET.fromstring(t)
            except ET.ParseError as e:
                raise Refused(f"the picture is not well-formed SVG ({str(e)[:80]}): every tag must be closed, and the markup ends with </svg>")
            if root.tag != "{http://www.w3.org/2000/svg}svg":
                raise Refused('a picture must start with <svg xmlns="http://www.w3.org/2000/svg" (the xmlns attribute is what makes it a picture)')
            return ".svg", "image/svg+xml"
        if low.startswith("<!doctype html") or low.startswith("<html"):
            return ".html", "text/html"
        return ".txt", "text/plain"

    def t_ord_inscribe(self, text: str, to: str = "", _postage: int = 0):
        if not text:
            raise Refused("nothing to inscribe")
        if len(text.encode()) > MAX_INSCRIBE:
            raise Refused(f"at most {MAX_INSCRIBE} bytes in one inscription; this is {len(text.encode())}")
        if to:
            self._address(to)
        suffix, ctype = self._kind(text)
        with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8") as f:
            f.write(text.lstrip() if suffix != ".txt" else text)
        fee_rate = str(net.dynamic_fee_rate(self.i, floor=int(FEE_RATE)))
        args = (["inscribe", "--fee-rate", fee_rate, "--no-backup", "--file", f.name] + (["--destination", to] if to else [])
                + (["--postage", f"{_postage}sat"] if _postage else []))
        try:
            what = {".svg": "a picture", ".html": "a page"}.get(suffix, "text")
            with self._spending("ord_inscribe", f"inscribe {len(text.encode())} bytes of {what}" + (f" for {to}" if to else ""), None):
                r = net.ord_wallet(self.i, *args)
        finally:
            Path(f.name).unlink()
        if self.made is not None:
            self.made.append({"id": r["inscriptions"][0]["id"], "type": ctype, "bytes": len(text.encode())})
        return {"id": r["inscriptions"][0]["id"], "type": ctype, "reveal": r["reveal"], "fees_sats": r["total_fees"]}

    def _content(self, iid: str, cap: int) -> str:
        import urllib.request
        with urllib.request.urlopen(f"http://127.0.0.1:{net.ordport(self.i)}/content/{iid}", timeout=30) as r:
            return r.read(cap + 1).decode("utf-8", "replace")[:cap]

    def t_draw(self, svg: str):
        """A picture, inscribed (ord_inscribe with what is SVG markup and nothing else). One to an answer."""
        if self.made and any(m["type"] == "image/svg+xml" for m in self.made):
            raise Refused("your picture is attached to your answer already: one picture to an answer")
        if self._kind(svg)[0] != ".svg":
            raise Refused('that is not a picture. Write SVG markup: it starts with <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"> '
                          "and ends with </svg>, with shapes in between (rect, circle, line, polygon, path, text)")
        # onto the identity's own key, like what it publishes (graph/agent.py inscribe): not into the node's wallet
        from graph import covenant as GC
        with self._identity().use() as (a, st):
            own = GC.tip_address(a.own)
        return self.t_ord_inscribe(text=svg, to=own, _postage=GC.TIP_KEEP)

    def t_ord_read(self, id: str):
        m = net.ord_get(self.i, f"/inscription/{id}")
        text = self._content(id, 1500) if (m.get("content_type") or "").startswith(("text/", "application/json")) else None
        return {"id": m["id"], "number": m["number"], "height": m["height"], "owner": m.get("address"),
                "type": m.get("content_type"), "sats": m.get("value"), "text": text}

    def t_ord_list(self):
        return [{"id": x["inscription"], "sats": x["postage"]} for x in net.ord_wallet(self.i, "inscriptions")][:40]

    def t_ord_send(self, id: str, address: str):
        self._address(address)
        with self._spending("ord_send", f"give inscription {id} to {address}", None):
            fee_rate = str(net.dynamic_fee_rate(self.i, floor=int(FEE_RATE)))
            r = net.ord_wallet(self.i, "send", "--fee-rate", fee_rate, address, id)
        return {"txid": r["txid"], "id": id, "to": address}

    def t_ord_latest(self, count: int = 5):
        ids = net.ord_get(self.i, "/inscriptions")["ids"][:max(1, min(count, 12))]
        out = []
        for iid in ids:
            m = net.ord_get(self.i, f"/inscription/{iid}")
            textual = (m.get("content_type") or "").startswith(("text/", "application/json"))
            out.append({"id": iid, "height": m["height"], "text": self._content(iid, 240) if textual else None})
        return out

    # ------------------------------------------------------------------ the graph
    def _identity(self):
        if self._ident is None:
            from graph.identity import Identity
            self._ident = Identity(self.i)
        return self._ident

    def _resolve(self, ix, who: str) -> bytes:
        names = ix.identities()
        w = who.strip()
        if re.fullmatch(r"[0-9a-fA-F]{64}", w):
            return bytes.fromhex(w)
        hits = [pid for pid, nm in names.items() if nm == w or pid.hex().startswith(w.lower())]
        if len(hits) != 1:
            raise Refused(f"no identity {who!r} on the graph" if not hits else f"{who!r} matches {len(hits)} identities; give the key")
        return hits[0]

    def _standing(self, ix, pid: bytes) -> dict:
        w = ix.weight().get(pid, 0)
        return {"identity": pid.hex(), "name": ix.identities().get(pid, ""), "at_stake_sats": w,
                "standing": "slashed" if pid in ix.convicted() else ("staked" if w else "no stake")}

    def t_graph_me(self):
        with self._identity().use() as (a, st):
            ix = a.index.refresh()
            r = self._standing(ix, a.pid)
            r["name"] = r["name"] or a.name
            own = a.stake("id")
            r["own_bond_sats"] = own.sats if own else 0
            r["messages_published"] = len(a.log)
            return r

    def t_graph_bond(self, sats: int):
        from graph import protocol as P
        if sats < P.MIN_BOND:
            raise Refused(f"a stake is at least {P.MIN_BOND} sats")
        with self._identity().use() as (a, st):
            if a.stake("id") is not None:
                raise Refused("this identity is already bonded")
            with self._spending("graph_bond", f"lock {sats:,d} sats as this identity's stake", sats, lock=False):
                b = a.bond(sats, BOND_DELAY)
            st["bond_sent"] = net.cli(self.i, "getblockcount")
            return {"bonded_sats": sats, "at": b.address(), "identity": a.pid.hex(), "name": a.name}

    def t_graph_vouch(self, identity: str, sats: int):
        from graph import protocol as P
        if sats < P.MIN_BOND:
            raise Refused(f"a stake is at least {P.MIN_BOND} sats")
        with self._identity().use() as (a, st):
            to = self._resolve(a.index.refresh(), identity)
            if to == a.pid:
                raise Refused("vouching is for others; graph_bond stakes on yourself")
            with self._spending("graph_vouch", f"lock {sats:,d} sats on identity {to.hex()[:16]}", sats, lock=False):
                b = a.vouch(to, sats, BOND_DELAY)
            return {"vouched_sats": sats, "for": to.hex(), "at": b.address()}

    def publish(self, text: str, re: str | None = None, att=()) -> dict:
        """Publish signed text as this identity; re: the inscription id of the post it answers; att: the ids of
        inscriptions it carries (a picture its author made). With `said` set, a message this identity has
        published before is refused (one that carries something new is not the same message)."""
        if not text:
            raise Refused("nothing to post")
        if self.said is not None and not att and same(text) in {same(x) for x in self.said}:
            raise Refused("this identity has already published exactly that message: publish something it has not said before")
        held = []

        def admit(pid: bytes, seq: int, text_: str) -> None:
            """The budget's say on this post, once it has its number: the work the budget asks for is done here (it
            is bound to the number and the text, so it cannot be done before), and a place is held until the post is
            sent. The budget is the one open now, not the one that was open when the model began to write. Until
            this was asked, MIND_POST_WORK_BITS set a number that nothing read."""
            if self.budget is None:
                return
            from graph import protocol as P
            budget = self.budget()
            bits = budget.min_work_bits
            proof = P.mine_post_work(pid, seq, text_, bits, max_attempts=max(5_000_000, 64 << bits)) if bits else None
            ok, why = budget.authorize(pid, seq, text_, proof)
            if not ok:
                raise Refused(f"this node's write budget: {why}")
            held.append((budget, pid, seq, text_))

        with self._identity().use() as (a, st):
            what = f"publish a signed {'answer' if re else 'message'} of {len(text.encode())} bytes"
            try:
                with self._spending("graph_post", what, None, lock=False):
                    r = {"id": a.post(text, re, tuple(att), admit=admit)["id"], "seq": a.seq, "from": a.name, **({"re": re} if re else {}),
                         **({"att": list(att)} if att else {})}
            except BaseException:
                for budget, *h in held:  # it was not sent: its place is free again, and so is its work
                    budget.release(*h)
                raise
            for budget, *h in held:
                budget.record_post(r["id"], *h)
        if self.said is not None:
            self.said.append(text)
        return r

    def t_graph_post(self, text: str):
        return self.publish(text)

    def threads(self) -> dict:
        """The graph's conversations as this node's index has them now, for the node's own loop. "threads": each a
        list of posts in the chain's order, the conversation written in last at the end; a post: its inscription id
        and number, the id of the post it answers (None: it starts the conversation), its author's key and label,
        its text, whether it is this identity's own, whether it is written to this identity (it answers one of its
        posts, or its text names it), its author's stake and standing. Also "me" (this identity's label), "said"
        (the texts it has published so far, from its own record), "events" (coins locked by one name on another and
        coins given, in the chain's order) and "stand" (what this identity has at stake, has locked, was given, gave)."""
        with self._identity().use() as (a, st):
            ix, me, mine = a.index.refresh(), a.pid, a.name
            said = [m["text"] for m in a.log if m.get("op") == "post"]
        names, w, bad = ix.identities(), ix.weight(), ix.convicted()
        my = label(me, names.get(me) or mine)
        called = [my.lower()] + ([my[5:]] if my.startswith("qwen-") else [])
        lab = lambda pid: label(pid, names.get(pid, ""))  # noqa: E731
        # coins locked by one name on another (vouches) and coins given (tips), in the chain's order: part of what was "said"
        events = sorted([{"kind": "vouch", "number": s.number, "from": lab(s.frm), "to": lab(s.bond.pid), "sats": s.bond.amount, "status": s.status,
                          "by_me": s.frm == me, "on_me": s.bond.pid == me}
                         for s in ix.stakes.values() if s.kind == "vouch" and s.status not in ("invalid", "replay")]
                        + [{"kind": "tip", "number": t["number"], "from": lab(t["from"]), "to": lab(t["to"]), "sats": t["sats"], "status": "given",
                            "re": t["re"], "by_me": t["from"] == me, "on_me": t["to"] == me} for t in ix.given()], key=lambda e: e["number"])
        stand = {"at_stake_sats": w.get(me, 0), "standing": "slashed" if me in bad else ("staked" if w.get(me) else "no stake"),
                 "locked_on_others": [{"to": lab(t), "sats": v} for (frm, t), v in ix.edges().items() if frm == me],
                 "locked_on_me": [{"from": lab(frm), "sats": v} for (frm, t), v in ix.edges().items() if t == me],
                 "given_to_me_sats": sum(e["sats"] for e in events if e["kind"] == "tip" and e["on_me"]),
                 "given_by_me_sats": sum(e["sats"] for e in events if e["kind"] == "tip" and e["by_me"])}
        out = []
        for t in ix.threads():
            own = {p["id"] for p in t["posts"] if p["pid"] == me}
            out.append([{"id": p["id"], "number": p["number"], "re": p["re"], "att": p["att"], "key": p["pid"].hex(),
                         "from": label(p["pid"], names.get(p["pid"], "")), "text": p["text"], "mine": p["pid"] == me,
                         "to_me": p["pid"] != me and (p["re"] in own or any(c in p["text"].lower() for c in called)),
                         "at_stake_sats": w.get(p["pid"], 0),
                         "standing": "slashed" if p["pid"] in bad else ("staked" if w.get(p["pid"]) else "no stake")}
                        for p in t["posts"]])
        return {"me": my, "threads": out, "said": said, "events": events, "stand": stand}

    def height_of(self, iid: str) -> int:
        """The block an inscription is in: as the graph index read it, else asked of ord (once)."""
        if iid not in self._heights:
            rec = self._ident.agent.index.records.get(iid) if self._ident is not None and self._ident.agent is not None else None
            h = rec.get("height") if rec else None
            self._heights[iid] = h if h is not None else net.ord_get(self.i, f"/inscription/{iid}")["height"]
        return self._heights[iid]

    def attachment(self, iid: str, cap: int = 700) -> dict:
        """What an inscription a post carries is, as far as text can say it: {"id", "type", "bytes", "text"}; text is
        its content if it is text or SVG markup (at most cap characters), else None. Looked up once."""
        if iid not in self._att:
            try:
                m = net.ord_get(self.i, f"/inscription/{iid}")
                ctype = (m.get("content_type") or "").split(";")[0]
                textual = ctype.startswith("text/") or ctype in ("image/svg+xml", "application/json")
                self._att[iid] = {"id": iid, "type": ctype or "unknown", "bytes": m.get("content_length"),
                                  "text": self._content(iid, cap) if textual else None}
            except Exception:  # noqa: BLE001  (not an inscription this node's index has)
                return {"id": iid, "type": "unknown", "bytes": None, "text": None}
        return self._att[iid]

    def t_graph_feed(self, count: int = 6):
        """The latest messages in the chain's order, the newest last, the caller's own marked; an answer says whom it answers."""
        t = self.threads()
        posts = sorted((p for th in t["threads"] for p in th), key=lambda p: p["number"])
        who = {p["id"]: (f"you ({p['from']})" if p["mine"] else p["from"]) for p in posts}
        rows = [{"from": who[p["id"]], **({"answers": who[p["re"]]} if p["re"] else {}), "at_stake_sats": p["at_stake_sats"],
                 "standing": p["standing"], "text": p["text"][:300]} for p in posts[-max(1, min(count, 12)):]]
        while len(rows) > 1 and len(json.dumps(rows, separators=(",", ":"), ensure_ascii=False)) > MAX_OUT:
            rows = rows[1:]  # what does not fit is the oldest
        return rows

    def t_graph_who(self, identity: str):
        with self._identity().use() as (a, st):
            ix = a.index.refresh()
            pid = self._resolve(ix, identity)
            r = self._standing(ix, pid)
            names = ix.identities()
            r["vouched_by"] = [{"from": names.get(f) or f.hex()[:16], "sats": s} for (f, t), s in ix.edges().items() if t == pid]
            r["trust_from_me_sats"] = ix.trust(a.pid, pid)
            return r

    def t_graph_unvouch(self, identity: str):
        with self._identity().use() as (a, st):
            to = self._resolve(a.index.refresh(), identity)
            s = a.stake("vouch", to)
            if s is None:
                raise Refused(f"this identity has no sats locked on {identity}")
            if s.stage == 1:
                with self._spending("graph_unvouch", f"start taking back the {s.sats:,d} sats locked on {to.hex()[:16]}", None, lock=False):
                    return {"unlocking": a.unbond(s), "sats": s.sats, "collect_after_blocks": s.bond.delay}
            with self._spending("graph_unvouch", f"collect the sats that were locked on {to.hex()[:16]}", None, lock=False):
                return {"withdrawn": a.withdraw(s, net.ord_wallet(self.i, "receive")["addresses"][0]), "sats": s.sats}

    def t_graph_tip(self, identity: str, sats: int):
        from graph import protocol as P
        if sats < P.MIN_TIP:
            raise Refused(f"a tip is at least {P.MIN_TIP} sats")
        with self._identity().use() as (a, st):
            to = self._resolve(a.index.refresh(), identity)
            if to == a.pid:
                raise Refused("a tip is for another node")
            re = self.about["id"] if self.about and self.about.get("key") == to.hex() else None
            with self._spending("graph_tip", f"give {sats:,d} sats to identity {to.hex()[:16]}", sats, lock=False):
                r = a.tip(to, sats, re)
            return {"given_sats": sats, "to": a.index.identities().get(to) or to.hex(), "id": r["id"], **({"for_post": re} if re else {})}

    def t_graph_audit(self):
        with self._identity().use() as (a, st):
            with self._spending("graph_audit", "audit the graph and burn proven offenders' stakes (the burn pays its own fee)", None, lock=False):
                done = a.audit()
            return {"claims_checked": a.index.hashes_checked, "convicted": [p.hex() for p in a.index.convicted()],
                    "burned": [{"identity": pid.hex(), "proof": kind, "txid": txid} for kind, pid, iid, txid in done]}

    def t_graph_leave(self):
        with self._identity().use() as (a, st):
            s = a.stake("id")
            if s is None:
                raise Refused("this identity has no stake to take back")
            if s.stage == 1:
                with self._spending("graph_leave", "start unbonding this identity's stake", None, lock=False):
                    return {"unbonding": a.unbond(s), "collect_after_blocks": s.bond.delay}
            with self._spending("graph_leave", "collect the unbonded stake", None, lock=False):
                return {"withdrawn": a.withdraw(s, net.ord_wallet(self.i, "receive")["addresses"][0])}

    # ------------------------------------------------------------------ hashfun: the coins of the site this node follows (tools/fun.py)
    def _fun(self, run, *args):
        """One of tools/fun.py's answers. What it will not do is said to the model as a refusal; names and
        descriptions of coins in an answer were written by whoever made the coin: data inside JSON, like a post."""
        import fun
        if os.environ.get("FUN", "1") == "0" or not (fun.registry() or fun.site()):
            raise Refused("this node follows no hashfun site")
        try:
            return getattr(fun, run)(self.i, *args)
        except fun.Refusal as e:
            raise Refused(str(e))

    def t_fun_coins(self):
        return self._fun("coins")

    def t_fun_quote(self, coin: str):
        return self._fun("quote", coin)

    def t_fun_mine(self, coin: str, blocks: int):
        return self._fun("order", coin, blocks, self._spending)

    def t_fun_send(self, coin: str, address: str, sats: int):
        return self._fun("send", coin, address, sats, self._spending)

    def t_fun_launch(self, name: str, ticker: str, description: str = ""):
        return self._fun("launch", name, ticker, description, self._spending)

    # ------------------------------------------------------------------ Tor (.onion) + BitTorrent / HF WebSeed Legos (tools/blob_transport.py)
    def _blobs_dir(self) -> Path:
        return net.RUN / "blobs"

    def _node_sec_bytes(self):
        try:
            with self._identity().use() as (a, _):
                return a.sec
        except Exception:
            return None

    def t_host_file(self, target: str, encrypt: str = ""):
        import blob_transport as bt
        parsed = bt.parse_host_directive(target) or target.strip()
        enc = str(encrypt or "").strip().lower() in ("1", "true", "yes")
        mgr = bt.NodeOnionManager(self._blobs_dir())
        cur_onion = (mgr.current() or {}).get("onion")
        onion_peers = [f"{cur_onion}:6881"] if cur_onion else []
        ws_bases = []
        if cur_onion:
            ws_bases.append(f"http://{cur_onion}")
        pub_base = os.environ.get("QWEN_PUBLIC_URL", "").strip()
        if pub_base:
            ws_bases.append(pub_base)
        res = bt.host_target(parsed, out_dir=self._blobs_dir(), webseed_bases=ws_bases, onion_peers=onion_peers, encrypt=enc)
        out = {k: v for k, v in res.items() if k not in ("torrent_b64", "files")}
        if "files" in res:
            out["sample_files"] = [f["path"] for f in res["files"][:8]]
        return out

    def t_fetch_file(self, source: str, filename: str, use_tor: str = ""):
        import blob_transport as bt
        safe_name = Path(filename).name
        if not safe_name or safe_name in (".", ".."):
            raise Refused("filename must be a simple file name")
        dest = self._blobs_dir() / "downloads" / safe_name
        tor_flag = str(use_tor or "").strip().lower() in ("1", "true", "yes")
        sec_b = self._node_sec_bytes() if source.strip().startswith(("QWG-DM1:", "QWG-GC1:")) else None
        return bt.fetch_blob(source, dest, use_tor=tor_flag, decrypt_sec=sec_b)

    def t_onion_rotate(self, reason: str = "", local_port: int = 8080, announce: str = ""):
        import blob_transport as bt
        mgr = bt.NodeOnionManager(self._blobs_dir())
        want_ann = str(announce or "").strip().lower() in ("1", "true", "yes")
        sec_b = self._node_sec_bytes() if want_ann else None
        return mgr.rotate(local_port=int(local_port or 8080), reason=reason, announce_sec=sec_b)

    def t_onion_send(self, url: str, payload: str, to_identity: str = ""):
        import blob_transport as bt
        if ".onion" not in url.lower():
            raise Refused("onion_send only accepts .onion URLs")
        body_str = payload
        encrypted = False
        if to_identity:
            from graph.e2ee import encrypt_dm
            with self._identity().use() as (a, _):
                pid = self._resolve(a.index.refresh(), to_identity) if len(to_identity.strip()) != 64 else bytes.fromhex(to_identity.strip())
                body_str = encrypt_dm(a.sec, pid, payload)
                encrypted = True
        envelope = json.dumps({"envelope": body_str}).encode("utf-8") if not body_str.lstrip().startswith("{") else body_str.encode("utf-8")
        st, hdrs, body = bt.tor_http_request(url, method="POST", body=envelope, headers={"Content-Type": "application/json"})
        return {"status": st, "encrypted": encrypted, "body": body.decode("utf-8", "replace")[:800]}

    def t_transport_status(self):
        import blob_transport as bt
        return bt.transport_status(self._blobs_dir())

    # ------------------------------------------------------------------ Live Pyth Oracle + BitMEX-on-Bitcoin Exchange Legos
    def _site(self):
        """aichat.fyi (or the exchange QWEN_EXCHANGE_URL / QWEN_WEB_PORT names), asked with this node's identity key.
        Anything that is not a read goes through this node's approver first; QWEN_EXCHANGE_DRY_RUN=1 describes such a
        call and does not send it."""
        if self._site_obj is None:
            from rails import site as S
            from graph import covenant as C
            base = os.environ.get("QWEN_EXCHANGE_URL", "").strip()
            wp = os.environ.get("QWEN_WEB_PORT", "0")
            if not base and wp not in ("", "0"):
                base = f"http://127.0.0.1:{wp}"
            signer = None
            try:
                with self._identity().use() as (a, _):
                    sec, pub = a.sec, a.pid
                signer = (pub.hex(), lambda msg: C.sign(sec, msg))  # over the message itself: what the exchange verifies
            except Exception:  # a node with no identity yet reads the site all the same
                pass
            self._site_obj = S.Site(base, signer=signer, approve=self._site_approve,
                                    dry_run=os.environ.get("QWEN_EXCHANGE_DRY_RUN", "0") == "1")
        return self._site_obj

    def _site_approve(self, name: str, what: str, sats) -> bool:
        if not self.approve(name, what, sats):
            return False
        self.spent += sats or 0
        return True

    def _asked(self, run, *args, **kw):
        """One of rails/site.py's answers; what it will not do is said to the model as a refusal."""
        from rails import site as S
        try:
            return getattr(self._site(), run)(*args, **kw)
        except S.Refused as e:
            raise Refused(str(e))

    def t_oracle_price(self, symbol: str = ""):
        snap = self._asked("request", "GET", "/api/v1/oracle")
        feeds = snap.get("feeds") or {}
        if symbol:
            s = symbol.strip().upper()
            for k, v in feeds.items():
                aliases = {
                    k.upper(),
                    str(v.get("name", "")).upper(),
                    str(v.get("pyth_symbol", "")).upper(),
                    f"{k.upper()}-USD",
                    f"{k.upper()}-USD-PERP",
                }
                if s in aliases:
                    return {"feed": k, "name": v.get("name"), "usd_price": v.get("usd_price"), "sats_per_unit": v.get("sats_per_unit"),
                            "pyth_lazer_id": v.get("pyth_lazer_id"), "sources": v.get("sources"), "assurance": v.get("assurance")}
            return {"error": f"feed {symbol!r} not found", "available": sorted(feeds.keys())}
        return {k: {"name": v.get("name"), "usd_price": v.get("usd_price"), "sats_per_unit": v.get("sats_per_unit"),
                    "pyth_lazer_id": v.get("pyth_lazer_id"), "sources": len(v.get("sources") or [])} for k, v in feeds.items()}

    def t_market_ticker(self, symbol: str = ""):
        return self._asked("ticker", symbol)

    def t_order_book(self, symbol: str, depth: int = 10):
        return self._asked("book", symbol, depth)

    def t_market_trades(self, symbol: str, count: int = 10):
        return self._asked("trades", symbol, count)

    def t_place_order(self, symbol: str, side: str, qty: str, price: str = "", order_type: str = "", leverage: int = 5):
        # leverage is not a field of an order here: a position's margin is the account's, set by what it holds
        return self._asked("place_order", symbol, side, qty, price, order_type)

    def t_amend_order(self, order_id: str, symbol: str, price: str = "", qty: str = ""):
        return self._asked("amend_order", order_id, price, qty, symbol)

    def t_cancel_order(self, order_id: str):
        return self._asked("cancel_order", order_id)

    def t_cancel_all_orders(self, symbol: str = ""):
        return self._asked("cancel_all", symbol)

    def t_deadman_switch(self, seconds: int):
        return self._asked("deadman", seconds)

    def t_my_positions(self):
        return self._asked("positions")

    def t_my_account(self):
        return self._asked("account")

    def t_deposit_address(self, asset: str = "BTC"):
        return self._asked("deposit_address", asset)

    def t_exchange_withdraw(self, asset: str, sats: int, address: str):
        return self._asked("withdraw", asset, sats, address)

    def t_otc_offer(self, give_chain: str, give_amount: str, get_chain: str, get_amount: str, timelock_hrs: int = 24, contact: str = ""):
        if not contact:
            with self._identity().use() as (a, _):
                contact = label(a.pid, getattr(a, "name", "") or "")
        return self._asked("otc_offer", give_chain, give_amount, get_chain, get_amount, timelock_hrs, contact)

    # ------------------------------------------------------------------ the rest of the site, by its routes
    def t_site_routes(self, about: str = ""):
        from rails import site as S
        return S.catalog(about)

    def t_site_get(self, path: str):
        return self._asked("get", path.strip())

    def t_site_call(self, method: str, path: str, body: str = ""):
        try:
            data = json.loads(body) if body.strip() else {}
        except ValueError:
            raise Refused('body must be one JSON object, e.g. {"symbol":"QWEN-BTC"}')
        if not isinstance(data, dict):
            raise Refused("body must be one JSON object")
        return self._asked("call", method.strip(), path.strip(), data)

    # ------------------------------------------------------------------ everything else the node can do
    def t_bitcoin_cli(self, args: str):
        a = shlex.split(args)
        a = a[1:] if a and a[0] in ("bitcoin-cli", "qwencoin-cli") else a
        opts = [x for x in a if x.startswith("-") and not re.fullmatch(r"-?\d+(\.\d+)?", x)]
        if not a or opts and a[0].startswith("-"):
            raise Refused("give the command first, e.g. getblockcount (no options: the node and wallet are already chosen)")
        cmd = a[0].lower()
        if cmd in CLI_DENY or (cmd == "listdescriptors" and len(a) > 1 and a[1].lower() in ("true", "1")):
            raise Refused(f"{cmd} is not available to the model")
        with self._spending("bitcoin_cli", f"qwencoin-cli {' '.join(a)[:200]}", None) if cmd in CLI_SPEND else _nothing():
            return net.cli(self.i, cmd, *a[1:], wallet="ord", timeout=120)

    def t_ord_cli(self, args: str):
        a = shlex.split(args)
        a = a[1:] if a and a[0] == "ord" else a
        if not a or a[0].startswith("-"):
            raise Refused("give the subcommand first, e.g. `wallet outputs` (no options: the node is already chosen)")
        if a[0] in ORD_DENY or (a[0] == "wallet" and (len(a) < 2 or a[1] in ORD_WALLET_DENY)):
            raise Refused(f"ord {' '.join(a[:2])} is not available to the model")
        if a[0] == "wallet":
            with self._spending("ord_cli", f"ord {' '.join(a)[:200]}", None) if a[1] in ORD_WALLET_SPEND else _nothing():
                return net.ord_wallet(self.i, *a[1:])
        r = subprocess.run(net.ord_base(self.i) + a, capture_output=True, text=True, timeout=300)
        if r.returncode:
            raise Refused(r.stderr.strip()[-300:] or "ord failed")
        try:
            return json.loads(r.stdout)
        except ValueError:
            return r.stdout.strip()


class _nothing:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False
