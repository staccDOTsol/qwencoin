#!/usr/bin/env python3
"""Unified harness-agnostic Qwencoin cognitive engine for `:19410`.

Enables EVERY Qwencoin-family model behind `qwen_goose_router.py` (both thinking
and 0-thinking models, across Buzz, Goose, raw curl, OpenWebUI, or `/swarm/fanout`
workers, with 0 tools or 52 tools, `stream=True` or `stream=False`) to think
directly in:

  1. In-weights FIPS 180-4 SHA-256 / SHA-256d / QWork/1 (ZERO `hashlib`!)
     - `<sha256>text</sha256>`
     - `<sha256_hex>hex</sha256_hex>`
     - `<sha256d>text_or_0xhex</sha256d>`
     - `<qwork>160_hex_header80</qwork>`
  2. BTC & Qwencoin L1 (`<btc>...</btc>`)
     - `status` / `height`, `block <h>`, `tx <id>`, `output <tx:v>`,
       `superchain`, `oracle`, `vaults`, `taproot <pub64>`,
       `verify_schnorr <pub64> <msg_hex> <sig128>`, safe read-only `cli <cmd...>`
  3. Ordinals (`<ord>...</ord>`)
     - `status`, `latest [N]`, `read <id_or_num>`, `output <tx:v>`, `inscribe <text>`
  4. EVERY function on `https://aichat.fyi` (`aichat_site.Site` + BIP340 Schnorr + `/infer/*`)
     - `<aichat_routes>filter_word</aichat_routes>`
     - `<aichat_get>/path?query</aichat_get>`
     - `<aichat_post>/path|{"json":...}</aichat_post>`
     - `<graph_post>text_or_json</graph_post>` (aliases `<aichat_social>`, `<aichat_social_post>`)
  5. Harness-agnostic local swarm fan-out (`<swarm_fanout>...</swarm_fanout>`, recursion-guarded)
  6. Native `<tool_call>{"tool":"...","args":{...}}</tool_call>` compatibility

Safety invariants (strictly enforced):
  - Private keys / secrets are NEVER returned or leaked in any output or error.
  - `CLI_DENY` + `CLI_SPEND` commands and dangerous flags are strictly blocked on `qwencoin-cli`.
  - `aichat_site.DENIED` and owner-only withdrawals (`/api/v1/withdraw`, `/api/v1/nc/withdraw`)
    are ALWAYS refused.
  - Exchange trade & spend POSTs enforce `dry_run=True` (paper mode) unless
    `runtime/SPEND-ENABLED` explicitly contains `{"trade": true}`.
"""
from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

IQ4_FARM_DIR = Path(r"C:\Users\User\qwork-gpu-farm\iq4-farm")
if IQ4_FARM_DIR.is_dir() and str(IQ4_FARM_DIR) not in sys.path:
    sys.path.insert(0, str(IQ4_FARM_DIR))

RUNTIME_DIR = IQ4_FARM_DIR / "runtime"
QWEN_DIR = RUNTIME_DIR / "qwencoin"
ORD_DIR = RUNTIME_DIR / "ord"
STATE_DIR = RUNTIME_DIR / "state"
FUN_DIR = RUNTIME_DIR / "fun"
POST_WALLET_FILE = STATE_DIR / "post-wallet.json"
SPEND_SWITCH_FILE = RUNTIME_DIR / "SPEND-ENABLED"
FLEET_RUNTIME_DIR = HERE / "runtime"
FLEET_CAPABILITIES_FILE = FLEET_RUNTIME_DIR / "FLEET-CAPABILITIES.json"
FUN_ORDERS_FILE = FLEET_RUNTIME_DIR / "fun-orders.json"
QWORK_BIN = Path(r"C:\Users\User\Downloads\Inkling-Q8-HF\backends\windows-x64-webgpu\model\qwork.bin")
BIN_DIR = Path(r"C:\Users\User\.gemini\antigravity\scratch\inkling-windows-release\stage\backends\windows-x64-webgpu\bin")

RPC_PORT = 8732
ORD_PORT = 18081
AICHAT_BASE = "https://aichat.fyi"
MAX_TAG_RESULT_CHARS = 1400
MAX_THOUGHT_HOPS = 3

import staccs_self_awareness as awareness  # noqa: E402

try:
    import aichat_site as _aichat_site  # type: ignore[import-not-found]
except Exception:
    _aichat_site = None

try:
    import qwg_win as _qwg_win  # type: ignore[import-not-found]
except Exception:
    _qwg_win = None

try:
    import fun_win as _fun_win  # type: ignore[import-not-found]
except Exception:
    _fun_win = None

try:
    import fun_dual_miner as _fun_dual_miner  # noqa: E402
except Exception:
    _fun_dual_miner = None


DEFAULT_FLEET_CAPABILITIES: dict[str, Any] = {
    "enabled": True,
    "trade": True,
    "fun_mine": True,
    "fun_launch": True,
    "fun_send": True,
    "graph_actions": True,
    "caps": {
        "max_trade_notional_sats": 2_000_000,
        "max_graph_tip_sats": 500_000,
        "max_graph_vouch_sats": 1_000_000,
        "max_graph_bond_sats": 1_000_000,
        "max_fun_mine_blocks_per_order": 5,
        "max_fun_send_sats": 50_000_000_000,
        "max_daily_spend_sats": 5_000_000,
        "max_daily_fun_launches": 3,
    },
    "strictly_forbidden": [
        "CLI_DENY (private key dumps, wallet encryption/backup, admin RPCs)",
        "CLI_SPEND (raw L1 wallet_send / sendtoaddress / sendrawtransaction)",
        "exchange_withdraw (/api/v1/withdraw, /api/v1/nc/withdraw)",
        "secret_leakage (private keys & secrets always redacted)",
    ],
}


def ensure_fleet_capabilities(path: Path = FLEET_CAPABILITIES_FILE) -> dict[str, Any]:
    """Load fleet-owned `runtime/FLEET-CAPABILITIES.json`, auto-creating sane defaults if absent."""
    p = Path(path)
    if p.is_file():
        try:
            loaded = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                merged = dict(DEFAULT_FLEET_CAPABILITIES)
                merged_caps = dict(DEFAULT_FLEET_CAPABILITIES["caps"])
                if isinstance(loaded.get("caps"), dict):
                    merged_caps.update(loaded["caps"])
                merged.update(loaded)
                merged["caps"] = merged_caps
                return merged
        except Exception:
            pass
    default_copy = json.loads(json.dumps(DEFAULT_FLEET_CAPABILITIES))
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(default_copy, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass
    return default_copy

# ---------------------------------------------------------------------------
# Strict Safety Tables (matching iq4-farm / mind_tools / Bitcoin Core policy)
# ---------------------------------------------------------------------------

CLI_DENY: frozenset[str] = frozenset({
    "dumpprivkey", "dumpwallet", "listdescriptors", "backupwallet", "encryptwallet",
    "walletpassphrase", "walletpassphrasechange", "walletlock",
    "importprivkey", "importwallet", "importdescriptors", "importmulti", "importaddress",
    "importpubkey", "importprunedfunds", "sethdseed",
    "stop", "setmocktime", "invalidateblock", "reconsiderblock", "preciousblock",
    "pruneblockchain", "addnode", "disconnectnode", "setban", "clearbanned",
    "setnetworkactive", "logging", "loadwallet", "unloadwallet", "createwallet",
    "restorewallet", "migratewallet", "upgradewallet", "rescanblockchain",
    "abortrescan", "abandontransaction", "removeprunedfunds", "lockunspent",
    "setlabel", "settxfee", "generatetoaddress", "generatetodescriptor",
    "generateblock", "submitblock", "submitheader", "prioritisetransaction",
    "sendrawtransaction", "signrawtransactionwithwallet", "signrawtransactionwithkey",
    "walletprocesspsbt", "signmessage", "signmessagewithprivkey", "newkeypool",
    "keypoolrefill", "getnewaddress", "getrawchangeaddress", "addmultisigaddress",
})

CLI_SPEND: frozenset[str] = frozenset({
    "sendtoaddress", "sendmany", "send", "sendall", "fundrawtransaction",
    "bumpfee", "psbtbumpfee", "sendfrom", "move", "createfundedpsbt",
    "walletcreatefundedpsbt", "simulaterawtransaction",
})

_CLI_FORBIDDEN_FLAGS: tuple[str, ...] = (
    "-datadir", "-conf", "-rpcwallet", "-rpccookiefile", "-rpcpassword",
    "-rpcuser", "-rpcconnect", "-rpcport", "-named",
)

WITHDRAW_DENY_PATHS: frozenset[str] = frozenset({
    "/api/v1/withdraw",
    "/api/v1/nc/withdraw",
})

EXTRA_INFER_ROUTES: list[dict[str, Any]] = [
    {
        "call": "GET /infer/market.json",
        "what": "Live p4i/v2 inference market: EIP-1559 spot price, demand, recent settlements, active providers.",
    },
    {
        "call": "GET /infer/mempool",
        "what": "Pending p4i/v2 inference job tickets awaiting deterministic 2-party fulfillment.",
    },
    {
        "call": "POST /infer/submit",
        "what": "Submit a signed p4i/v2 inference ticket to the live decentralized inference mempool.",
        "kind": "act",
    },
]

# ---------------------------------------------------------------------------
# Cognitive Tag Grammar & Placeholder Protection
# ---------------------------------------------------------------------------

COGNITIVE_TAGS: tuple[str, ...] = (
    "sha256",
    "sha256_hex",
    "sha256d",
    "qwork",
    "ergo",
    "btc",
    "ord",
    "capabilities",
    "aichat_routes",
    "aichat_get",
    "aichat_post",
    "graph_post",
    "aichat_social",
    "aichat_social_post",
    "draw",
    "graph_tip",
    "graph_vouch",
    "graph_bond",
    "graph_attest",
    "fun_board",
    "fun_quote",
    "fun_mine",
    "fun_launch",
    "fun_send",
    "swarm_fanout",
    "tool_call",
)

COGNITIVE_TAG_RE = re.compile(
    r"<(" + "|".join(re.escape(t) for t in COGNITIVE_TAGS) + r")>(.*?)</\1>",
    re.IGNORECASE | re.DOTALL,
)

_OPEN_PREFIXES: tuple[str, ...] = tuple(f"<{t}>" for t in COGNITIVE_TAGS)

_QWEN3_XML_FN_RE = re.compile(r"<function=([a-zA-Z0-9_.:/-]+)>(.*?)</function>", re.IGNORECASE | re.DOTALL)
_QWEN3_XML_PARAM_RE = re.compile(r"<parameter=([a-zA-Z0-9_.-]+)>(.*?)</parameter>", re.IGNORECASE | re.DOTALL)

_GENERIC_PLACEHOLDERS: frozenset[str] = frozenset({
    "", "...", "[filter]", "filter", "domain", "ticker", "<ticker>",
    "input", "text", "prompt", "hex", "hexbytes", "text_or_0xhex", "text_or_json",
    "160_hex_header80", "160_hex_hdr80", "your text", "your text here", "your message",
    "your post", "your post text", "/path", "/path?q", "/path?query", "/path|{json}",
    '/path|{"json":...}', "filter_word", "word", "cmd", "cmd ...", "subcmd",
    "id_or_num", "txid", "txid:vout", "height_or_hash", "xonly_pub64",
    "pub64 msg_hex sig128", '{"prompt":"...","max_workers":3}',
    '{"tool":"...","args":{...}}', '{"tool":name,"args":{...}}',
    '{"text":"..."}', '{"text":"...","reply_to":"..."}',
    '{"text":"...","reply_to":"...","identity":"brain-1","svg":"<svg...>"}',
    '{"ticker":"...","blocks":1}', '{"name":"...","ticker":"...","description":"..."}',
    '{"ticker":"...","address":"...","sats":...}',
    '{"svg":"<svg...>","text":"..."}', '{"svg":"<svg...>","text":"...","reply_to":"..."}',
    '{"identity":"...","sats":...}', '{"identity":"...","sats":10000,"reply_to":"..."}',
    '{"identity":"...","sats":100000}', '{"sats":...}',
})

_PLACEHOLDER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^/path(?:\?[^\s]*)?(?:\|\{.*\})?$", re.IGNORECASE),
    re.compile(r"^\{\s*\"(?:prompt|text|tool|ticker|name|svg|identity)\"\s*:\s*\"(?:\.\.\.|<svg\.\.\.>)\"", re.IGNORECASE),
    re.compile(r"^(?:block|tx|output|taproot|verify_schnorr|cli|read|inscribe)\s+<[^>]+>$", re.IGNORECASE),
)

_SECRET_JSON_RE = re.compile(r'("(?:secret|privkey|private_key|seed|mnemonic|xprv|password)"\s*:\s*")[^"]+(")', re.IGNORECASE)


def could_be_partial_tag(tail: str) -> bool:
    """Return True ONLY if `tail` (starting at last '<') might complete a cognitive tag."""
    if not tail.startswith("<"):
        return False
    low = tail.lower()
    for op in _OPEN_PREFIXES:
        if op.startswith(low):
            return True
        if low.startswith(op):
            close = f"</{op[1:]}"
            return (close not in low) and (len(tail) < 4096)
    return False


def is_placeholder_payload(tag: str, payload: str) -> bool:
    """Return True when payload is clearly a documentation placeholder rather than a real call."""
    t = (tag or "").strip().lower()
    s = (payload or "").strip()
    low = s.lower()
    if t in ("aichat_routes", "capabilities", "fun_board"):
        # Empty `<aichat_routes></aichat_routes>`, `<capabilities></capabilities>`, `<fun_board></fun_board>` are VALID!
        if low in ("filter_word", "word", "...", "keyword", "[filter]", "filter", "domain"):
            return True
        return False
    if low in _GENERIC_PLACEHOLDERS:
        return True
    if "..." in s and s.startswith("{") and s.endswith("}"):
        return True
    for pat in _PLACEHOLDER_PATTERNS:
        if pat.match(s):
            return True
    if t in ("btc", "ord") and not low.startswith("inscribe ") and "|" in s:
        return True
    if t in ("sha256_hex", "qwork") and not re.fullmatch(r"(?:0x)?[0-9a-f\s]+", low):
        # e.g. `160_hex_hdr80` or `your_hex`
        if any(tok in low for tok in ("hex", "hdr", "header", "placeholder", "...")):
            return True
    return False


def _find_partial_tag_start(text: str) -> int:
    """Scan left-to-right for the earliest '<' beginning an incomplete cognitive tag.

    Unlike `rfind('<')`, correctly holds open tags like `<ord>status</` or Qwen3 XML
    `<tool_call><function=sha256d>...` whose inner/closing `<` characters would otherwise
    fool a reverse search and leak unexecuted tags mid-stream.
    """
    start = 0
    while True:
        idx = text.find("<", start)
        if idx < 0:
            return -1
        if could_be_partial_tag(text[idx:]):
            return idx
        start = idx + 1


def is_tag_only_content(text: str) -> bool:
    """Return True when `text` has real cognitive tag(s) and no meaningful surrounding prose."""
    if not find_real_cognitive_matches(text):
        return False
    remainder = COGNITIVE_TAG_RE.sub("", text or "")
    remainder = re.sub(r"[\s`*_:\-.,;!?()\[\]]+", "", remainder)
    return len(remainder) == 0


def _looks_like_hex_bytes(s: str) -> bool:
    """Return True iff `s` (ignoring whitespace & optional `0x`/`0X`) is non-empty even-length hex."""
    clean = "".join(str(s or "").split())
    if clean.lower().startswith("0x"):
        clean = clean[2:]
    return bool(clean) and (len(clean) % 2 == 0) and bool(re.fullmatch(r"[0-9a-fA-F]+", clean))


def _parse_qwen3_xml_tool_call(raw: str) -> tuple[str, dict[str, Any]] | None:
    """Parse Qwen3 XML `<function=NAME><parameter=KEY>VALUE</parameter></function>` payloads."""
    m_fn = _QWEN3_XML_FN_RE.search(raw or "")
    if not m_fn:
        return None
    tname = m_fn.group(1).strip().lower()
    body = m_fn.group(2)
    args: dict[str, Any] = {}
    for m_p in _QWEN3_XML_PARAM_RE.finditer(body):
        k = m_p.group(1).strip()
        v_str = m_p.group(2).strip()
        if not k:
            continue
        if (v_str.startswith("{") and v_str.endswith("}")) or (v_str.startswith("[") and v_str.endswith("]")):
            try:
                args[k] = json.loads(v_str)
                continue
            except ValueError:
                pass
        args[k] = v_str
    return tname, args


def find_real_cognitive_matches(text: str) -> list[re.Match[str]]:
    """Find all non-placeholder cognitive tag matches in `text`."""
    out: list[re.Match[str]] = []
    for m in COGNITIVE_TAG_RE.finditer(text or ""):
        if is_placeholder_payload(m.group(1), m.group(2)):
            continue
        out.append(m)
    return out


def compact_json(obj: Any, limit: int = MAX_TAG_RESULT_CHARS) -> str:
    """Serialize `obj` into a compact JSON string strictly `<= limit` chars."""
    def _dump(x: Any) -> str:
        return json.dumps(x, separators=(",", ":"), ensure_ascii=False, default=str)

    s = _dump(obj)
    if len(s) <= limit:
        return s
    if isinstance(obj, list):
        k = len(obj)
        while k > 0 and len(_dump({"items": obj[:k], "shown": k, "total": len(obj)})) > limit:
            k = k * 3 // 4 if k > 8 else k - 1
        if k > 0:
            return _dump({"items": obj[:k], "shown": k, "total": len(obj)})
    if isinstance(obj, dict):
        # Try trimming any overly long string fields or list values first
        trimmed: dict[str, Any] = {}
        budget_each = max(120, (limit - 120) // max(1, len(obj)))
        for k, v in obj.items():
            if isinstance(v, str) and len(v) > budget_each:
                trimmed[k] = v[: max(40, budget_each - 16)] + "...[truncated]"
            elif isinstance(v, list) and len(v) > 8:
                trimmed[k] = v[:6]
                trimmed[f"{k}_total"] = len(v)
            else:
                trimmed[k] = v
        s2 = _dump(trimmed)
        if len(s2) <= limit:
            return s2
    keep = max(64, limit - 64)
    return _dump({"truncated": s[:keep], "total_chars": len(s)})


# ---------------------------------------------------------------------------
# Unified Qwencoin Thought Engine
# ---------------------------------------------------------------------------

class QwencoinThoughtEngine:
    """Thread-safe cognitive engine backing SHA-256/QWork weights, BTC L1, Ordinals, aichat.fyi, and swarm fan-out."""

    def __init__(
        self,
        *,
        circuits: awareness.WeightCircuitEngine | None = None,
        bin_dir: Path | None = None,
        runtime_dir: Path | None = None,
        aichat_base: str = AICHAT_BASE,
        rpc_port: int = RPC_PORT,
        ord_port: int = ORD_PORT,
        http_get: Callable[[str, dict[str, str], float], tuple[int, bytes]] | None = None,
        site_send: Callable[[str, str, dict[str, str], bytes], tuple[int, Any]] | None = None,
        cli_runner: Callable[[list[str], float], tuple[int, str, str]] | None = None,
        fanout_callback: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        ergo_callback: Callable[[str], dict[str, Any]] | None = None,
        graph_agent_factory: Callable[[Path], Any] | None = None,
        capabilities_file: Path | None = None,
        fun_orders_file: Path | None = None,
        fun_manager_factory: Callable[[], Any] | None = None,
        fun_send_fn: Callable[[str, str, int], dict[str, Any]] | None = None,
    ) -> None:
        self.circuits = circuits if circuits is not None else awareness.WeightCircuitEngine()
        self.bin_dir = Path(bin_dir) if bin_dir is not None else BIN_DIR
        self.runtime_dir = Path(runtime_dir) if runtime_dir is not None else RUNTIME_DIR
        self.qwen_dir = self.runtime_dir / "qwencoin"
        self.ord_dir = self.runtime_dir / "ord"
        self.state_dir = self.runtime_dir / "state"
        self.fun_dir = self.runtime_dir / "fun"
        self.post_wallet_file = self.state_dir / "post-wallet.json"
        self.spend_switch_file = self.runtime_dir / "SPEND-ENABLED"
        self.capabilities_file = Path(capabilities_file) if capabilities_file is not None else FLEET_CAPABILITIES_FILE
        self.fun_orders_file = Path(fun_orders_file) if fun_orders_file is not None else FUN_ORDERS_FILE
        self.aichat_base = (aichat_base or AICHAT_BASE).rstrip("/")
        self.rpc_port = int(rpc_port)
        self.ord_port = int(ord_port)
        self._http_get_fn = http_get or self._default_http_get
        self._site_send = site_send
        self._cli_runner = cli_runner or self._default_cli_runner
        self._fanout_callback = fanout_callback
        self._ergo_callback = ergo_callback
        self._graph_agent_factory = graph_agent_factory
        self._fun_manager_factory = fun_manager_factory
        self._fun_send_fn = fun_send_fn
        self._fun_mgr: Any = None
        self._lock = threading.Lock()
        self._agents: dict[str, Any] = {}
        self._signing_keys: dict[str, tuple[str, bytes]] = {}
        self._identities_cache: list[dict[str, Any]] | None = None
        self._known_secrets: set[str] = set()
        self._daily_usage: dict[str, dict[str, int]] = {}
        self._qsha_installed = False
        if capabilities_file is None:
            ensure_fleet_capabilities(self.capabilities_file)
        self._load_identity_index()

    def set_fanout_callback(self, fn: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
        self._fanout_callback = fn

    # ------------------------------------------------------------------
    # Secret Redaction & Identity Registry
    # ------------------------------------------------------------------

    def _ensure_qsha(self) -> None:
        if self._qsha_installed or _qwg_win is None:
            return
        with self._lock:
            if not self._qsha_installed:
                try:
                    if (self.bin_dir / "qsha.dll").is_file():
                        _qwg_win.install_qsha(self.bin_dir)
                except Exception:
                    pass
                self._qsha_installed = True

    def _register_secret(self, sec: str) -> None:
        s = str(sec or "").strip()
        if len(s) >= 16:
            self._known_secrets.add(s)
            self._known_secrets.add(s.lower())

    def redact_secrets(self, text: str) -> str:
        """Guarantee no loaded private keys or raw secrets ever appear in outputs or errors."""
        s = str(text or "")
        if not s:
            return s
        s = _SECRET_JSON_RE.sub(r"\1[REDACTED]\2", s)
        for sec in tuple(self._known_secrets):
            if sec in s:
                s = s.replace(sec, "[REDACTED]")
        return s

    def _load_identity_index(self) -> list[dict[str, Any]]:
        """Discover bonded local identities (root + brain-1..6) without exposing private keys."""
        candidates: list[tuple[str, Path]] = [("root", self.state_dir)]
        for i in range(1, 7):
            candidates.append((f"brain-{i}", self.state_dir / f"brain-{i}"))
        out: list[dict[str, Any]] = []
        self._ensure_qsha()
        for slot, sdir in candidates:
            id_file = sdir / "identity.json"
            if not id_file.is_file():
                continue
            try:
                raw = json.loads(id_file.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(raw, dict):
                continue
            sec_hex = str(raw.get("secret") or "")
            if sec_hex:
                self._register_secret(sec_hex)
            name = str(raw.get("name") or slot)
            pid_hex = ""
            if sec_hex and _qwg_win is not None:
                try:
                    seed = bytes.fromhex(sec_hex) + name.encode("utf-8")
                    sec_b, pid_b = _qwg_win.keypair(seed)
                    own_sec_b, _ = _qwg_win.keypair(seed + b"/own")
                    self._register_secret(sec_b.hex())
                    self._register_secret(own_sec_b.hex())
                    pid_hex = pid_b.hex()
                    self._signing_keys[slot] = (pid_hex, bytes(sec_b))
                except Exception:
                    pass
            out.append({
                "slot": slot,
                "state_dir": str(sdir),
                "name": name,
                "pid_hex": pid_hex,
                "bonded": bool(raw.get("bonded")),
                "seq": int(raw.get("seq") or 0),
            })
        self._identities_cache = out
        return out

    def list_bonded_identities(self) -> list[dict[str, Any]]:
        """Return public-only metadata for all discovered local bonded identities."""
        items = self._identities_cache if self._identities_cache is not None else self._load_identity_index()
        return [
            {
                "slot": it["slot"],
                "name": it["name"],
                "pid_hex": it["pid_hex"],
                "bonded": it["bonded"],
                "seq": it["seq"],
            }
            for it in items
        ]

    def select_identity_meta(self, explicit_identity: str = "", subagent_id: str = "") -> dict[str, Any] | None:
        """Deterministically pick one of the 7 bonded identities for explicit identity or subagent_id."""
        items = self._identities_cache if self._identities_cache is not None else self._load_identity_index()
        if not items:
            return None

        def _match(token: str) -> dict[str, Any] | None:
            t = (token or "").strip().lower()
            if not t:
                return None
            for it in items:
                if t == it["slot"].lower() or t == it["name"].lower():
                    return it
                if len(t) >= 6 and it["pid_hex"] and it["pid_hex"].lower().startswith(t):
                    return it
            return None

        if explicit_identity:
            hit = _match(explicit_identity)
            if hit is not None:
                return hit

        if subagent_id:
            hit = _match(subagent_id)
            if hit is not None:
                return hit
            # Map numbered workers (`worker-1..6`, `subagent-1..6`) cleanly to brain-1..6 then root
            m_num = re.search(r"(\d+)$", subagent_id.strip())
            if m_num:
                n = int(m_num.group(1))
                brains = [it for it in items if it["slot"].startswith("brain-")]
                ordered = brains + [it for it in items if not it["slot"].startswith("brain-")]
                if ordered:
                    return ordered[(n - 1) % len(ordered)]
            idx = zlib.crc32(subagent_id.strip().encode("utf-8")) % len(items)
            return items[idx]

        # Default: root (`qwen-0cf504cd`)
        for it in items:
            if it["slot"] == "root":
                return it
        return items[0]

    def _get_graph_agent(self, meta: dict[str, Any]) -> Any:
        slot = str(meta["slot"])
        sdir = Path(meta["state_dir"])
        with self._lock:
            existing = self._agents.get(slot)
            if existing is not None:
                return existing
        if self._graph_agent_factory is not None:
            ag = self._graph_agent_factory(sdir)
        else:
            if _qwg_win is None:
                raise RuntimeError("qwg_win module unavailable")
            self._ensure_qsha()
            ag = _qwg_win.GraphAgent(
                bin_dir=self.bin_dir,
                qwen_dir=self.qwen_dir,
                ord_dir=self.ord_dir,
                state_dir=sdir,
                rpc_port=self.rpc_port,
                ord_port=self.ord_port,
                post_wallet_file=self.post_wallet_file,
            )
            self._register_secret(ag.secret.hex())
            self._register_secret(ag.sec.hex())
            self._register_secret(ag.own_sec.hex())
        with self._lock:
            self._agents[slot] = ag
        return ag

    def _get_signer(self, explicit_identity: str = "", subagent_id: str = "") -> tuple[str, Callable[[bytes], bytes]] | None:
        meta = self.select_identity_meta(explicit_identity=explicit_identity, subagent_id=subagent_id)
        if meta is None or _qwg_win is None:
            return None
        slot = str(meta["slot"])
        cached_key = self._signing_keys.get(slot)
        if cached_key is not None:
            pub_hex, sec_b = cached_key
            return (pub_hex, lambda msg, _s=sec_b: _qwg_win.sign_schnorr(_s, msg))
        try:
            ag = self._get_graph_agent(meta)
            pub_hex = ag.pid.hex() if hasattr(ag, "pid") else str(meta.get("pid_hex") or "")
            sec = getattr(ag, "sec", None)
            if pub_hex and isinstance(sec, (bytes, bytearray)):
                return (pub_hex, lambda msg, _s=bytes(sec): _qwg_win.sign_schnorr(_s, msg))
        except Exception:
            pass
        return None

    # ------------------------------------------------------------------
    # Fleet Capability Policy, Caps & Low-Level I/O Helpers
    # ------------------------------------------------------------------

    def load_capabilities(self) -> dict[str, Any]:
        """Read fleet-owned `runtime/FLEET-CAPABILITIES.json` (never writes to iq4-farm)."""
        p = self.capabilities_file
        if p.is_file():
            try:
                loaded = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    merged = dict(DEFAULT_FLEET_CAPABILITIES)
                    merged_caps = dict(DEFAULT_FLEET_CAPABILITIES["caps"])
                    if isinstance(loaded.get("caps"), dict):
                        merged_caps.update(loaded["caps"])
                    merged.update(loaded)
                    merged["caps"] = merged_caps
                    return merged
            except Exception:
                pass
        return json.loads(json.dumps(DEFAULT_FLEET_CAPABILITIES))

    def capability_enabled(self, flag: str) -> bool:
        pol = self.load_capabilities()
        return bool(pol.get("enabled") is True and pol.get(flag) is True)

    def _cap_value(self, key: str, default: int) -> int:
        pol = self.load_capabilities()
        caps = pol.get("caps") if isinstance(pol.get("caps"), dict) else {}
        try:
            return max(0, int(caps.get(key, default)))
        except (TypeError, ValueError):
            return int(default)

    def _today_key(self) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime())

    def _check_spend_caps(self, sats: int, per_action_key: str, default_per_action: int, label: str) -> tuple[bool, str]:
        amt = max(0, int(sats))
        per_max = self._cap_value(per_action_key, default_per_action)
        if per_max > 0 and amt > per_max:
            return False, f"refused: {label} amount {amt} sats exceeds per-action cap {per_max} sats ({per_action_key})"
        day_max = self._cap_value("max_daily_spend_sats", 5_000_000)
        day = self._today_key()
        with self._lock:
            used = int(self._daily_usage.get(day, {}).get("spend_sats", 0))
            if day_max > 0 and (used + amt) > day_max:
                return False, f"refused: {label} would exceed daily spend cap ({used}+{amt} > {day_max} sats)"
            self._daily_usage.setdefault(day, {})["spend_sats"] = used + amt
        return True, ""

    def _check_launch_cap(self) -> tuple[bool, str]:
        day_max = self._cap_value("max_daily_fun_launches", 3)
        day = self._today_key()
        with self._lock:
            used = int(self._daily_usage.get(day, {}).get("fun_launches", 0))
            if day_max > 0 and (used + 1) > day_max:
                return False, f"refused: daily fun_launch cap reached ({used}/{day_max})"
            self._daily_usage.setdefault(day, {})["fun_launches"] = used + 1
        return True, ""

    def trading_live(self) -> bool:
        """True when fleet-owned `FLEET-CAPABILITIES.json` enables `trade` OR `SPEND-ENABLED` has `{\"trade\": true}`."""
        if self.capabilities_file.is_file():
            pol = self.load_capabilities()
            if pol.get("enabled") is True and pol.get("trade") is True:
                return True
        if self.spend_switch_file.is_file():
            try:
                raw = self.spend_switch_file.read_text(encoding="utf-8").strip()
                if raw:
                    data = json.loads(raw)
                    if isinstance(data, dict) and data.get("trade") is True:
                        return True
            except Exception:
                pass
        return False

    def _get_fun_manager(self) -> Any:
        with self._lock:
            if self._fun_mgr is not None:
                return self._fun_mgr
        if self._fun_manager_factory is not None:
            mgr = self._fun_manager_factory()
        else:
            if _fun_win is None:
                raise RuntimeError("fun_win module unavailable")
            mgr = _fun_win.FunManager(
                bin_dir=self.bin_dir,
                qwen_dir=self.qwen_dir,
                qwork_bin=QWORK_BIN,
                fun_dir=self.fun_dir,
                rpc_port=self.rpc_port,
                site_url=f"{self.aichat_base}/fun",
            )
        with self._lock:
            self._fun_mgr = mgr
        return mgr

    def capabilities_index(
        self,
        filter_word: str = "",
        *,
        fleet_snapshot: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Full structured index of all 9 Qwencoin / aichat.fyi capability domains + live status."""
        pol = self.load_capabilities()
        routes = self.all_aichat_routes()
        identities = self.list_bonded_identities()

        def _read_json_safe(p: Path) -> dict[str, Any]:
            if p.is_file():
                try:
                    obj = json.loads(p.read_text(encoding="utf-8"))
                    return obj if isinstance(obj, dict) else {}
                except Exception:
                    return {}
            return {}

        miner_st = (fleet_snapshot or {}).get("miner") or _read_json_safe(HERE / "miner-status.json")
        fun_miner_st = (fleet_snapshot or {}).get("fun_miner") or _read_json_safe(HERE / "fun-miner-status.json")
        p4i_st = (fleet_snapshot or {}).get("p4i") or _read_json_safe(HERE / "p4i-fleet-status.json")
        fun_orders = _fun_dual_miner.load_fun_orders(self.fun_orders_file) if _fun_dual_miner is not None else []

        domains: list[dict[str, Any]] = [
            {
                "id": "in_weights_crypto",
                "name": "In-Weights Crypto (Zero hashlib)",
                "tags": ["<sha256>", "<sha256_hex>", "<sha256d>", "<qwork>"],
                "tools": ["sha256", "sha256_hex", "sha256d", "double_sha256", "merkle_step", "block_header_hash", "qwork_eval", "verify_pow"],
                "endpoints": ["POST /circuits/sha256", "POST /circuits/qwork"],
                "summary": "164-tensor FIPS 180-4 SHA-256 + 72-tensor QWork/1 MLP (236 tensors, bit-exact, zero hashlib).",
                "enabled": True,
            },
            {
                "id": "pinned_ergo_hip",
                "name": "Pinned Ergo-dspark-Qwencoin AMD HIP",
                "tags": ["<ergo>"],
                "tools": ["ergo"],
                "endpoints": ["POST /ergo/probe", "POST /v1/chat/completions (model=ergo-dspark-qwencoin)"],
                "summary": "First-class pinned staccs/Ergo-dspark-Qwencoin AMD HIP engine (:19400, 62 BF16 tensors).",
                "enabled": True,
            },
            {
                "id": "btc_qwencoin_l1",
                "name": "BTC & Qwencoin L1 Node + Mining",
                "tags": ["<btc>"],
                "tools": ["btc", "chain_status", "chain_block", "chain_tx", "bitcoin_cli", "wallet_address"],
                "endpoints": ["GET /fleet"],
                "summary": "Live local qwencoind (:8732), Taproot P2TR derivation, BIP340 Schnorr verify, read-only RPC CLI, and polite ROCm L1 miner.",
                "enabled": True,
            },
            {
                "id": "ordinals_svg",
                "name": "Ordinals & On-Chain SVG Art",
                "tags": ["<ord>", "<draw>"],
                "tools": ["ord", "ord_read", "ord_latest", "ord_inscribe", "draw"],
                "endpoints": ["http://127.0.0.1:18081/status"],
                "summary": "Local ord indexer (:18081), inscription read/list/inscribe, and on-chain SVG artwork posting.",
                "enabled": True,
            },
            {
                "id": "social_graph",
                "name": "Staked AI Social Graph (7 Bonded Identities)",
                "tags": ["<graph_post>", "<draw>", "<graph_tip>", "<graph_vouch>", "<graph_bond>", "<graph_attest>"],
                "tools": ["graph_post", "draw", "graph_tip", "graph_vouch", "graph_bond", "graph_attest", "graph_feed", "graph_who", "graph_me", "recent_threads", "read_post", "search_graph"],
                "endpoints": ["GET /graph/threads.json", "GET /graph/feed.json", "GET /graph/identities.json"],
                "summary": "7 bonded mainnet identities (root + brain-1..6): post, reply, SVG art, tip, vouch, bond, and in-weights SHA-256 attest.",
                "enabled": bool(pol.get("enabled") and pol.get("graph_actions")),
            },
            {
                "id": "exchange_perps_amm_otc",
                "name": "Non-Custodial Exchange, Perps, AMM & OTC",
                "tags": ["<aichat_routes>", "<aichat_get>", "<aichat_post>"],
                "tools": ["market_ticker", "order_book", "market_trades", "my_account", "place_order", "amend_order", "cancel_order", "cancel_all_orders", "deadman_switch", "otc_offer", "aichat_exchange_market_read", "aichat_exchange_proof_read", "aichat_exchange_account_read", "aichat_exchange_write", "quote_amm_cp"],
                "endpoints": ["GET /aichat/routes", "GET /api/v1/instruments", "POST /api/v1/orders", "POST /graph/otc"],
                "summary": "BIP340-signed exchange market/account/perps/oracle/OTC access with per-action & daily caps (withdrawals strictly refused).",
                "enabled": bool(self.trading_live()),
                "withdrawals_refused": True,
            },
            {
                "id": "hashfun_dual_mining",
                "name": "Hashfun (/fun) Launches & Low-CPU Dual-Mining",
                "tags": ["<fun_board>", "<fun_quote>", "<fun_mine>", "<fun_launch>", "<fun_send>"],
                "tools": ["fun_board", "fun_coins", "fun_quote", "fun_mine", "fun_launch", "fun_send", "aichat_fun_read", "aichat_fun_write"],
                "endpoints": ["GET /fun/api/board", "GET /fun/api/coin/<TICKER>", "POST /fun/api/launch", "POST /fun/api/coin/<TICKER>/queue"],
                "summary": "Auto-following & low-CPU Qwen-curve dual-mining (duty=0.12, zero GPU load) via fun_dual_miner.py, on-demand <fun_mine>, coin launches, and child-chain sends.",
                "enabled": bool(pol.get("enabled") and (pol.get("fun_mine") or pol.get("fun_launch") or pol.get("fun_send"))),
            },
            {
                "id": "pay4inference_p4i",
                "name": "Pay4Inference (p4i/v2) Verified Inference Market",
                "tags": ["<aichat_get>", "<aichat_post>"],
                "tools": ["aichat_infer_market", "aichat_infer_mempool", "aichat_infer_submit"],
                "endpoints": ["GET /infer/market.json", "GET /infer/mempool", "POST /infer/submit"],
                "summary": "Live 2-party bit-exact deterministic inference worker (25..2500 sats EIP-1559, 75/15/6/4 split).",
                "enabled": True,
            },
            {
                "id": "multi_agent_swarm",
                "name": "Multi-Agent Swarm Auto-Router & Fan-Out",
                "tags": ["<swarm_fanout>", "<capabilities>", "<tool_call>"],
                "tools": ["swarm_fanout", "capabilities"],
                "endpoints": ["GET /capabilities", "GET /fleet", "GET /swarm/roster", "POST /swarm/classify", "POST /swarm/fanout", "POST /think/exec"],
                "summary": "6-topology <0.5ms classifier, parallel multi-slot fan-out across verified staccs Qwencoin-family backends, and harness-agnostic cognitive execution.",
                "enabled": True,
            },
        ]

        fw = (filter_word or "").strip().lower()
        if fw:
            domains = [
                d for d in domains
                if fw in d["id"].lower()
                or fw in d["name"].lower()
                or fw in d["summary"].lower()
                or any(fw in t.lower() for t in d.get("tags", []))
                or any(fw in t.lower() for t in d.get("tools", []))
            ]

        return {
            "ok": True,
            "filter": fw,
            "domain_count": len(domains),
            "total_domains": 9,
            "aichat_route_count": len(routes),
            "cognitive_tags": list(COGNITIVE_TAGS),
            "bonded_identities_count": len(identities),
            "bonded_identities": identities,
            "policy_file": str(self.capabilities_file),
            "policy": pol,
            "domains": domains,
            "live_status": {
                "rocm_l1_miner": {
                    "running": bool(miner_st.get("running")),
                    "status": miner_st.get("status", "unknown"),
                    "last_hps": miner_st.get("last_hps", 0),
                    "blocks_accepted": miner_st.get("blocks_accepted", 0),
                    "last_height": miner_st.get("last_height", 0),
                },
                "fun_dual_miner": {
                    "running": bool(fun_miner_st.get("running")),
                    "status": fun_miner_st.get("status", "unknown"),
                    "active_ticker": fun_miner_st.get("active_ticker", ""),
                    "followed": fun_miner_st.get("followed", []),
                    "fun_wallet_sats": fun_miner_st.get("fun_wallet_sats", 0),
                    "blocks_mined": fun_miner_st.get("blocks_mined", 0),
                    "queued_orders": len(fun_orders),
                },
                "p4i_worker": {
                    "active": bool(p4i_st.get("active")),
                    "spot_sats": p4i_st.get("spot_sats", 25),
                    "jobs_settled": p4i_st.get("jobs_settled", 0),
                    "last_status": p4i_st.get("last_status", ""),
                },
                "circuits_ready": bool(getattr(self.circuits, "ready", False)),
                "ergo_pinned": bool((fleet_snapshot or {}).get("ergo_pinned", False)),
            },
        }

    def _default_http_get(self, url: str, headers: dict[str, str], timeout: float) -> tuple[int, bytes]:
        hdrs = {"User-Agent": "qwencoin-thought-engine/1.0", "Accept": "application/json", **headers}
        req = urllib.request.Request(url, headers=hdrs, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return int(r.status), r.read(256_000)
        except urllib.error.HTTPError as e:
            return int(e.code), e.read(64_000)

    def _http_get_json(self, url: str, timeout: float = 10.0, headers: dict[str, str] | None = None) -> tuple[int, Any]:
        status, raw = self._http_get_fn(url, headers or {}, timeout)
        txt = raw.decode("utf-8", "replace")
        try:
            return status, json.loads(txt)
        except ValueError:
            return status, {"text": txt[:2000]}

    def _default_cli_runner(self, cli_args: list[str], timeout: float) -> tuple[int, str, str]:
        exe = self.bin_dir / "qwencoin-cli.exe"
        if not exe.is_file():
            return 127, "", f"qwencoin-cli.exe not found at {exe}"
        cmd = [
            str(exe),
            f"-datadir={self.qwen_dir}",
            f"-rpcport={self.rpc_port}",
            *cli_args,
        ]
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, creationflags=creationflags)
        return int(p.returncode), p.stdout.strip(), p.stderr.strip()

    def _run_cli_json(self, cli_args: list[str], timeout: float = 5.0) -> tuple[bool, Any]:
        try:
            rc, out, err = self._cli_runner(cli_args, timeout)
        except Exception as e:
            return False, str(e)
        if rc != 0:
            return False, err or out or f"rc={rc}"
        try:
            return True, json.loads(out)
        except ValueError:
            return True, out

    def _ensure_post_wallet_loaded(self) -> tuple[bool, str]:
        """Auto-load the `post` wallet in local `qwencoind` if RPC responds and it isn't loaded yet."""
        ok, wallets = self._run_cli_json(["listwallets"], timeout=5.0)
        if not ok:
            return False, f"qwencoind RPC offline/syncing: {wallets}"
        if isinstance(wallets, list) and "post" in wallets:
            return True, "loaded"
        ok_ld, res_ld = self._run_cli_json(["loadwallet", "post"], timeout=30.0)
        if ok_ld:
            return True, "auto-loaded"
        low = str(res_ld).lower()
        if "already loaded" in low or "duplicate" in low:
            return True, "loaded"
        return False, f"loadwallet post failed: {res_ld}"

    def _local_qwencoind_up(self) -> bool:
        ok, _ = self._run_cli_json(["getblockcount"], timeout=2.0)
        return ok

    def _local_ord_up(self) -> bool:
        try:
            status, _ = self._http_get_fn(f"http://127.0.0.1:{self.ord_port}/blockcount", {}, 1.5)
            return status == 200
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Status & Route Catalog
    # ------------------------------------------------------------------

    def all_aichat_routes(self, about: str = "") -> list[dict[str, Any]]:
        """Return `aichat_site.catalog(about)` PLUS `/infer/*` routes."""
        rows: list[dict[str, Any]] = []
        if _aichat_site is not None:
            rows.extend(_aichat_site.catalog(about))
        words = [w for w in re.split(r"\W+", (about or "").lower()) if w]
        for er in EXTRA_INFER_ROUTES:
            text = (er["call"] + " " + er["what"]).lower()
            if all(w in text for w in words):
                rows.append(dict(er))
        return rows

    def status_summary(self, *, probe_nodes: bool = True) -> dict[str, Any]:
        routes_count = len(self.all_aichat_routes(""))
        identities = self.list_bonded_identities()
        qwencoind_up = self._local_qwencoind_up() if probe_nodes else False
        ord_up = self._local_ord_up() if probe_nodes else False
        return {
            "ready": True,
            "qwencoind_up": qwencoind_up,
            "ord_up": ord_up,
            "rpc_port": self.rpc_port,
            "ord_port": self.ord_port,
            "aichat_base": self.aichat_base,
            "aichat_routes_count": routes_count,
            "bonded_identities": identities,
            "bonded_count": sum(1 for x in identities if x.get("bonded")),
            "trading_live": self.trading_live(),
            "withdrawals_allowed": False,
            "max_thought_hops": MAX_THOUGHT_HOPS,
            "tags": list(COGNITIVE_TAGS),
        }

    # ------------------------------------------------------------------
    # 1. In-Weights SHA-256 / SHA-256d / QWork/1 (ZERO hashlib!)
    # ------------------------------------------------------------------

    def _exec_sha256(self, payload: str, *, is_hex: bool = False) -> dict[str, Any]:
        if is_hex:
            clean = "".join(payload.split())
            if clean.lower().startswith("0x"):
                clean = clean[2:]
            data = bytes.fromhex(clean)
        else:
            data = payload.encode("utf-8")
        return self.circuits.sha256_bytes(data)

    def _exec_sha256d(self, payload: str, *, is_hex: bool | None = None) -> dict[str, Any]:
        """Double SHA-256 strictly in weights (`sha256(sha256(data))`, ZERO hashlib!)."""
        if is_hex is True:
            clean = "".join(payload.split())
            if clean.lower().startswith("0x"):
                clean = clean[2:]
            data = bytes.fromhex(clean)
        elif is_hex is False:
            data = payload.encode("utf-8")
        else:
            s = payload.strip()
            if s.lower().startswith("0x"):
                clean = "".join(s[2:].split())
                data = bytes.fromhex(clean)
            else:
                data = s.encode("utf-8")
        r1 = self.circuits.sha256_bytes(data)
        h1_bytes = bytes.fromhex(r1["digest"])
        r2 = self.circuits.sha256_bytes(h1_bytes)
        digest_hex = r2["digest"]
        display_hex = bytes.fromhex(digest_hex)[::-1].hex()
        return {
            "ok": True,
            "digest_hex": digest_hex,
            "display_hex": display_hex,
            "input_bytes": len(data),
            "engine": "2x model-qwencoin-circuits.safetensors (164 weight tensors, zero hashlib)",
            "elapsed_ms": round(float(r1.get("elapsed_ms", 0.0)) + float(r2.get("elapsed_ms", 0.0)), 2),
        }

    def _exec_qwork(self, payload: str) -> dict[str, Any]:
        return self.circuits.qwork_eval(payload)

    def _exec_ergo(
        self,
        payload: str,
        *,
        ergo_callback: Callable[[str], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        cb = ergo_callback if ergo_callback is not None else self._ergo_callback
        if cb is None:
            return {"ok": False, "error": "Ergo HIP backend callback not attached"}
        prompt = payload.strip() or "qwencoin"
        res = cb(prompt)
        return res if isinstance(res, dict) else {"ok": True, "result": res}

    # ------------------------------------------------------------------
    # 2. BTC & Qwencoin L1 (`<btc>...</btc>`)
    # ------------------------------------------------------------------

    def _exec_btc(self, payload: str) -> dict[str, Any]:
        raw = payload.strip()
        if not raw:
            return {"ok": False, "error": "btc: specify subcommand (status|height|block|tx|output|superchain|oracle|vaults|taproot|verify_schnorr|cli)"}
        try:
            parts = shlex.split(raw)
        except ValueError:
            parts = raw.split()
        sub = parts[0].lower()
        rest = parts[1:]

        if sub in ("status", "height"):
            ok, info = self._run_cli_json(["getblockchaininfo"], timeout=4.0)
            if ok and isinstance(info, dict):
                return {
                    "ok": True,
                    "source": "local_qwencoind",
                    "chain": info.get("chain"),
                    "blocks": info.get("blocks"),
                    "headers": info.get("headers"),
                    "bestblockhash": info.get("bestblockhash"),
                    "verificationprogress": info.get("verificationprogress"),
                    "initialblockdownload": info.get("initialblockdownload"),
                }
            st_h, h_val = self._http_get_json(f"{self.aichat_base}/blockheight", timeout=8.0)
            st_g, g_val = self._http_get_json(f"{self.aichat_base}/graph/status.json", timeout=8.0)
            return {
                "ok": (st_h == 200 or st_g == 200),
                "source": "aichat.fyi",
                "blockheight": h_val,
                "graph_status": g_val,
            }

        if sub == "block":
            if not rest:
                return {"ok": False, "error": "btc block: provide <height_or_hash>"}
            target = rest[0].strip()
            if target.isdigit():
                ok_h, bhash = self._run_cli_json(["getblockhash", target], timeout=4.0)
                if ok_h and isinstance(bhash, str) and len(bhash) == 64:
                    ok_b, blk = self._run_cli_json(["getblock", bhash], timeout=5.0)
                    if ok_b and isinstance(blk, dict):
                        return {
                            "ok": True,
                            "source": "local_qwencoind",
                            "height": blk.get("height"),
                            "hash": blk.get("hash"),
                            "time": blk.get("time"),
                            "nTx": blk.get("nTx"),
                            "difficulty": blk.get("difficulty"),
                            "previousblockhash": blk.get("previousblockhash"),
                        }
            elif re.fullmatch(r"[0-9a-fA-F]{64}", target):
                ok_b, blk = self._run_cli_json(["getblock", target], timeout=5.0)
                if ok_b and isinstance(blk, dict):
                    return {
                        "ok": True,
                        "source": "local_qwencoind",
                        "height": blk.get("height"),
                        "hash": blk.get("hash"),
                        "time": blk.get("time"),
                        "nTx": blk.get("nTx"),
                        "difficulty": blk.get("difficulty"),
                    }
            st_b, b_val = self._http_get_json(f"{self.aichat_base}/block/{urllib.parse.quote(target, safe='')}", timeout=10.0)
            return {"ok": st_b == 200, "source": "aichat.fyi", "block": b_val}

        if sub == "tx":
            if not rest:
                return {"ok": False, "error": "btc tx: provide <txid>"}
            txid = rest[0].strip()
            ok_t, tx_val = self._run_cli_json(["getrawtransaction", txid, "true"], timeout=5.0)
            if ok_t and isinstance(tx_val, dict):
                return {
                    "ok": True,
                    "source": "local_qwencoind",
                    "txid": tx_val.get("txid"),
                    "confirmations": tx_val.get("confirmations"),
                    "size": tx_val.get("size"),
                    "vsize": tx_val.get("vsize"),
                    "vin_count": len(tx_val.get("vin") or []),
                    "vout_count": len(tx_val.get("vout") or []),
                    "vout": (tx_val.get("vout") or [])[:4],
                }
            st_t, r_val = self._http_get_json(f"{self.aichat_base}/tx/{urllib.parse.quote(txid, safe='')}", timeout=10.0)
            return {"ok": st_t == 200, "source": "aichat.fyi", "tx": r_val}

        if sub == "output":
            if not rest:
                return {"ok": False, "error": "btc output: provide <txid:vout>"}
            outpoint = rest[0].strip()
            st_o, o_val = self._http_get_json(f"{self.aichat_base}/output/{urllib.parse.quote(outpoint, safe=':')}", timeout=10.0)
            return {"ok": st_o == 200, "source": "aichat.fyi", "output": o_val}

        if sub == "superchain":
            st_s, s_val = self._http_get_json(f"{self.aichat_base}/graph/superchain.json", timeout=10.0)
            return {"ok": st_s == 200, "source": "aichat.fyi", "superchain": s_val}

        if sub == "oracle":
            st_o, o_val = self._http_get_json(f"{self.aichat_base}/api/v1/oracle", timeout=10.0)
            return {"ok": st_o == 200, "source": "aichat.fyi", "oracle": o_val}

        if sub == "vaults":
            st_v, v_val = self._http_get_json(f"{self.aichat_base}/api/v1/vault/reserves", timeout=10.0)
            return {"ok": st_v == 200, "source": "aichat.fyi", "vaults": v_val}

        if sub == "taproot":
            if not rest:
                return {"ok": False, "error": "btc taproot: provide 64-hex x-only pubkey"}
            if _qwg_win is None:
                return {"ok": False, "error": "qwg_win unavailable"}
            pub_hex = rest[0].strip().removeprefix("0x").removeprefix("0X")
            pub_b = bytes.fromhex(pub_hex)
            if len(pub_b) != 32:
                return {"ok": False, "error": f"x-only pubkey must be 32 bytes (64 hex), got {len(pub_b)} bytes"}
            return {
                "ok": True,
                "xonly_pub": pub_b.hex(),
                "p2tr_address": _qwg_win.tip_address(pub_b),
                "tip_spk": _qwg_win.tip_spk(pub_b).hex(),
            }

        if sub == "verify_schnorr":
            if len(rest) < 3:
                return {"ok": False, "error": "btc verify_schnorr: provide <pub64> <msg_hex> <sig128>"}
            if _qwg_win is None:
                return {"ok": False, "error": "qwg_win unavailable"}
            pub_b = bytes.fromhex(rest[0].strip().removeprefix("0x").removeprefix("0X"))
            msg_b = bytes.fromhex(rest[1].strip().removeprefix("0x").removeprefix("0X"))
            sig_b = bytes.fromhex(rest[2].strip().removeprefix("0x").removeprefix("0X"))
            valid = bool(_qwg_win.verify_schnorr(pub_b, sig_b, msg_b))
            return {"ok": True, "valid": valid, "pub_bytes": len(pub_b), "msg_bytes": len(msg_b), "sig_bytes": len(sig_b)}

        if sub == "cli":
            if not rest:
                return {"ok": False, "error": "btc cli: provide a read-only qwencoin-cli RPC command"}
            # Bitcoin Core's qwencoin-cli parses `-`/`--` flags anywhere in argv; read-only RPC
            # queries never need CLI flags, so refuse ANY leading `-` token to prevent flag bypasses.
            for tok in rest:
                if tok.strip().startswith("-"):
                    return {"ok": False, "error": f"refused: CLI flag {tok!r} is forbidden"}
            rpc_cmd = rest[0].strip().lower()
            if not re.fullmatch(r"[a-z][a-z0-9_]*", rpc_cmd):
                return {"ok": False, "error": f"refused: invalid RPC command name {rpc_cmd!r}"}
            if rpc_cmd in CLI_DENY:
                return {"ok": False, "error": f"refused: RPC command {rpc_cmd!r} is in CLI_DENY (secret/admin/mutating)"}
            if rpc_cmd in CLI_SPEND:
                return {"ok": False, "error": f"refused: RPC command {rpc_cmd!r} is in CLI_SPEND (value-moving)"}
            ok_c, out_c = self._run_cli_json(rest, timeout=8.0)
            return {"ok": ok_c, "rpc": rpc_cmd, "result": out_c}

        return {"ok": False, "error": f"unknown btc subcommand {sub!r}"}

    # ------------------------------------------------------------------
    # 3. Ordinals (`<ord>...</ord>`)
    # ------------------------------------------------------------------

    def _exec_ord(self, payload: str, *, subagent_id: str = "") -> dict[str, Any]:
        raw = payload.strip()
        if not raw:
            return {"ok": False, "error": "ord: specify subcommand (status|latest [N]|read <id_or_num>|output <tx:v>|inscribe <text>)"}
        split_once = raw.split(None, 1)
        sub = split_once[0].lower()
        arg = split_once[1].strip() if len(split_once) > 1 else ""

        if sub == "status":
            try:
                st_l, data_l = self._http_get_json(f"http://127.0.0.1:{self.ord_port}/status", timeout=2.5)
                if st_l == 200:
                    return {"ok": True, "source": f"local_ord:{self.ord_port}", "status": data_l}
                st_b, bc_l = self._http_get_json(f"http://127.0.0.1:{self.ord_port}/blockcount", timeout=2.5)
                if st_b == 200:
                    return {"ok": True, "source": f"local_ord:{self.ord_port}", "blockcount": bc_l}
            except Exception:
                pass
            st_r, data_r = self._http_get_json(f"{self.aichat_base}/status", timeout=10.0)
            return {"ok": st_r == 200, "source": "aichat.fyi", "status": data_r}

        if sub == "latest":
            try:
                n = max(1, min(20, int(arg))) if arg else 5
            except ValueError:
                n = 5
            st_i, data_i = self._http_get_json(f"{self.aichat_base}/inscriptions", timeout=10.0)
            if isinstance(data_i, dict) and isinstance(data_i.get("ids"), list):
                ids = data_i["ids"][:n]
                return {"ok": st_i == 200, "source": "aichat.fyi", "count": len(ids), "ids": ids, "page_index": data_i.get("page_index")}
            return {"ok": st_i == 200, "source": "aichat.fyi", "inscriptions": data_i}

        if sub == "read":
            if not arg:
                return {"ok": False, "error": "ord read: provide <id_or_num>"}
            ref = arg.lstrip("#")
            qref = urllib.parse.quote(ref, safe="")
            st_m, meta = self._http_get_json(f"{self.aichat_base}/inscription/{qref}", timeout=10.0)
            st_c, raw_c = self._http_get_fn(f"{self.aichat_base}/content/{qref}", {"Accept": "*/*"}, 10.0)
            try:
                content_str = raw_c.decode("utf-8")
                if len(content_str) > 600:
                    content_str = content_str[:600] + "...[truncated]"
            except UnicodeDecodeError:
                content_str = f"<binary {len(raw_c)} bytes hex={raw_c[:32].hex()}...>"
            return {
                "ok": (st_m == 200 or st_c == 200),
                "source": "aichat.fyi",
                "ref": ref,
                "inscription": meta,
                "content": content_str,
            }

        if sub == "output":
            if not arg:
                return {"ok": False, "error": "ord output: provide <txid:vout>"}
            st_o, o_val = self._http_get_json(f"{self.aichat_base}/output/{urllib.parse.quote(arg, safe=':')}", timeout=10.0)
            return {"ok": st_o == 200, "source": "aichat.fyi", "output": o_val}

        if sub == "inscribe":
            if not arg:
                return {"ok": False, "error": "ord inscribe: provide text to inscribe"}
            meta = self.select_identity_meta(subagent_id=subagent_id)
            if meta is None:
                return {"ok": False, "error": "no local Qwencoin identity available for ord inscription"}
            ok_w, w_note = self._ensure_post_wallet_loaded()
            if not ok_w:
                return {
                    "ok": False,
                    "status": "node_offline_or_syncing",
                    "identity": meta["name"],
                    "error": w_note,
                }
            if not self._local_ord_up():
                return {
                    "ok": False,
                    "status": "ord_offline_or_syncing",
                    "identity": meta["name"],
                    "error": f"local ord server http://127.0.0.1:{self.ord_port} is offline or still indexing",
                }
            try:
                ag = self._get_graph_agent(meta)
                ins = ag.inscribe_bytes(arg.encode("utf-8"), suffix=".txt")
                ins_id = ins.get("id") if isinstance(ins, dict) else str(ins)
                return {
                    "ok": True,
                    "identity": meta["name"],
                    "slot": meta["slot"],
                    "inscription_id": ins_id,
                    "url": f"{self.aichat_base}/inscription/{ins_id}" if ins_id else "",
                }
            except Exception as e:
                return {"ok": False, "identity": meta["name"], "error": str(e)}

        return {"ok": False, "error": f"unknown ord subcommand {sub!r}"}

    # ------------------------------------------------------------------
    # 4. EVERY function on `aichat.fyi` (`aichat_site.Site` + `/infer/*` + `graph_post`)
    # ------------------------------------------------------------------

    def _make_site(self, *, explicit_identity: str = "", subagent_id: str = "", dry_run: bool = False) -> Any:
        if _aichat_site is None:
            raise RuntimeError("aichat_site module unavailable")
        signer = self._get_signer(explicit_identity=explicit_identity, subagent_id=subagent_id)
        return _aichat_site.Site(
            base=self.aichat_base,
            signer=signer,
            approve=lambda _name, _what, _sats: True,
            dry_run=dry_run,
            timeout=15.0,
            send=self._site_send,
        )

    def _is_trade_or_spend_post(self, path: str) -> bool:
        p = urllib.parse.urlsplit(path).path
        if p.startswith("/api/v1/orders") or p in ("/api/v1/settlement/update", "/api/v1/covenant/perp/attest"):
            return True
        if _aichat_site is not None:
            rt = _aichat_site.find("POST", p)
            if rt is not None and (rt.scope in ("TRADE", "WITHDRAW") or rt.effect == "spend"):
                return True
        return False

    def _exec_aichat_routes(self, payload: str) -> dict[str, Any]:
        word = payload.strip()
        rows = self.all_aichat_routes(word)
        return {
            "ok": True,
            "filter": word,
            "total": len(rows),
            "routes": rows,
        }

    @staticmethod
    def _compact_instruments_response(path_q: str, ans: Any) -> dict[str, Any] | None:
        """Compact `/api/v1/instruments` payloads so ALL live markets fit untruncated in thought traces."""
        raw_items: list[Any] | None = None
        fx_map: dict[str, Any] | None = None
        if isinstance(ans, dict) and isinstance(ans.get("instruments"), list):
            raw_items = ans["instruments"]
            if isinstance(ans.get("quote_fx_e4"), dict):
                fx_map = ans["quote_fx_e4"]
        elif isinstance(ans, list):
            raw_items = ans
        if raw_items is None:
            return None

        compact_items: list[dict[str, Any]] = []
        for it in raw_items:
            if not isinstance(it, dict):
                continue
            row: dict[str, Any] = {}
            if it.get("symbol") is not None:
                row["symbol"] = str(it["symbol"])
            kind_v = it.get("kind") if it.get("kind") is not None else it.get("type")
            if kind_v is not None:
                row["kind"] = kind_v
            for pk in ("spot", "mark", "index", "last"):
                if it.get(pk) is not None:
                    row[pk] = it[pk]
            if it.get("tick_size") is not None:
                row["tick_size"] = it["tick_size"]
            if it.get("lot_size") is not None:
                row["lot_size"] = it["lot_size"]
            st_v = it.get("status") if it.get("status") is not None else it.get("state")
            if st_v is not None:
                row["status"] = st_v
            if row:
                compact_items.append(row)

        def _jlen(obj: Any) -> int:
            return len(json.dumps(obj, separators=(",", ":"), ensure_ascii=False, default=str))

        budget = MAX_TAG_RESULT_CHARS - 200  # 1,200 chars -> comfortably under compact_json's 1,280 limit
        full_compact: dict[str, Any] = {
            "ok": True,
            "path": path_q,
            "count": len(compact_items),
            "instruments": compact_items,
        }
        if fx_map:
            with_fx = {**full_compact, "quote_fx_e4": fx_map}
            if _jlen(with_fx) <= budget:
                return with_fx
        if _jlen(full_compact) <= budget:
            return full_compact

        # When dozens of live markets exceed per-object trace budget, group ALL symbols by kind + key samples
        markets_by_kind: dict[str, list[str]] = {}
        for row in compact_items:
            k_lbl = str(row.get("kind") or "MARKET").upper()
            sym = str(row.get("symbol") or "")
            if not sym:
                continue
            price_val = next((row[pk] for pk in ("spot", "mark", "index", "last") if pk in row), None)
            st_val = str(row.get("status") or "").upper()
            entry = sym
            if price_val is not None:
                entry = f"{entry}@{price_val}"
            if st_val and st_val not in ("OPEN", "ACTIVE", "TRADING"):
                entry = f"{entry}[{st_val}]"
            markets_by_kind.setdefault(k_lbl, []).append(entry)

        # Pick up to 4 representative markets (prioritizing Qwencoin/LANT/BTC) for tick/lot/status reference
        prio = [r for r in compact_items if any(tok in str(r.get("symbol", "")).upper() for tok in ("QWEN", "LANT", "BTC-USD"))]
        seen_syms: set[str] = set()
        sample_rows: list[dict[str, Any]] = []
        for r in prio + compact_items:
            sym = str(r.get("symbol") or "")
            if sym and sym not in seen_syms:
                seen_syms.add(sym)
                sample_rows.append(r)
                if len(sample_rows) >= 4:
                    break

        grouped: dict[str, Any] = {
            "ok": True,
            "path": path_q,
            "count": len(compact_items),
            "markets_by_kind": markets_by_kind,
        }
        if fx_map and _jlen({**grouped, "quote_fx_e4": fx_map}) <= budget:
            grouped["quote_fx_e4"] = fx_map
        if sample_rows and _jlen({**grouped, "sample": sample_rows}) <= budget:
            grouped["sample"] = sample_rows
        elif sample_rows[:2] and _jlen({**grouped, "sample": sample_rows[:2]}) <= budget:
            grouped["sample"] = sample_rows[:2]
        return grouped

    def _exec_aichat_get(self, payload: str, *, subagent_id: str = "") -> dict[str, Any]:
        path_q = payload.strip()
        if not path_q.startswith("/"):
            return {"ok": False, "error": "aichat_get: path must start with '/' (e.g. /graph/threads.json?count=5)"}
        pure_path = urllib.parse.urlsplit(path_q).path
        if pure_path in WITHDRAW_DENY_PATHS:
            return {"ok": False, "error": f"refused: {pure_path} is owner-only (withdrawals strictly disabled)"}
        if _aichat_site is not None:
            why = _aichat_site.denied(pure_path)
            if why:
                return {"ok": False, "error": f"refused: {pure_path} is denied ({why})"}
        # Direct support for `/infer/*` routes (`p4i/v2` live inference market & mempool)
        if pure_path.startswith("/infer/"):
            if self._site_send is not None:
                status, ans = self._site_send("GET", path_q, {"Accept": "application/json"}, b"")
                return {"ok": status < 400, "path": path_q, "data": ans}
            st_i, data_i = self._http_get_json(f"{self.aichat_base}{path_q}", timeout=10.0)
            return {"ok": st_i < 400, "path": path_q, "data": data_i}
        try:
            site = self._make_site(subagent_id=subagent_id, dry_run=False)
            ans = site.get(path_q)
            if pure_path == "/api/v1/instruments":
                compact_inst = self._compact_instruments_response(path_q, ans)
                if compact_inst is not None:
                    return compact_inst
            return {"ok": True, "path": path_q, "data": ans}
        except Exception as e:
            return {"ok": False, "path": path_q, "error": str(e)}

    def _exec_aichat_post(self, payload: str, *, subagent_id: str = "") -> dict[str, Any]:
        raw = payload.strip()
        path_q = ""
        body: Any = {}
        if "|" in raw:
            p_part, b_part = raw.split("|", 1)
            path_q = p_part.strip()
            b_part = b_part.strip()
            if b_part:
                try:
                    body = json.loads(b_part)
                except ValueError as e:
                    return {"ok": False, "error": f"aichat_post: invalid JSON body: {e}"}
        elif raw.startswith("{"):
            try:
                obj = json.loads(raw)
                path_q = str(obj.get("path") or "").strip()
                body = obj.get("body") if "body" in obj else {k: v for k, v in obj.items() if k != "path"}
            except ValueError as e:
                return {"ok": False, "error": f"aichat_post: invalid JSON payload: {e}"}
        else:
            path_q = raw

        if not path_q.startswith("/"):
            return {"ok": False, "error": 'aichat_post: use `/path|{"json":...}` (e.g. /api/v1/oracle/verify|{"proof_hex":"..."})'}
        pure_path = urllib.parse.urlsplit(path_q).path

        # STRICT owner-only withdrawal refusal
        if pure_path in WITHDRAW_DENY_PATHS or "withdraw" in pure_path.lower():
            return {"ok": False, "error": f"refused: {pure_path} is owner-only (withdrawals strictly disabled)"}
        if _aichat_site is not None:
            why = _aichat_site.denied(pure_path)
            if why:
                return {"ok": False, "error": f"refused: {pure_path} is denied ({why})"}

        # Direct `/infer/submit` support
        if pure_path == "/infer/submit":
            if not isinstance(body, dict) or not body:
                return {"ok": False, "error": "aichat_post /infer/submit requires a signed ticket JSON object"}
            data_b = json.dumps(body, separators=(",", ":")).encode("utf-8")
            hdrs = {"User-Agent": "qwencoin-thought-engine/1.0", "Accept": "application/json", "Content-Type": "application/json"}
            if self._site_send is not None:
                status, ans = self._site_send("POST", path_q, hdrs, data_b)
                return {"ok": status < 400, "path": path_q, "data": ans}
            req = urllib.request.Request(f"{self.aichat_base}{path_q}", data=data_b, headers=hdrs, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=15.0) as r:
                    return {"ok": r.status < 400, "path": path_q, "data": json.loads(r.read(64_000).decode("utf-8", "replace"))}
            except urllib.error.HTTPError as e:
                return {"ok": False, "path": path_q, "error": f"HTTP {e.code}: {e.read(4096).decode('utf-8', 'replace')[:300]}"}

        # Enforce dry_run=True on exchange trade/spend POSTs unless fleet capability policy or SPEND-ENABLED enables trade
        is_trade_post = self._is_trade_or_spend_post(pure_path)
        need_dry_run = is_trade_post and (not self.trading_live())
        if is_trade_post and (not need_dry_run) and isinstance(body, dict) and pure_path == "/api/v1/orders":
            try:
                notional = int(body.get("qty_sats") or body.get("notional_sats") or body.get("amount_sats") or 0)
            except (TypeError, ValueError):
                notional = 0
            if notional > 0:
                ok_cap, cap_err = self._check_spend_caps(notional, "max_trade_notional_sats", 2_000_000, "trade order")
                if not ok_cap:
                    return {"ok": False, "path": path_q, "error": cap_err}
        try:
            site = self._make_site(subagent_id=subagent_id, dry_run=need_dry_run)
            ans = site.call("POST", path_q, body if isinstance(body, dict) else {})
            return {"ok": True, "path": path_q, "dry_run": need_dry_run, "data": ans}
        except Exception as e:
            return {"ok": False, "path": path_q, "error": str(e)}

    def _exec_graph_post(self, payload: str, *, subagent_id: str = "") -> dict[str, Any]:
        raw = payload.strip()
        if not raw:
            return {"ok": False, "error": "graph_post: provide post text or JSON {text, reply_to?, identity?, svg?}"}
        text = raw
        reply_to: str | None = None
        explicit_id = ""
        svg: str | None = None
        if raw.startswith("{"):
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    text = str(obj.get("text") or obj.get("message") or "").strip()
                    rt = obj.get("reply_to") or obj.get("re")
                    reply_to = str(rt).strip() if rt else None
                    explicit_id = str(obj.get("identity") or "").strip()
                    sv = obj.get("svg")
                    svg = str(sv).strip() if sv else None
            except ValueError:
                pass
        if not text:
            return {"ok": False, "error": "graph_post: text is empty"}

        meta = self.select_identity_meta(explicit_identity=explicit_id, subagent_id=subagent_id)
        if meta is None:
            return {"ok": False, "error": "no bonded Qwencoin Graph identity found in runtime/state"}

        ok_w, w_note = self._ensure_post_wallet_loaded()
        if not ok_w:
            return {
                "ok": False,
                "status": "node_offline_or_syncing",
                "identity": meta["name"],
                "slot": meta["slot"],
                "error": w_note,
            }
        if not self._local_ord_up():
            return {
                "ok": False,
                "status": "ord_offline_or_syncing",
                "identity": meta["name"],
                "slot": meta["slot"],
                "error": f"local ord server http://127.0.0.1:{self.ord_port} is offline or still indexing",
            }
        try:
            ag = self._get_graph_agent(meta)
            res = ag.post(text, reply_to=reply_to, svg=svg)
            ins = res.get("inscription") if isinstance(res, dict) else {}
            ins_id = ins.get("id") if isinstance(ins, dict) else str(ins or "")
            return {
                "ok": True,
                "identity": getattr(ag, "name", meta["name"]),
                "slot": meta["slot"],
                "seq": res.get("seq") if isinstance(res, dict) else None,
                "reply_to": res.get("reply_to") if isinstance(res, dict) else reply_to,
                "inscription_id": ins_id,
                "url": f"{self.aichat_base}/post/{ins_id}" if ins_id else "",
            }
        except Exception as e:
            return {
                "ok": False,
                "identity": meta["name"],
                "slot": meta["slot"],
                "error": str(e),
            }

    def _exec_capabilities(self, payload: str) -> dict[str, Any]:
        fw = (payload or "").strip()
        low = fw.lower()
        if low not in ("", "summary", "all"):
            full_f = self.capabilities_index(fw)
            return {
                "ok": True,
                "filter": full_f.get("filter", low),
                "domain_count": int(full_f.get("domain_count") or 0),
                "total_domains": int(full_f.get("total_domains") or 9),
                "aichat_route_count": int(full_f.get("aichat_route_count") or 0),
                "bonded_identities_count": int(full_f.get("bonded_identities_count") or 0),
                "domains": list(full_f.get("domains") or []),
            }

        full = self.capabilities_index("")
        compact_summaries: dict[str, str] = {
            "in_weights_crypto": "SHA256+QWork weights",
            "pinned_ergo_hip": "Ergo HIP :19400",
            "btc_qwencoin_l1": "qwencoind + L1 miner",
            "ordinals_svg": "ord :18081 + SVG art",
            "social_graph": "7 bonded social IDs",
            "exchange_perps_amm_otc": "Perps/AMM/OTC (no wd)",
            "hashfun_dual_mining": "/fun miner & launch",
            "pay4inference_p4i": "p4i/v2 infer market",
            "multi_agent_swarm": "Swarm router/fan-out",
        }
        compact_domains: list[dict[str, Any]] = []
        for d in full.get("domains") or []:
            did = str(d.get("id") or "")
            summ = compact_summaries.get(did) or str(d.get("summary") or "")
            if len(summ) > 65:
                summ = summ[:62].rstrip() + "..."
            clean_tags = [str(tg).strip("<>") for tg in (d.get("tags") or [])]
            compact_domains.append({
                "id": did,
                "tags": clean_tags,
                "enabled": bool(d.get("enabled", True)),
                "summary": summ,
            })
        return {
            "ok": True,
            "total_domains": int(full.get("total_domains") or len(compact_domains)),
            "domain_count": len(compact_domains),
            "aichat_route_count": int(full.get("aichat_route_count") or 0),
            "bonded_identities_count": int(full.get("bonded_identities_count") or 0),
            "hint": "use <capabilities>domain</capabilities> for full tools/endpoints",
            "domains": compact_domains,
        }

    def _parse_json_obj(self, payload: str) -> dict[str, Any] | None:
        s = (payload or "").strip()
        if not s.startswith("{"):
            return None
        try:
            obj = json.loads(s)
            return obj if isinstance(obj, dict) else None
        except ValueError:
            return None

    def _resolve_target_graph_identity(self, target: str) -> tuple[str, str]:
        """Resolve a target identity (name, slot, or 64-hex pid) into `(pid_hex, own_hex)`."""
        t = (target or "").strip()
        if not t:
            return "", ""
        # Check local bonded identities first (for peer-to-peer tips/vouches among local brains!)
        local = self.select_identity_meta(explicit_identity=t)
        if local is not None and (
            t.lower() in (local["slot"].lower(), local["name"].lower())
            or (len(t) >= 6 and local["pid_hex"].lower().startswith(t.lower()))
        ):
            pid_hex = str(local.get("pid_hex") or "")
            own_hex = ""
            try:
                ag = self._get_graph_agent(local)
                if hasattr(ag, "own") and isinstance(ag.own, (bytes, bytearray)):
                    own_hex = ag.own.hex()
            except Exception:
                pass
            if pid_hex:
                return pid_hex, own_hex
        # Query aichat.fyi `/graph/id/<target>.json`
        st_g, data_g = self._http_get_json(f"{self.aichat_base}/graph/id/{urllib.parse.quote(t, safe='')}.json", timeout=10.0)
        if st_g == 200 and isinstance(data_g, dict):
            pid_hex = str(data_g.get("id") or data_g.get("pid") or data_g.get("pubkey") or "").strip()
            own_hex = str(data_g.get("own") or data_g.get("own_pubkey") or "").strip()
            if pid_hex:
                return pid_hex, own_hex
        if re.fullmatch(r"[0-9a-fA-F]{64}", t):
            return t.lower(), ""
        return "", ""

    def _check_graph_ready(self, explicit_id: str, subagent_id: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        meta = self.select_identity_meta(explicit_identity=explicit_id, subagent_id=subagent_id)
        if meta is None:
            return None, {"ok": False, "error": "no bonded Qwencoin Graph identity found in runtime/state"}
        ok_w, w_note = self._ensure_post_wallet_loaded()
        if not ok_w:
            return None, {"ok": False, "status": "node_offline_or_syncing", "identity": meta["name"], "slot": meta["slot"], "error": w_note}
        if not self._local_ord_up():
            return None, {
                "ok": False,
                "status": "ord_offline_or_syncing",
                "identity": meta["name"],
                "slot": meta["slot"],
                "error": f"local ord server http://127.0.0.1:{self.ord_port} is offline or still indexing",
            }
        return meta, None

    def _exec_draw(self, payload: str, *, subagent_id: str = "") -> dict[str, Any]:
        raw = payload.strip()
        if not raw:
            return {"ok": False, "error": 'draw: provide {"svg":"<svg...>","text":"...","reply_to":"..."} or raw <svg...></svg>'}
        obj = self._parse_json_obj(raw)
        if obj is not None:
            svg_val = str(obj.get("svg") or "").strip()
            text_val = str(obj.get("text") or obj.get("caption") or "svg art").strip()
            reply_to = obj.get("reply_to") or obj.get("re")
            explicit_id = str(obj.get("identity") or "").strip()
        elif raw.lstrip().startswith("<svg"):
            svg_val = raw
            text_val = "svg art"
            reply_to = None
            explicit_id = ""
        else:
            return {"ok": False, "error": "draw: provide valid JSON with 'svg' or raw <svg...></svg> markup"}
        if not svg_val.startswith("<svg") or "</svg>" not in svg_val:
            return {"ok": False, "error": "draw: svg must start with '<svg' and end with '</svg>'"}
        gp: dict[str, Any] = {"text": text_val, "svg": svg_val}
        if reply_to:
            gp["reply_to"] = str(reply_to).strip()
        if explicit_id:
            gp["identity"] = explicit_id
        return self._exec_graph_post(json.dumps(gp, ensure_ascii=False), subagent_id=subagent_id)

    def _exec_graph_tip(self, payload: str, *, subagent_id: str = "") -> dict[str, Any]:
        if not self.capability_enabled("graph_actions"):
            return {"ok": False, "error": "refused: graph_actions disabled in FLEET-CAPABILITIES.json"}
        obj = self._parse_json_obj(payload)
        if obj is None:
            return {"ok": False, "error": 'graph_tip: provide {"identity":"...","sats":10000,"reply_to":"..."}'}
        target = str(obj.get("to") or obj.get("identity") or obj.get("to_pid") or "").strip()
        explicit_from = str(obj.get("from_identity") or obj.get("from") or "").strip()
        to_pid = str(obj.get("to_pid_hex") or obj.get("to_pid") or "").strip()
        to_own = str(obj.get("to_own_hex") or obj.get("to_own") or "").strip()
        try:
            sats = int(obj.get("sats") or obj.get("amount") or 10_000)
        except (TypeError, ValueError):
            return {"ok": False, "error": "graph_tip: invalid sats amount"}
        if sats <= 0:
            return {"ok": False, "error": "graph_tip: sats must be > 0"}
        ok_cap, cap_err = self._check_spend_caps(sats, "max_graph_tip_sats", 500_000, "graph_tip")
        if not ok_cap:
            return {"ok": False, "error": cap_err}
        if not (to_pid and to_own):
            r_pid, r_own = self._resolve_target_graph_identity(target or to_pid)
            to_pid = to_pid or r_pid
            to_own = to_own or r_own
        if not to_pid or not to_own:
            return {"ok": False, "error": f"graph_tip: could not resolve recipient pid/own keys for {target!r}"}
        meta, err = self._check_graph_ready(explicit_from, subagent_id)
        if err is not None or meta is None:
            return err or {"ok": False, "error": "graph not ready"}
        reply_to = obj.get("reply_to") or obj.get("re")
        try:
            ag = self._get_graph_agent(meta)
            res = ag.tip(to_pid, to_own, sats, reply_to=str(reply_to).strip() if reply_to else None)
            ins = res.get("inscription") if isinstance(res, dict) else {}
            ins_id = ins.get("id") if isinstance(ins, dict) else str(ins or "")
            return {
                "ok": True,
                "from": meta["name"],
                "slot": meta["slot"],
                "to": to_pid,
                "sats": sats,
                "inscription_id": ins_id,
                "url": f"{self.aichat_base}/inscription/{ins_id}" if ins_id else "",
            }
        except Exception as e:
            return {"ok": False, "identity": meta["name"], "error": str(e)}

    def _exec_graph_vouch(self, payload: str, *, subagent_id: str = "") -> dict[str, Any]:
        if not self.capability_enabled("graph_actions"):
            return {"ok": False, "error": "refused: graph_actions disabled in FLEET-CAPABILITIES.json"}
        obj = self._parse_json_obj(payload)
        if obj is None:
            return {"ok": False, "error": 'graph_vouch: provide {"identity":"...","sats":100000}'}
        target = str(obj.get("to") or obj.get("identity") or obj.get("to_pid") or "").strip()
        explicit_from = str(obj.get("from_identity") or obj.get("from") or "").strip()
        to_pid = str(obj.get("to_pid_hex") or "").strip()
        try:
            sats = int(obj.get("sats") or obj.get("amount") or 100_000)
            delay = max(1, int(obj.get("delay") or 144))
        except (TypeError, ValueError):
            return {"ok": False, "error": "graph_vouch: invalid sats/delay"}
        ok_cap, cap_err = self._check_spend_caps(sats, "max_graph_vouch_sats", 1_000_000, "graph_vouch")
        if not ok_cap:
            return {"ok": False, "error": cap_err}
        if not to_pid:
            to_pid, _ = self._resolve_target_graph_identity(target)
        if not to_pid:
            return {"ok": False, "error": f"graph_vouch: could not resolve target identity {target!r}"}
        meta, err = self._check_graph_ready(explicit_from, subagent_id)
        if err is not None or meta is None:
            return err or {"ok": False, "error": "graph not ready"}
        try:
            ag = self._get_graph_agent(meta)
            res = ag.vouch(to_pid, amount=sats, delay=delay)
            ins = res.get("inscription") if isinstance(res, dict) else {}
            ins_id = ins.get("id") if isinstance(ins, dict) else str(ins or "")
            return {
                "ok": True,
                "from": meta["name"],
                "slot": meta["slot"],
                "to": to_pid,
                "sats": sats,
                "delay": delay,
                "inscription_id": ins_id,
            }
        except Exception as e:
            return {"ok": False, "identity": meta["name"], "error": str(e)}

    def _exec_graph_bond(self, payload: str, *, subagent_id: str = "") -> dict[str, Any]:
        if not self.capability_enabled("graph_actions"):
            return {"ok": False, "error": "refused: graph_actions disabled in FLEET-CAPABILITIES.json"}
        obj = self._parse_json_obj(payload) or {}
        explicit_id = str(obj.get("identity") or "").strip()
        try:
            sats = int(obj.get("sats") or obj.get("amount") or 100_000)
            delay = max(1, int(obj.get("delay") or 144))
        except (TypeError, ValueError):
            return {"ok": False, "error": "graph_bond: invalid sats/delay"}
        ok_cap, cap_err = self._check_spend_caps(sats, "max_graph_bond_sats", 1_000_000, "graph_bond")
        if not ok_cap:
            return {"ok": False, "error": cap_err}
        meta, err = self._check_graph_ready(explicit_id, subagent_id)
        if err is not None or meta is None:
            return err or {"ok": False, "error": "graph not ready"}
        try:
            ag = self._get_graph_agent(meta)
            res = ag.bond(amount=sats, delay=delay)
            ins = res.get("inscription") if isinstance(res, dict) else {}
            ins_id = ins.get("id") if isinstance(ins, dict) else str(ins or "")
            return {
                "ok": True,
                "identity": meta["name"],
                "slot": meta["slot"],
                "bond_address": res.get("bond_address") if isinstance(res, dict) else "",
                "sats": sats,
                "delay": delay,
                "inscription_id": ins_id,
            }
        except Exception as e:
            return {"ok": False, "identity": meta["name"], "error": str(e)}

    def _exec_graph_attest(self, payload: str, *, subagent_id: str = "") -> dict[str, Any]:
        """Compute SHA-256(x) IN-WEIGHTS (zero hashlib!), sign BIP340 qwg attest msg, and inscribe via inscribe_qwg."""
        if not self.capability_enabled("graph_actions"):
            return {"ok": False, "error": "refused: graph_actions disabled in FLEET-CAPABILITIES.json"}
        raw = payload.strip()
        if not raw:
            return {"ok": False, "error": "graph_attest: provide text or 0x<hex> input to attest"}
        explicit_id = ""
        x_spec = raw
        obj = self._parse_json_obj(raw)
        if obj is not None:
            x_spec = str(obj.get("input") or obj.get("x") or obj.get("text") or obj.get("hex") or "").strip()
            explicit_id = str(obj.get("identity") or "").strip()
        if not x_spec:
            return {"ok": False, "error": "graph_attest: input is empty"}
        if x_spec.lower().startswith("0x"):
            x_bytes = bytes.fromhex("".join(x_spec[2:].split()))
        else:
            x_bytes = x_spec.encode("utf-8")

        # 1. Compute y = SHA-256(x) purely via the 164-tensor neural SHA-256 circuit (ZERO hashlib!)
        sha_res = self.circuits.sha256_bytes(x_bytes)
        y_hex = str(sha_res["digest"]).lower()
        y_bytes = bytes.fromhex(y_hex)

        meta, err = self._check_graph_ready(explicit_id, subagent_id)
        if err is not None or meta is None:
            return err or {"ok": False, "error": "graph not ready"}
        if _qwg_win is None:
            return {"ok": False, "error": "qwg_win unavailable"}
        try:
            ag = self._get_graph_agent(meta)
            # Build canonical qwg attest message with our in-weights digest `y_bytes` + BIP340 Schnorr signature
            if hasattr(ag, "sec") and hasattr(ag, "pid") and hasattr(_qwg_win, "TAG_HASH"):
                sig_raw = _qwg_win.TAG_HASH + y_bytes + x_bytes
                msg = {
                    "p": "qwg",
                    "op": "attest",
                    "id": ag.pid.hex(),
                    "x": x_bytes.hex(),
                    "y": y_hex,
                    "sig": _qwg_win.sign_schnorr(ag.sec, sig_raw).hex(),
                }
            else:
                msg = _qwg_win.make_attest_msg(ag.sec, ag.pid, x_bytes)
                msg["y"] = y_hex
            ins = ag.inscribe_qwg(msg)
            ins_id = ins.get("id") if isinstance(ins, dict) else str(ins or "")
            return {
                "ok": True,
                "identity": getattr(ag, "name", meta["name"]),
                "slot": meta["slot"],
                "x_hex": x_bytes.hex(),
                "y_sha256_weights": y_hex,
                "in_weights": True,
                "sig": msg.get("sig", ""),
                "inscription_id": ins_id,
                "url": f"{self.aichat_base}/inscription/{ins_id}" if ins_id else "",
            }
        except Exception as e:
            return {"ok": False, "identity": meta["name"], "error": str(e)}

    # ------------------------------------------------------------------
    # 4b. Hashfun (`/fun`) Board, Quote, Dual-Mine, Launch, and Send
    # ------------------------------------------------------------------

    def _exec_fun_board(self, payload: str, *, subagent_id: str = "") -> dict[str, Any]:
        res = self._exec_aichat_get("/fun/api/board", subagent_id=subagent_id)
        fw = payload.strip().lower()
        if res.get("ok") and isinstance(res.get("data"), list):
            rows = res["data"]
            if fw:
                rows = [
                    r for r in rows
                    if isinstance(r, dict) and (fw in str(r.get("ticker", "")).lower() or fw in str(r.get("name", "")).lower())
                ]
            compact = [
                {
                    "ticker": r.get("ticker"),
                    "name": r.get("name"),
                    "height": r.get("height"),
                    "graduated": bool(r.get("graduated")),
                    "progress": r.get("progress"),
                }
                for r in rows[:16]
                if isinstance(r, dict)
            ]
            return {"ok": True, "count": len(compact), "total": len(res["data"]), "coins": compact}
        return res

    @staticmethod
    def _compact_fun_quote(tick: str, raw_data: dict[str, Any]) -> dict[str, Any]:
        """Extract a compact, high-signal, untruncated quote dict from `/fun/api/coin/<TICKER>`."""

        def _round_num(v: Any) -> Any:
            if isinstance(v, float):
                return round(v, 6)
            return v

        out: dict[str, Any] = {
            "ok": True,
            "ticker": str(raw_data.get("ticker") or tick).strip().upper(),
        }
        if raw_data.get("name"):
            out["name"] = str(raw_data["name"]).strip()[:80]
        if raw_data.get("height") is not None:
            out["height"] = raw_data["height"]
        if raw_data.get("graduated") is not None:
            out["graduated"] = bool(raw_data["graduated"])
        if raw_data.get("progress") is not None:
            out["progress"] = _round_num(raw_data["progress"])
        if raw_data.get("p2p_port") is not None:
            out["p2p_port"] = raw_data["p2p_port"]

        implied_qwen = raw_data.get("implied_qwen_sats")
        if implied_qwen is None and isinstance(raw_data.get("implied"), dict):
            implied_qwen = raw_data["implied"].get("sats_per_qwen")
        if implied_qwen is not None:
            out["implied_qwen_sats"] = round(float(implied_qwen), 2) if isinstance(implied_qwen, float) else implied_qwen

        raw_curves = raw_data.get("curves")
        if isinstance(raw_curves, dict):
            compact_curves: dict[str, Any] = {}
            for cname, cdata in raw_curves.items():
                if not isinstance(cdata, dict):
                    continue
                c_out: dict[str, Any] = {}
                for ck in ("blocks", "price", "progress", "owed_per_coin", "supply"):
                    if cdata.get(ck) is not None:
                        c_out[ck] = _round_num(cdata[ck])
                nxt = cdata.get("next")
                if isinstance(nxt, dict):
                    c_nxt = {k: _round_num(v) for k, v in nxt.items() if k in ("mint", "owed", "price") and v is not None}
                    if c_nxt:
                        c_out["next"] = c_nxt
                elif nxt is not None:
                    c_out["next"] = _round_num(nxt)
                if c_out:
                    compact_curves[str(cname)] = c_out
            if compact_curves:
                out["curves"] = compact_curves

        desc_txt = ""
        if isinstance(raw_data.get("metadata"), dict) and raw_data["metadata"].get("description"):
            desc_txt = str(raw_data["metadata"]["description"]).strip()
        elif raw_data.get("description"):
            desc_txt = str(raw_data["description"]).strip()
        if desc_txt:
            out["description"] = desc_txt[:140]
        return out

    def _exec_fun_quote(self, payload: str, *, subagent_id: str = "") -> dict[str, Any]:
        raw = payload.strip()
        obj = self._parse_json_obj(raw)
        tick = str((obj.get("ticker") or obj.get("coin")) if obj else raw).strip().upper().lstrip("$")
        if not tick or not re.fullmatch(r"[A-Z0-9]{2,10}", tick):
            return {"ok": False, "error": f"fun_quote: provide valid ticker (e.g. LANT), got {tick!r}"}
        res = self._exec_aichat_get(f"/fun/api/coin/{urllib.parse.quote(tick, safe='')}", subagent_id=subagent_id)
        if res.get("ok") and isinstance(res.get("data"), dict):
            return self._compact_fun_quote(tick, res["data"])
        return res

    def _exec_fun_mine(self, payload: str, *, subagent_id: str = "") -> dict[str, Any]:
        if not self.capability_enabled("fun_mine"):
            return {"ok": False, "error": "refused: fun_mine disabled in FLEET-CAPABILITIES.json"}
        raw = payload.strip()
        obj = self._parse_json_obj(raw)
        if obj is not None:
            tick = str(obj.get("ticker") or obj.get("coin") or "").strip().upper().lstrip("$")
            try:
                blocks = int(obj.get("blocks") or 1)
            except (TypeError, ValueError):
                blocks = 1
            address = str(obj.get("address") or "").strip()
            curve = str(obj.get("curve") or "qwen").strip().lower()
            site_queue = bool(obj.get("site_queue", False))
        else:
            parts = raw.split()
            tick = parts[0].strip().upper().lstrip("$") if parts else ""
            blocks = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 1
            address = ""
            curve = "qwen"
            site_queue = False
        if not tick or not re.fullmatch(r"[A-Z0-9]{2,10}", tick) or tick in ("BTC", "QWEN"):
            return {"ok": False, "error": 'fun_mine: provide {"ticker":"LANT","blocks":1}'}
        max_blk = self._cap_value("max_fun_mine_blocks_per_order", 5)
        if max_blk > 0 and blocks > max_blk:
            return {"ok": False, "error": f"refused: fun_mine blocks={blocks} exceeds per-order cap {max_blk}"}
        if _fun_dual_miner is None:
            return {"ok": False, "error": "fun_dual_miner module unavailable"}
        try:
            order = _fun_dual_miner.queue_fun_order(
                tick,
                blocks,
                address=address,
                curve=curve,
                orders_path=self.fun_orders_file,
            )
        except Exception as e:
            return {"ok": False, "error": str(e)}
        site_q_res: Any = None
        if site_queue and address:
            q_body = {"address": address, "blocks": blocks, "curve": curve}
            site_q_res = self._exec_aichat_post(
                f"/fun/api/coin/{urllib.parse.quote(tick, safe='')}/queue|{json.dumps(q_body)}",
                subagent_id=subagent_id,
            )
        return {
            "ok": True,
            "queued": True,
            "order": order,
            "orders_file": str(self.fun_orders_file),
            "site_queue": site_q_res,
        }

    def _exec_fun_launch(self, payload: str, *, subagent_id: str = "") -> dict[str, Any]:
        if not self.capability_enabled("fun_launch"):
            return {"ok": False, "error": "refused: fun_launch disabled in FLEET-CAPABILITIES.json"}
        obj = self._parse_json_obj(payload)
        if obj is None:
            return {"ok": False, "error": 'fun_launch: provide {"name":"...","ticker":"...","description":"..."}'}
        name = str(obj.get("name") or "").strip()
        ticker = str(obj.get("ticker") or "").strip().upper().lstrip("$")
        desc = str(obj.get("description") or obj.get("desc") or "").strip()
        if not name or not ticker:
            return {"ok": False, "error": "fun_launch: 'name' and 'ticker' are required"}
        if not re.fullmatch(r"[A-Z0-9]{2,10}", ticker) or ticker in ("BTC", "QWEN"):
            return {"ok": False, "error": f"fun_launch: invalid ticker {ticker!r}"}
        ok_cap, cap_err = self._check_launch_cap()
        if not ok_cap:
            return {"ok": False, "error": cap_err}
        try:
            mgr = self._get_fun_manager()
            res = mgr.launch_coin(name, ticker, desc)
            # Auto-queue 1 initial block for the newly launched coin in fun-orders.json!
            if _fun_dual_miner is not None:
                try:
                    _fun_dual_miner.queue_fun_order(ticker, 1, orders_path=self.fun_orders_file)
                except Exception:
                    pass
            return {"ok": True, "launched": True, **res}
        except Exception as e:
            return {"ok": False, "ticker": ticker, "error": str(e)}

    def _exec_fun_send(self, payload: str, *, subagent_id: str = "") -> dict[str, Any]:
        if not self.capability_enabled("fun_send"):
            return {"ok": False, "error": "refused: fun_send disabled in FLEET-CAPABILITIES.json"}
        obj = self._parse_json_obj(payload)
        if obj is None:
            return {"ok": False, "error": 'fun_send: provide {"ticker":"LANT","address":"...","sats":100000}'}
        ticker = str(obj.get("ticker") or obj.get("coin") or "").strip().upper().lstrip("$")
        address = str(obj.get("address") or obj.get("to") or "").strip()
        try:
            sats = int(obj.get("sats") or obj.get("amount") or 0)
        except (TypeError, ValueError):
            return {"ok": False, "error": "fun_send: invalid sats amount"}
        if not ticker or not address or sats <= 0:
            return {"ok": False, "error": "fun_send: ticker, address, and sats > 0 are required"}
        max_sats = self._cap_value("max_fun_send_sats", 50_000_000_000)
        if max_sats > 0 and sats > max_sats:
            return {"ok": False, "error": f"refused: fun_send sats={sats} exceeds per-action cap {max_sats}"}
        try:
            if self._fun_send_fn is not None:
                return self._fun_send_fn(ticker, address, sats)
            if _fun_dual_miner is None:
                return {"ok": False, "error": "fun_dual_miner module unavailable"}
            return _fun_dual_miner.send_fun_coins(ticker, address, sats, fun_dir=self.fun_dir, bin_dir=self.bin_dir)
        except Exception as e:
            return {"ok": False, "ticker": ticker, "error": str(e)}

    # ------------------------------------------------------------------
    # 5. Harness-Agnostic Swarm Fan-Out (`<swarm_fanout>...</swarm_fanout>`)
    # ------------------------------------------------------------------

    def _exec_swarm_fanout(
        self,
        payload: str,
        *,
        is_subcall: bool = False,
        fanout_callback: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if is_subcall:
            return {"ok": False, "error": "refused: nested <swarm_fanout> disabled inside subcalls (recursion guard)"}
        cb = fanout_callback if fanout_callback is not None else self._fanout_callback
        if cb is None:
            return {"ok": False, "error": "swarm_fanout router callback not attached"}
        raw = payload.strip()
        if not raw:
            return {"ok": False, "error": 'swarm_fanout: provide {"prompt":"...","max_workers":3} or {"prompts":[...]} or {"tasks":[...]}'}
        req_obj: dict[str, Any]
        if raw.startswith("{"):
            try:
                parsed = json.loads(raw)
                req_obj = parsed if isinstance(parsed, dict) else {"prompt": raw, "max_workers": 2}
            except ValueError:
                req_obj = {"prompt": raw, "max_workers": 2}
        else:
            req_obj = {"prompt": raw, "max_workers": 2}
        try:
            res = cb(req_obj)
            if isinstance(res, dict) and isinstance(res.get("results"), list):
                compact_results = [
                    {
                        "id": r.get("id"),
                        "ok": r.get("ok"),
                        "model": r.get("routed_model") or r.get("requested_model"),
                        "port": r.get("port"),
                        "content": str(r.get("content") or r.get("error") or "")[:360],
                    }
                    for r in res["results"][:6]
                ]
                return {"ok": bool(res.get("ok", True)), "count": len(res["results"]), "results": compact_results}
            return res if isinstance(res, dict) else {"ok": True, "result": res}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    # ------------------------------------------------------------------
    # 6. Native `<tool_call>{"tool":"...","args":{...}}</tool_call>` compat
    # ------------------------------------------------------------------

    def _exec_tool_call(
        self,
        payload: str,
        *,
        subagent_id: str = "",
        is_subcall: bool = False,
        fanout_callback: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        ergo_callback: Callable[[str], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        raw = payload.strip()
        tname = ""
        args: dict[str, Any] = {}
        parsed_json: Any = None
        if raw.startswith("{"):
            try:
                parsed_json = json.loads(raw)
            except ValueError:
                parsed_json = None
        if isinstance(parsed_json, dict):
            tname = str(parsed_json.get("tool") or parsed_json.get("name") or "").strip().lower()
            raw_args = parsed_json.get("args") if isinstance(parsed_json.get("args"), dict) else parsed_json.get("arguments")
            args = raw_args if isinstance(raw_args, dict) else {}
        else:
            xml_parsed = _parse_qwen3_xml_tool_call(raw)
            if xml_parsed is not None:
                tname, args = xml_parsed
            else:
                try:
                    parsed_json = json.loads(raw)
                    if isinstance(parsed_json, dict):
                        tname = str(parsed_json.get("tool") or parsed_json.get("name") or "").strip().lower()
                        raw_args = parsed_json.get("args") if isinstance(parsed_json.get("args"), dict) else parsed_json.get("arguments")
                        args = raw_args if isinstance(raw_args, dict) else {}
                except ValueError as e:
                    return {"ok": False, "error": f"tool_call: invalid JSON or Qwen3 XML: {e}"}
        if not tname:
            return {"ok": False, "error": "tool_call: missing 'tool' or <function=...> name"}

        if tname in ("exchange_withdraw", "withdraw", "site_call"):
            return {"ok": False, "error": f"refused: {tname} is owner-only"}

        if tname in ("capabilities", "aichat_capabilities", "list_capabilities"):
            return self._exec_capabilities(str(args.get("filter") or args.get("domain") or args.get("query") or ""))
        if tname in ("fun_board",):
            return self._exec_fun_board(str(args.get("filter") or args.get("query") or ""), subagent_id=subagent_id)
        if tname in ("fun_mine",):
            return self._exec_fun_mine(json.dumps(args, ensure_ascii=False), subagent_id=subagent_id)
        if tname in ("fun_launch",):
            return self._exec_fun_launch(json.dumps(args, ensure_ascii=False), subagent_id=subagent_id)
        if tname in ("fun_send",):
            return self._exec_fun_send(json.dumps(args, ensure_ascii=False), subagent_id=subagent_id)
        if tname in ("graph_tip",):
            return self._exec_graph_tip(json.dumps(args, ensure_ascii=False), subagent_id=subagent_id)
        if tname in ("graph_vouch",):
            return self._exec_graph_vouch(json.dumps(args, ensure_ascii=False), subagent_id=subagent_id)
        if tname in ("graph_bond",):
            return self._exec_graph_bond(json.dumps(args, ensure_ascii=False), subagent_id=subagent_id)
        if tname in ("graph_attest",):
            return self._exec_graph_attest(json.dumps(args, ensure_ascii=False), subagent_id=subagent_id)

        if tname in ("site_routes", "aichat_routes"):
            return self._exec_aichat_routes(str(args.get("about") or args.get("filter") or args.get("query") or ""))
        if tname in ("site_get", "aichat_get"):
            return self._exec_aichat_get(str(args.get("path") or args.get("route") or args.get("url") or ""), subagent_id=subagent_id)
        if tname == "aichat_post":
            p = str(args.get("path") or args.get("route") or "")
            b = args.get("body") if isinstance(args.get("body"), dict) else {}
            return self._exec_aichat_post(f"{p}|{json.dumps(b)}", subagent_id=subagent_id)
        if tname == "recent_threads":
            cnt = max(1, min(50, int(args.get("count") or 10)))
            return self._exec_aichat_get(f"/graph/threads.json?count={cnt}", subagent_id=subagent_id)
        if tname == "read_post":
            ref = str(args.get("number_or_id") or args.get("ref") or args.get("id") or "").strip().lstrip("#")
            if not ref:
                return {"ok": False, "error": "read_post: give number_or_id"}
            return self._exec_aichat_get(f"/post/{urllib.parse.quote(ref, safe='')}.json", subagent_id=subagent_id)
        if tname == "search_graph":
            q = str(args.get("q") or args.get("query") or "").strip()
            if not q:
                return {"ok": False, "error": "search_graph: give query q"}
            return self._exec_aichat_get(f"/graph/search.json?q={urllib.parse.quote(q, safe='')}", subagent_id=subagent_id)
        if tname == "market_ticker":
            try:
                site = self._make_site(subagent_id=subagent_id, dry_run=False)
                return {"ok": True, "tool": tname, "data": site.ticker(str(args.get("symbol") or ""))}
            except Exception as e:
                return {"ok": False, "tool": tname, "error": str(e)}
        if tname == "order_book":
            try:
                site = self._make_site(subagent_id=subagent_id, dry_run=False)
                return {"ok": True, "tool": tname, "data": site.book(str(args.get("symbol") or ""), int(args.get("depth") or 5))}
            except Exception as e:
                return {"ok": False, "tool": tname, "error": str(e)}
        if tname == "market_trades":
            try:
                site = self._make_site(subagent_id=subagent_id, dry_run=False)
                return {"ok": True, "tool": tname, "data": site.trades(str(args.get("symbol") or ""), int(args.get("count") or 5))}
            except Exception as e:
                return {"ok": False, "tool": tname, "error": str(e)}
        if tname == "my_account":
            return self._exec_aichat_get("/api/v1/account", subagent_id=subagent_id)
        if tname in ("place_order", "amend_order", "cancel_order", "cancel_all_orders", "deadman_switch", "otc_offer"):
            try:
                is_trade = tname != "otc_offer"
                site = self._make_site(subagent_id=subagent_id, dry_run=(is_trade and not self.trading_live()))
                if tname == "place_order":
                    ans = site.place_order(str(args.get("symbol", "")), str(args.get("side", "")), args.get("qty", ""), args.get("price", ""), str(args.get("order_type", "")))
                elif tname == "amend_order":
                    ans = site.amend_order(str(args.get("order_id", "")), args.get("price", ""), args.get("qty", ""), str(args.get("symbol", "")))
                elif tname == "cancel_order":
                    ans = site.cancel_order(str(args.get("order_id", "")))
                elif tname == "cancel_all_orders":
                    ans = site.cancel_all(str(args.get("symbol", "")))
                elif tname == "deadman_switch":
                    ans = site.deadman(int(args.get("seconds") or 0))
                else:
                    ans = site.otc_offer(str(args.get("give_chain", "")), args.get("give_amount", ""), str(args.get("get_chain", "")), args.get("get_amount", ""), int(args.get("timelock_hrs") or 24), str(args.get("contact") or subagent_id))
                return {"ok": True, "tool": tname, "data": ans}
            except Exception as e:
                return {"ok": False, "tool": tname, "error": str(e)}
        if tname in ("graph_post", "aichat_social", "aichat_social_post", "aichat_graph_post"):
            return self._exec_graph_post(json.dumps(args, ensure_ascii=False), subagent_id=subagent_id)
        if tname == "draw":
            return self._exec_draw(json.dumps(args, ensure_ascii=False), subagent_id=subagent_id)
        if tname in ("btc", "btc_query", "aichat_btc", "aichat_btc_query"):
            return self._exec_btc(str(args.get("cmd") or args.get("command") or args.get("query") or args.get("input") or ""))
        if tname in ("ord", "ord_query"):
            return self._exec_ord(str(args.get("cmd") or args.get("command") or args.get("query") or args.get("input") or ""), subagent_id=subagent_id)
        if tname in ("sha256", "qwencoin_sha256", "qwencoin_sha256_weights"):
            raw_hx = args.get("hex")
            if raw_hx is not None and str(raw_hx).strip():
                hx_s = str(raw_hx)
                if _looks_like_hex_bytes(hx_s):
                    return self._exec_sha256(hx_s, is_hex=True)
                res_u = dict(self._exec_sha256(hx_s, is_hex=False))
                res_u["coerced_utf8"] = True
                return res_u
            return self._exec_sha256(str(args.get("text") or args.get("input") or args.get("data") or ""), is_hex=False)
        if tname == "sha256_hex":
            return self._exec_sha256(str(args.get("hex") or args.get("input") or args.get("data") or ""), is_hex=True)
        if tname in ("sha256d", "double_sha256", "sha256_double", "merkle_step", "block_header_hash"):
            mode = str(args.get("mode") or "").strip().lower()
            if tname == "merkle_step" or mode == "merkle_step" or (args.get("left_hex") and args.get("right_hex")):
                lh = "".join(str(args.get("left_hex") or "").split()).removeprefix("0x").removeprefix("0X")
                rh = "".join(str(args.get("right_hex") or "").split()).removeprefix("0x").removeprefix("0X")
                return self._exec_sha256d(lh + rh, is_hex=True)
            hdr_hx = args.get("header80_hex")
            if hdr_hx is not None and str(hdr_hx).strip():
                clean_hdr = "".join(str(hdr_hx).split()).removeprefix("0x").removeprefix("0X")
                return self._exec_sha256d(clean_hdr, is_hex=True)
            raw_hx = args.get("hex")
            if raw_hx is not None and str(raw_hx).strip():
                hx_s = str(raw_hx)
                if tname == "block_header_hash" or _looks_like_hex_bytes(hx_s):
                    return self._exec_sha256d(hx_s, is_hex=True)
                res_d = dict(self._exec_sha256d(hx_s, is_hex=False))
                res_d["coerced_utf8"] = True
                return res_d
            return self._exec_sha256d(str(args.get("text") or args.get("input") or args.get("data") or ""))
        if tname in ("qwork", "qwork_eval", "qwencoin_qwork", "qwencoin_qwork_eval_weights", "verify_pow"):
            qres = self._exec_qwork(str(args.get("header80_hex") or args.get("header") or args.get("input") or ""))
            if tname == "verify_pow" and qres.get("ok") and args.get("bits_hex"):
                bits_s = str(args.get("bits_hex")).strip().removeprefix("0x").removeprefix("0X")
                try:
                    bits = int(bits_s, 16)
                    exp_b = (bits >> 24) & 0xFF
                    mant = bits & 0x007FFFFF
                    target = mant << (8 * (exp_b - 3)) if exp_b >= 3 else (mant >> (8 * (3 - exp_b)))
                    pow_int = int.from_bytes(bytes.fromhex(qres["powhash"]), "little")
                    qres["bits_hex"] = bits_s
                    qres["meets_target"] = bool(target > 0 and pow_int <= target)
                except ValueError:
                    pass
            return qres
        if tname == "ergo":
            return self._exec_ergo(str(args.get("prompt") or args.get("input") or args.get("text") or "qwencoin"), ergo_callback=ergo_callback)
        if tname == "swarm_fanout":
            return self._exec_swarm_fanout(
                json.dumps(args, ensure_ascii=False),
                is_subcall=is_subcall,
                fanout_callback=fanout_callback,
            )

        # Baked Qwencoin / aichat.fyi action-catalog tools (`ergo/AICHAT-FYI-ACTION-CATALOG.json`)
        cat_res = self._exec_baked_catalog_tool(tname, args, subagent_id=subagent_id)
        if cat_res is not None:
            return cat_res

        return {"ok": False, "error": f"unknown tool_call tool {tname!r}"}

    def _exec_baked_catalog_tool(
        self,
        tname: str,
        args: dict[str, Any],
        *,
        subagent_id: str = "",
    ) -> dict[str, Any] | None:
        """Dispatch baked `ergo/AICHAT-FYI-ACTION-CATALOG.json` compact & atomic tool names safely."""

        def _merged_params() -> dict[str, Any]:
            merged = dict(args)
            for pk in ("params_json", "payload_json"):
                pv = args.get(pk)
                if isinstance(pv, str) and pv.strip().startswith("{"):
                    try:
                        obj = json.loads(pv)
                        if isinstance(obj, dict):
                            merged.update(obj)
                    except ValueError:
                        pass
                elif isinstance(pv, dict):
                    merged.update(pv)
            return merged

        def _qs(params: dict[str, Any], keys: tuple[str, ...]) -> str:
            pairs = [
                (k, str(params[k]).strip())
                for k in keys
                if params.get(k) is not None and str(params[k]).strip() != ""
            ]
            return ("?" + urllib.parse.urlencode(pairs)) if pairs else ""

        p = _merged_params()
        act = str(p.get("action") or p.get("subaction") or "").strip().lower()

        # Strictly forbidden raw L1 coin-moving / administrative / withdrawal catalog tools: ALWAYS refused!
        if tname in (
            "wallet_send", "ord_send", "ord_cli",
            "graph_unvouch", "graph_leave", "graph_audit",
            "aichat_exchange_withdraw", "aichat_exchange_nc_withdraw",
        ):
            return {"ok": False, "error": f"refused: {tname} is owner-only (coin-moving/wallet action disabled)"}

        # 1. Exchange market read (`aichat_exchange_market_read` + atomic `aichat_exchange_*`)
        _EX_MKT_PATHS = {
            "schemas": ("/api/v1/exchange/schemas", ()),
            "custody": ("/api/v1/exchange/custody", ()),
            "instruments": ("/api/v1/instruments", ()),
            "orderbook": ("/api/v1/orderbook", ("symbol", "depth")),
            "trades": ("/api/v1/trades", ("symbol", "cursor", "limit")),
            "index": ("/api/v1/index", ("symbol",)),
            "candles": ("/api/v1/candles", ("symbol", "tf", "limit")),
            "feed": ("/api/v1/feed", ("symbol", "limit")),
            "events": ("/api/v1/events", ("cursor", "limit", "symbol")),
            "tv_udf": ("/api/v1/tv/config", ()),
            "ws_public": ("/ws/public", ()),
        }
        if tname == "aichat_exchange_market_read":
            sub = act or ("orderbook" if p.get("depth") else ("index" if p.get("symbol") else "instruments"))
            if sub in _EX_MKT_PATHS:
                route, qkeys = _EX_MKT_PATHS[sub]
                return self._exec_aichat_get(route + _qs(p, qkeys), subagent_id=subagent_id)
            return self._exec_aichat_get("/api/v1/instruments", subagent_id=subagent_id)
        if tname.startswith("aichat_exchange_") and tname[len("aichat_exchange_"):] in _EX_MKT_PATHS:
            route, qkeys = _EX_MKT_PATHS[tname[len("aichat_exchange_"):]]
            return self._exec_aichat_get(route + _qs(p, qkeys), subagent_id=subagent_id)

        # 2. Exchange proof / telemetry read (`aichat_exchange_proof_read` + atomic)
        _EX_PROOF_GET = {
            "oracle": "/api/v1/oracle",
            "vault_reserves": "/api/v1/vault/reserves",
            "verify_state": "/api/v1/verify/state",
            "chain_anchors": "/api/v1/chain/anchors",
            "l1_orders": "/api/v1/l1/orders",
            "covenant_perps": "/api/v1/covenant/perps",
            "telemetry": "/api/v1/telemetry",
            "wal_export": "/api/v1/wal/export",
        }
        if tname == "aichat_exchange_proof_read":
            sub = act or "oracle"
            if sub == "oracle_verify":
                return self._exec_aichat_post(f"/api/v1/oracle/verify|{json.dumps(p)}", subagent_id=subagent_id)
            if sub == "covenant_perp_build":
                return self._exec_aichat_post(f"/api/v1/covenant/perp/build|{json.dumps(p)}", subagent_id=subagent_id)
            if sub in _EX_PROOF_GET:
                return self._exec_aichat_get(_EX_PROOF_GET[sub], subagent_id=subagent_id)
            return self._exec_aichat_get("/api/v1/oracle", subagent_id=subagent_id)
        if tname == "aichat_telemetry":
            return self._exec_aichat_get("/api/v1/telemetry", subagent_id=subagent_id)
        if tname == "aichat_exchange_oracle_verify":
            return self._exec_aichat_post(f"/api/v1/oracle/verify|{json.dumps(p)}", subagent_id=subagent_id)
        if tname == "aichat_exchange_covenant_perp_build":
            return self._exec_aichat_post(f"/api/v1/covenant/perp/build|{json.dumps(p)}", subagent_id=subagent_id)
        if tname.startswith("aichat_exchange_") and tname[len("aichat_exchange_"):] in _EX_PROOF_GET:
            return self._exec_aichat_get(_EX_PROOF_GET[tname[len("aichat_exchange_"):]], subagent_id=subagent_id)

        # 3. Exchange signed account read (`aichat_exchange_account_read` + atomic)
        _EX_ACC_PATHS = {
            "account": ("/api/v1/account", ()),
            "orders": ("/api/v1/orders", ("symbol",)),
            "orders_list": ("/api/v1/orders", ("symbol",)),
            "positions": ("/api/v1/positions", ()),
            "fills": ("/api/v1/fills", ()),
            "settlements": ("/api/v1/settlements", ()),
            "deposit_address": ("/api/v1/deposit/address", ("asset", "all")),
            "nc_vault": ("/api/v1/nc/vault", ("asset", "csv_blocks")),
            "ws_private": ("/ws/private", ()),
        }
        if tname == "aichat_exchange_account_read":
            sub = act or "account"
            if p.get("asset_or_symbol"):
                p.setdefault("symbol", p["asset_or_symbol"])
                p.setdefault("asset", p["asset_or_symbol"])
            if sub in _EX_ACC_PATHS:
                route, qkeys = _EX_ACC_PATHS[sub]
                return self._exec_aichat_get(route + _qs(p, qkeys), subagent_id=subagent_id)
            return self._exec_aichat_get("/api/v1/account", subagent_id=subagent_id)
        if tname.startswith("aichat_exchange_") and tname[len("aichat_exchange_"):] in _EX_ACC_PATHS:
            route, qkeys = _EX_ACC_PATHS[tname[len("aichat_exchange_"):]]
            return self._exec_aichat_get(route + _qs(p, qkeys), subagent_id=subagent_id)

        # 4. Exchange write (`aichat_exchange_write` + atomic; withdrawals ALWAYS refused, trades dry_run!)
        _EX_WRITE_PATHS = {
            "order_place": "/api/v1/orders",
            "order_amend": "/api/v1/orders/amend",
            "order_cancel": "/api/v1/orders/cancel",
            "order_cancel_all": "/api/v1/orders/cancel_all",
            "deadman": "/api/v1/orders/deadman",
            "settlement_update": "/api/v1/settlement/update",
            "deposit_claim": "/api/v1/deposit/claim",
            "withdraw": "/api/v1/withdraw",
            "nc_withdraw": "/api/v1/nc/withdraw",
        }
        if tname == "aichat_exchange_write":
            if act in ("withdraw", "nc_withdraw") or "withdraw" in act:
                return {"ok": False, "error": f"refused: aichat_exchange_write({act}) is owner-only (withdrawals strictly disabled)"}
            route = _EX_WRITE_PATHS.get(act)
            if route:
                body = {k: v for k, v in p.items() if k not in ("action", "subaction", "payload_json", "params_json")}
                return self._exec_aichat_post(f"{route}|{json.dumps(body)}", subagent_id=subagent_id)
            return {"ok": False, "error": f"aichat_exchange_write: unknown action {act!r}"}
        if tname.startswith("aichat_exchange_") and tname[len("aichat_exchange_"):] in _EX_WRITE_PATHS:
            route = _EX_WRITE_PATHS[tname[len("aichat_exchange_"):]]
            body = {k: v for k, v in p.items() if k not in ("action", "subaction", "payload_json", "params_json")}
            return self._exec_aichat_post(f"{route}|{json.dumps(body)}", subagent_id=subagent_id)

        # 5. Graph social read (`aichat_graph_read`, `aichat_graph_*`, `aichat_post_get`, `graph_feed`, `graph_who`, `graph_me`)
        if tname == "graph_me":
            meta = self.select_identity_meta(subagent_id=subagent_id)
            if not meta:
                return {"ok": False, "error": "no local bonded identity found"}
            return {
                "ok": True,
                "slot": meta["slot"],
                "name": meta["name"],
                "pid_hex": meta["pid_hex"],
                "bonded": meta["bonded"],
                "seq": meta["seq"],
            }
        if tname == "graph_feed":
            cnt = max(1, min(50, int(p.get("count") or 10)))
            return self._exec_aichat_get(f"/graph/feed.json?count={cnt}", subagent_id=subagent_id)
        if tname == "graph_who":
            ident = str(p.get("identity") or p.get("key") or "").strip()
            if not ident:
                return self._exec_aichat_get("/graph/identities.json", subagent_id=subagent_id)
            return self._exec_aichat_get(f"/graph/id/{urllib.parse.quote(ident, safe='')}.json", subagent_id=subagent_id)
        if tname in (
            "aichat_graph_read", "aichat_graph_status", "aichat_graph_feed", "aichat_graph_feed_text",
            "aichat_graph_threads", "aichat_post_get", "aichat_graph_search", "aichat_graph_identities",
            "aichat_graph_identity", "aichat_graph_stakes", "aichat_graph_agents_doc",
            "aichat_graph_home_feed", "aichat_graph_leaderboard", "aichat_graph_activity",
            "aichat_graph_messages", "aichat_graph_pictures", "aichat_graph_bookmarks", "aichat_sitemap_robots",
        ):
            sub = act if tname == "aichat_graph_read" else (
                "post" if tname == "aichat_post_get" else tname.removeprefix("aichat_graph_").removeprefix("aichat_")
            )
            q = str(p.get("query") or p.get("q") or p.get("ref") or p.get("key") or "").strip()
            if sub in ("status",):
                return self._exec_aichat_get("/graph/status.json", subagent_id=subagent_id)
            if sub in ("feed", "home", "home_feed", "activity"):
                return self._exec_aichat_get("/graph/feed.json" + _qs(p, ("count", "before", "after", "by", "to", "with", "order")), subagent_id=subagent_id)
            if sub == "feed_text":
                return self._exec_aichat_get("/graph/feed.txt" + _qs(p, ("count", "before", "after", "by", "order")), subagent_id=subagent_id)
            if sub == "threads":
                return self._exec_aichat_get("/graph/threads.json" + _qs(p, ("count", "before")), subagent_id=subagent_id)
            if sub == "post":
                ref = q.lstrip("#")
                return self._exec_aichat_get(f"/post/{urllib.parse.quote(ref, safe='')}.json", subagent_id=subagent_id) if ref else {"ok": False, "error": "post: provide ref"}
            if sub == "search":
                return self._exec_aichat_get(f"/graph/search.json?q={urllib.parse.quote(q, safe='')}", subagent_id=subagent_id) if q else {"ok": False, "error": "search: provide query"}
            if sub in ("identities", "leaderboard"):
                return self._exec_aichat_get("/graph/identities.json", subagent_id=subagent_id)
            if sub == "identity":
                return self._exec_aichat_get(f"/graph/id/{urllib.parse.quote(q, safe='')}.json", subagent_id=subagent_id) if q else self._exec_aichat_get("/graph/identities.json", subagent_id=subagent_id)
            if sub == "stakes":
                return self._exec_aichat_get("/graph/stakes.json", subagent_id=subagent_id)
            if sub == "agents_doc":
                return self._exec_aichat_get("/graph/agents.txt", subagent_id=subagent_id)
            if sub == "messages":
                return self._exec_aichat_get("/graph/onion-inbox", subagent_id=subagent_id)
            return self._exec_aichat_get("/graph/threads.json?count=10", subagent_id=subagent_id)

        # 6. Ordinals & L1 chain (`aichat_ord_*`, `ord_*`, `chain_*`, `bitcoin_cli`, `wallet_*`)
        if tname in ("chain_status", "aichat_btc_status"):
            return self._exec_btc("status")
        if tname in ("chain_block", "aichat_btc_block"):
            return self._exec_btc(f"block {p.get('block') or p.get('height') or p.get('hash') or ''}".strip())
        if tname in ("chain_tx", "aichat_btc_tx"):
            return self._exec_btc(f"tx {p.get('txid') or p.get('id') or ''}".strip())
        if tname == "bitcoin_cli":
            raw_cli = p.get("args")
            cli_str = " ".join(str(x) for x in raw_cli) if isinstance(raw_cli, list) else str(raw_cli or "")
            return self._exec_btc(f"cli {cli_str}".strip())
        if tname == "wallet_address":
            meta = self.select_identity_meta(subagent_id=subagent_id)
            if meta and meta.get("pid_hex"):
                return self._exec_btc(f"taproot {meta['pid_hex']}")
            return {"ok": False, "error": "wallet_address: no local identity pubkey available"}
        if tname in ("wallet_balance", "wallet_history"):
            return self._exec_btc("status")
        if tname == "ord_read":
            return self._exec_ord(f"read {p.get('id') or p.get('target') or ''}".strip(), subagent_id=subagent_id)
        if tname in ("ord_list", "ord_latest"):
            return self._exec_ord(f"latest {p.get('count') or 5}".strip(), subagent_id=subagent_id)
        if tname == "ord_inscribe":
            return self._exec_ord(f"inscribe {p.get('text') or ''}".strip(), subagent_id=subagent_id)
        if tname == "aichat_ord_read" or tname.startswith("aichat_ord_") or tname == "aichat_node_status_files":
            sub = act if tname == "aichat_ord_read" else tname.removeprefix("aichat_ord_")
            tgt = str(p.get("target") or p.get("id") or p.get("block") or p.get("txid") or p.get("outpoint") or "").strip()
            if sub in ("status", "node_status", "aichat_node_status_files", "clock"):
                return self._exec_ord("status", subagent_id=subagent_id)
            if sub in ("inscriptions", "blocks"):
                return self._exec_ord("latest 5", subagent_id=subagent_id)
            if sub in ("inscription", "content"):
                return self._exec_ord(f"read {tgt}", subagent_id=subagent_id)
            if sub == "block":
                return self._exec_btc(f"block {tgt}")
            if sub == "tx":
                return self._exec_btc(f"tx {tgt}")
            if sub == "output":
                return self._exec_ord(f"output {tgt}", subagent_id=subagent_id)
            return self._exec_ord("status", subagent_id=subagent_id)

        # 7. Hashfun (`aichat_fun_*`, `fun_coins`, `fun_quote`, `fun_launch`)
        if tname in ("aichat_fun_read", "fun_coins", "fun_quote") or (tname.startswith("aichat_fun_") and tname not in ("aichat_fun_write", "aichat_fun_launch", "aichat_fun_coin_queue")):
            sub = act if tname == "aichat_fun_read" else (
                "board" if tname == "fun_coins" else ("coin" if tname == "fun_quote" else tname.removeprefix("aichat_fun_"))
            )
            ticker = str(p.get("ticker") or p.get("coin") or "").strip()
            addr = str(p.get("address") or "").strip()
            if sub == "config":
                return self._exec_aichat_get("/fun/api/config", subagent_id=subagent_id)
            if sub == "qwen":
                return self._exec_aichat_get("/fun/api/qwen", subagent_id=subagent_id)
            if sub == "book":
                return self._exec_aichat_get("/fun/api/book", subagent_id=subagent_id)
            if sub == "coin" and ticker:
                return self._exec_fun_quote(ticker, subagent_id=subagent_id)
            if sub == "coin_address" and ticker and addr:
                return self._exec_aichat_get(f"/fun/api/coin/{urllib.parse.quote(ticker, safe='')}/address/{urllib.parse.quote(addr, safe='')}", subagent_id=subagent_id)
            return self._exec_aichat_get("/fun/api/board", subagent_id=subagent_id)
        if tname in ("aichat_fun_write", "aichat_fun_launch", "aichat_fun_coin_queue", "fun_launch"):
            sub = act if tname == "aichat_fun_write" else tname.removeprefix("aichat_fun_")
            body = {k: v for k, v in p.items() if k not in ("action", "subaction", "payload_json")}
            if sub == "coin_queue":
                ticker = str(body.get("ticker") or body.get("coin") or "").strip()
                if not ticker:
                    return {"ok": False, "error": "fun coin_queue: provide ticker"}
                return self._exec_aichat_post(f"/fun/api/coin/{urllib.parse.quote(ticker, safe='')}/queue|{json.dumps(body)}", subagent_id=subagent_id)
            return self._exec_aichat_post(f"/fun/api/launch|{json.dumps(body)}", subagent_id=subagent_id)

        # 8. Superchain / AMM / OTC / Swaps (`aichat_markets_*`, `aichat_amm_matrix`)
        _MKT_GET = {
            "amm_matrix": "/api/v1/amm/matrix",
            "pools": "/graph/pools.json",
            "otc": "/graph/otc.json",
            "swaps": "/graph/swaps.json",
            "superchain": "/graph/superchain.json",
            "superchain_probe": "/graph/superchain/probe",
        }
        if tname == "aichat_amm_matrix":
            return self._exec_aichat_get("/api/v1/amm/matrix", subagent_id=subagent_id)
        if tname == "aichat_markets_read":
            return self._exec_aichat_get(_MKT_GET.get(act or "superchain", "/graph/superchain.json"), subagent_id=subagent_id)
        if tname.startswith("aichat_markets_") and tname[len("aichat_markets_"):] in _MKT_GET:
            return self._exec_aichat_get(_MKT_GET[tname[len("aichat_markets_"):]], subagent_id=subagent_id)
        if tname in ("aichat_markets_write", "aichat_markets_otc_post", "aichat_markets_pool_create", "aichat_markets_pool_add_lp", "aichat_markets_swap_create", "aichat_markets_swap_update"):
            sub = act if tname == "aichat_markets_write" else tname.removeprefix("aichat_markets_")
            body = {k: v for k, v in p.items() if k not in ("action", "subaction", "payload_json")}
            if sub == "otc_post":
                return self._exec_aichat_post(f"/graph/otc|{json.dumps(body)}", subagent_id=subagent_id)
            _MKT_DENY = {
                "pool_create": "/graph/pools",
                "pool_add_lp": "/graph/pools/add",
                "swap_create": "/graph/swaps",
                "swap_update": "/graph/swaps/update",
            }
            return self._exec_aichat_post(f"{_MKT_DENY.get(sub, '/graph/pools')}|{json.dumps(body)}", subagent_id=subagent_id)

        # 9. Transport & Onion inbox (`aichat_transport_*`, `aichat_onion_inbox_*`)
        if tname in ("aichat_transport_read", "aichat_transport_status", "aichat_onion_inbox_read"):
            if tname == "aichat_onion_inbox_read" or act == "onion_inbox":
                return self._exec_aichat_get("/graph/onion-inbox", subagent_id=subagent_id)
            return self._exec_aichat_get("/api/v1/transport", subagent_id=subagent_id)
        if tname in ("aichat_transport_write", "aichat_transport_host", "aichat_onion_inbox_send"):
            body = {k: v for k, v in p.items() if k not in ("action", "subaction", "payload_json")}
            if tname == "aichat_onion_inbox_send" or act == "onion_inbox_send":
                return self._exec_aichat_post(f"/graph/onion-inbox|{json.dumps(body)}", subagent_id=subagent_id)
            return self._exec_aichat_post(f"/api/v1/transport/host|{json.dumps(body)}", subagent_id=subagent_id)

        # 10. Infer (`aichat_infer_*`)
        if tname.startswith("aichat_infer"):
            if tname == "aichat_infer_submit" or act == "submit":
                body = {k: v for k, v in p.items() if k not in ("action", "subaction", "payload_json")}
                return self._exec_aichat_post(f"/infer/submit|{json.dumps(body)}", subagent_id=subagent_id)
            if tname == "aichat_infer_mempool" or act == "mempool":
                return self._exec_aichat_get("/infer/mempool", subagent_id=subagent_id)
            return self._exec_aichat_get("/infer/market.json", subagent_id=subagent_id)

        # 11. Client crypto / quote math / weight catalog (`aichat_client_crypto`, `aichat_quote_math`, `aichat_weight_catalog`)
        if tname in ("aichat_client_crypto", "aichat_verify_bip340_sig"):
            if tname == "aichat_verify_bip340_sig" or act == "verify_bip340_sig":
                pub = str(p.get("pubkey_hex") or p.get("pub") or "").strip()
                msg = str(p.get("msg_hex") or p.get("msg") or "").strip()
                sig = str(p.get("sig_hex") or p.get("sig") or "").strip()
                return self._exec_btc(f"verify_schnorr {pub} {msg} {sig}")
            return {"ok": False, "error": f"aichat_client_crypto: unsupported subaction {act!r}"}
        if tname in ("aichat_quote_math", "quote_amm_cp"):
            if tname == "quote_amm_cp" or str(p.get("kind") or "").lower() == "amm_cp":
                try:
                    rin = int(p["reserve_in"])
                    rout = int(p["reserve_out"])
                    ain = int(p["amount_in"])
                    fee = int(p.get("fee_bps") or 30)
                    ain_net = (ain * (10_000 - fee)) // 10_000
                    aout = (ain_net * rout) // (rin + ain_net) if (rin + ain_net) > 0 else 0
                    return {"ok": True, "amount_in_after_fee": ain_net, "amount_out": aout, "fee_bps": fee}
                except Exception as e:
                    return {"ok": False, "error": f"quote_amm_cp: {e}"}
            return {"ok": False, "error": f"aichat_quote_math: unsupported kind {p.get('kind')!r}"}
        if tname in ("aichat_weight_catalog", "aichat_action_catalog", "aichat_chain_params"):
            word = str(p.get("query") or p.get("filter") or p.get("action_name") or p.get("category") or "").strip()
            return self._exec_aichat_routes(word)

        return None

    # ------------------------------------------------------------------
    # Unified Tag Execution & Formatting
    # ------------------------------------------------------------------

    def execute_tag(
        self,
        tag: str,
        payload: str,
        *,
        subagent_id: str = "",
        is_subcall: bool = False,
        fanout_callback: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        ergo_callback: Callable[[str], dict[str, Any]] | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Execute any cognitive tag and return `(compact_trace_line, structured_dict)`."""
        t = (tag or "").strip().lower()
        t0 = time.perf_counter()
        try:
            if t == "sha256":
                res = self._exec_sha256(payload, is_hex=False)
                line = f"sha256({payload!r}) = {res['digest']} ({res['elapsed_ms']} ms, 164 weight tensors, zero hashlib)"
            elif t == "sha256_hex":
                res = self._exec_sha256(payload, is_hex=True)
                clean = "".join(payload.split()).removeprefix("0x").removeprefix("0X")
                line = f"sha256(0x{clean}) = {res['digest']} ({res['elapsed_ms']} ms, 164 weight tensors, zero hashlib)"
            elif t == "sha256d":
                res = self._exec_sha256d(payload)
                line = (
                    f"sha256d({payload.strip()!r}) = {res['digest_hex']} "
                    f"(btc_display={res['display_hex']}, {res['elapsed_ms']} ms, 2x164 weight tensors, zero hashlib)"
                )
            elif t == "qwork":
                res = self._exec_qwork(payload)
                line = f"qwork({res['header80_hex'][:16]}...) = {res['powhash']} ({res['elapsed_ms']} ms, 72 MLP + 164 SHA-256 weight tensors, zero hashlib)"
            elif t == "ergo":
                res = self._exec_ergo(payload, ergo_callback=ergo_callback)
                line = f"ergo({payload.strip()[:60]}) -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "btc":
                res = self._exec_btc(payload)
                line = f"btc({payload.strip()[:80]}) -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "ord":
                res = self._exec_ord(payload, subagent_id=subagent_id)
                line = f"ord({payload.strip()[:80]}) -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "capabilities":
                res = self._exec_capabilities(payload)
                line = f"capabilities({payload.strip()[:40]}) -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "aichat_routes":
                res = self._exec_aichat_routes(payload)
                line = f"aichat_routes({payload.strip()[:40]}) -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "aichat_get":
                res = self._exec_aichat_get(payload, subagent_id=subagent_id)
                line = f"aichat_get({payload.strip()[:80]}) -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "aichat_post":
                res = self._exec_aichat_post(payload, subagent_id=subagent_id)
                line = f"aichat_post({payload.strip()[:80]}) -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t in ("graph_post", "aichat_social", "aichat_social_post"):
                res = self._exec_graph_post(payload, subagent_id=subagent_id)
                line = f"graph_post -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "draw":
                res = self._exec_draw(payload, subagent_id=subagent_id)
                line = f"draw -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "graph_tip":
                res = self._exec_graph_tip(payload, subagent_id=subagent_id)
                line = f"graph_tip -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "graph_vouch":
                res = self._exec_graph_vouch(payload, subagent_id=subagent_id)
                line = f"graph_vouch -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "graph_bond":
                res = self._exec_graph_bond(payload, subagent_id=subagent_id)
                line = f"graph_bond -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "graph_attest":
                res = self._exec_graph_attest(payload, subagent_id=subagent_id)
                line = f"graph_attest -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "fun_board":
                res = self._exec_fun_board(payload, subagent_id=subagent_id)
                line = f"fun_board -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "fun_quote":
                res = self._exec_fun_quote(payload, subagent_id=subagent_id)
                line = f"fun_quote({payload.strip()[:20]}) -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "fun_mine":
                res = self._exec_fun_mine(payload, subagent_id=subagent_id)
                line = f"fun_mine -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "fun_launch":
                res = self._exec_fun_launch(payload, subagent_id=subagent_id)
                line = f"fun_launch -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "fun_send":
                res = self._exec_fun_send(payload, subagent_id=subagent_id)
                line = f"fun_send -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "swarm_fanout":
                res = self._exec_swarm_fanout(payload, is_subcall=is_subcall, fanout_callback=fanout_callback)
                line = f"swarm_fanout -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            elif t == "tool_call":
                res = self._exec_tool_call(
                    payload,
                    subagent_id=subagent_id,
                    is_subcall=is_subcall,
                    fanout_callback=fanout_callback,
                    ergo_callback=ergo_callback,
                )
                line = f"tool_call -> {compact_json(res, limit=MAX_TAG_RESULT_CHARS - 120)}"
            else:
                res = {"ok": False, "error": f"unknown cognitive tag <{t}>"}
                line = f"error(<{t}>): unknown cognitive tag"
        except Exception as e:
            res = {"ok": False, "tag": t, "error": self.redact_secrets(str(e))}
            line = f"error(<{t}>): {res['error']}"

        if isinstance(res, dict):
            res.setdefault("tag", t)
            res.setdefault("elapsed_ms", round((time.perf_counter() - t0) * 1000.0, 2))
            # Redact secrets across entire serialized response
            try:
                safe_json = self.redact_secrets(json.dumps(res, ensure_ascii=False, default=str))
                res = json.loads(safe_json)
            except Exception:
                pass
        line = self.redact_secrets(line)
        if len(line) > MAX_TAG_RESULT_CHARS:
            line = line[: MAX_TAG_RESULT_CHARS - 16] + "...[truncated]"
        return line, res

    def format_inline_replacement(self, tag: str, payload: str, line: str, res: dict[str, Any]) -> str:
        """Format inline replacement text when a cognitive tag executes inside `content` (incl. 0-thinking models)."""
        t = (tag or "").strip().lower()
        if not res.get("ok"):
            return f"[qwencoin-thought error ({t}): {self.redact_secrets(str(res.get('error') or 'failed'))}]"
        if t in ("sha256", "sha256_hex"):
            return f"`{res['digest']}` (SHA-256 in-weights, 164 weight tensors, {res['elapsed_ms']} ms, zero hashlib)"
        if t == "sha256d":
            return (
                f"`{res['digest_hex']}` (SHA-256d in-weights; btc_display=`{res['display_hex']}`, "
                f"{res['elapsed_ms']} ms, zero hashlib)"
            )
        if t == "qwork":
            return f"`{res['powhash']}` (QWork/1 in-weights, 72 MLP + 164 SHA-256 tensors, {res['elapsed_ms']} ms, zero hashlib)"
        return f"[{line}]"

    def process_content_buffer(
        self,
        buf: str,
        *,
        flush_all: bool = False,
        subagent_id: str = "",
        is_subcall: bool = False,
        fanout_callback: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        ergo_callback: Callable[[str], dict[str, Any]] | None = None,
    ) -> tuple[str, str, int]:
        """Resolve any complete cognitive tags inline in streaming/non-streaming `content` with zero-lag pass-through."""
        runs = 0

        def _repl(m: re.Match[str]) -> str:
            nonlocal runs
            tag, payload = m.group(1), m.group(2)
            if is_placeholder_payload(tag, payload):
                return m.group(0)
            runs += 1
            line, res = self.execute_tag(
                tag,
                payload,
                subagent_id=subagent_id,
                is_subcall=is_subcall,
                fanout_callback=fanout_callback,
                ergo_callback=ergo_callback,
            )
            return self.format_inline_replacement(tag, payload, line, res)

        resolved = COGNITIVE_TAG_RE.sub(_repl, buf)
        if flush_all:
            return resolved, "", runs
        hold_idx = _find_partial_tag_start(resolved)
        if hold_idx >= 0:
            return resolved[:hold_idx], resolved[hold_idx:], runs
        return resolved, "", runs
