#!/usr/bin/env python3
"""Resource-aware 6-topology swarm & thinking-budget classifier (`<0.5ms`, stdlib-only).

Imported by `qwen_goose_router.py` to choose both the optimal thinking budget (`0`/`48`/`192`)
and the optimal execution topology (`single-zero`, `single-low`, `single-deep`, `draft-verify`,
`parallel-map-reduce`, `best-of-n-consensus`) based on prompt structure, tool presence, caller
headers, and LIVE AMD Radeon 8060S fleet resources (`idle_slots`, `zero_think_idle`,
`thinking_idle`, `ram_free_gib`, `p4i_busy`, `total_slots`).

Also implements KV-cache-safe proactive swarm advising (`inject_swarm_advisor_into_last_user`),
which appends a concise ephemeral 2-line advisor note ONLY to the last user turn — leaving
`messages[0]` (system prompt + tool definitions) byte-for-byte intact so warm KV caches stay hot.
"""
from __future__ import annotations

import re
from typing import Any

MIN_SWARM_RAM_GIB = 16.0
MAX_GPU_PARALLEL_WIDTH = 3

VALID_TOPOLOGIES: frozenset[str] = frozenset({
    "single-zero",
    "single-low",
    "single-deep",
    "draft-verify",
    "parallel-map-reduce",
    "best-of-n-consensus",
})
SWARM_TOPOLOGIES: frozenset[str] = frozenset({
    "draft-verify",
    "parallel-map-reduce",
    "best-of-n-consensus",
})

ZERO_THINK_ALIASES: frozenset[str] = frozenset({
    "swarm-zero-think",
    "zero-think",
    "swarm-fast",
    "fast",
    "qwen3-4b-qwencoin",
    "inkling-iq4-zero-think",
    "inkling-iq4-nothink",
})
AUTO_ROUTER_ALIASES: frozenset[str] = frozenset({
    "",
    "auto",
    "default",
    "qwen-auto",
    "swarm-auto",
    "swarm-coordinator",
    "coordinator",
})
SUBCALL_ALIASES: frozenset[str] = frozenset({
    "swarm-worker",
    "subagent",
    "swarm-parallel",
})

# Domain noun phrases that must NOT falsely trigger `draft-verify` on routine Qwencoin Q&A
_DOMAIN_NOUN_MASK_RE = re.compile(
    r"\b(proof[\s-]+of[\s-]+work|proof[\s-]+of[\s-]+stake|zero[\s-]+knowledge[\s-]+proofs?)\b",
    re.IGNORECASE,
)

# High-stakes correctness cues -> draft-verify (explicit verification/audit/proof-task asks only)
_DRAFT_VERIFY_RE = re.compile(
    r"\b("
    r"prove|proof|theorem|lemma|lean4?|formal(?:ly)?\s+verif(?:y|ication)|"
    r"verify|verification|audit|security\s+audit|"
    r"root[\s-]?cause|is\s+this\s+(?:right|correct|valid|safe|buggy)|"
    r"check\s+(?:my|this)|double[\s-]?check|find\s+(?:the\s+)?bug|"
    r"debug|race\s+condition|deadlock|derive|derivation|validate\s+(?:this|my)"
    r")\b",
    re.IGNORECASE,
)

# Open-ended high-leverage architecture / strategy / tradeoff cues -> best-of-n-consensus
_CONSENSUS_RE = re.compile(
    r"\b("
    r"architect(?:ure|ural)?|system\s+design|design\s+(?:a|an|the|our)|"
    r"trade[\s-]?offs?|strategy|strategic|best\s+way\s+to|"
    r"should\s+we\s+(?:use|build|choose|migrate|switch)|"
    r"pros\s+and\s+cons|roadmap|rfc|proposal"
    r")\b",
    re.IGNORECASE,
)

# Multi-item / comparative / rollcall cues -> parallel-map-reduce
_COMPARE_RE = re.compile(
    r"\bcompare\b.+\b(?:vs\.?|versus)\b",
    re.IGNORECASE | re.DOTALL,
)
_MULTI_PART_RE = re.compile(
    r"\b(each\s+of|report\s+on|summarize\s+each|for\s+each\s+of|roll\s*call|break\s+down\s+each)\b",
    re.IGNORECASE,
)
_NUMBERED_ITEM_RE = re.compile(r"(?:^|\n)\s*\d+[\.\)]\s+([^\n]{4,})")
_BULLET_ITEM_RE = re.compile(r"(?:^|\n)\s*[-*•]\s+([^\n]{4,})")

# Single-thread deep reasoning / coding cues -> single-deep
_SINGLE_DEEP_RE = re.compile(
    r"\b("
    r"refactor|implement|algorithm|optimi[sz]e|step[\s-]+by[\s-]+step|"
    r"analy[sz]e|analysis|stack\s*trace|traceback|segfault|benchmark|"
    r"exploit|vulnerability|multi[\s-]*(?:file|step)|"
    r"write\s+(?:a\s+)?(?:complete|full)\s+(?:script|program|module|class|suite)"
    r")\b",
    re.IGNORECASE,
)
_CODE_BLOCK_RE = re.compile(r"```|\b(?:def|class|function|async\s+def|fn|struct|impl)\s+\w+\s*[\(\{:]")

# Goose / chat-harness background session-title / description / metadata micro-prompts:
# MUST NEVER trigger multi-slot swarm auto_execute; always fast-path to single-zero on :19403!
_METADATA_TITLE_RE = re.compile(
    r"\b("
    r"session\s+(?:name|title|description)|"
    r"(?:short|brief|concise|four[- ]word|3[-–\s]+(?:to\s+)?5[- ]+words?|few[- ]+words?)\s+(?:title|description|summary|name)|"
    r"(?:generate|create|write|provide|return|output|give)\s+(?:a\s+)?(?:short\s+|brief\s+|concise\s+)?(?:session\s+)?(?:title|name|description)|"
    r"summarize\s+(?:this\s+|the\s+)?(?:conversation|message|prompt|session)?\s*into\s+a\s+(?:short\s+|brief\s+|concise\s+)?(?:title|description|name)|"
    r"title\s+for\s+(?:this\s+)?(?:conversation|chat|session)|"
    r"(?:4|four)\s+words\s+or\s+(?:less|fewer)|"
    r"no\s+more\s+than\s+[3-9]\s+words"
    r")\b",
    re.IGNORECASE,
)

SWARM_ADVISOR_MARKER = "[Router Swarm Advisor:"

_WRAPPER_TAG_BLOCKS_RE = re.compile(
    r"<(context|mention|turn-context|current-time)\b[^>]*>.*?</\1>",
    re.IGNORECASE | re.DOTALL,
)
_ADVISOR_LINE_RE = re.compile(
    r"(?:^|\n)\[Router Swarm Advisor:[^\n]*(?:\n\[Proactive Swarm Hint:[^\n]*)?",
    re.IGNORECASE,
)


def _strip_wrapper_tags(text: str) -> str:
    """Strip Buzz/chat wrapper blocks (`<context>`, `<mention>`, `<turn-context>`, `<current-time>`)
    and `[Router Swarm Advisor: ...]` lines before running subtask extraction or regex cues.
    """
    s = str(text or "")
    if not s:
        return ""
    s = _WRAPPER_TAG_BLOCKS_RE.sub(" ", s)
    s = _ADVISOR_LINE_RE.sub("", s)
    return s.strip()


def get_header_ci(headers: Any, name: str) -> str:
    """Case-insensitive header lookup supporting both `dict` and `HTTPMessage`."""
    if headers is None:
        return ""
    if isinstance(headers, dict):
        target = name.lower()
        for k, v in headers.items():
            if str(k).lower() == target:
                return str(v or "")
        return ""
    getter = getattr(headers, "get", None)
    if callable(getter):
        return str(getter(name) or "")
    return ""


def msg_text(msg: Any) -> str:
    """Extract plain text content from an OpenAI message dict (str or multipart list)."""
    if not isinstance(msg, dict):
        return ""
    c = msg.get("content")
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(str(p.get("text") or "") for p in c if isinstance(p, dict))
    return ""


def extract_subtasks(text: str) -> list[str]:
    """Deterministically extract independent slices for `parallel-map-reduce` (<0.1ms)."""
    s = _strip_wrapper_tags(text)
    if not s:
        return []

    numbered = [m.group(1).strip() for m in _NUMBERED_ITEM_RE.finditer(s)]
    if len(numbered) >= 2:
        return numbered[:MAX_GPU_PARALLEL_WIDTH]

    bullets = [m.group(1).strip() for m in _BULLET_ITEM_RE.finditer(s)]
    if len(bullets) >= 2:
        return bullets[:MAX_GPU_PARALLEL_WIDTH]

    # Distinct '?' questions
    if s.count("?") >= 2:
        q_parts = [p.strip() + "?" for p in s.split("?")[:-1] if len(p.strip()) >= 8]
        if len(q_parts) >= 2:
            return q_parts[:MAX_GPU_PARALLEL_WIDTH]

    # Comparative "compare A vs B vs C"
    if _COMPARE_RE.search(s):
        body = re.sub(r"^.*?\bcompare\b\s*", "", s, count=1, flags=re.IGNORECASE | re.DOTALL)
        # Trim trailing qualifier ("on speed, RAM, and reasoning") when extracting subjects
        subj_part = re.split(r"\b(?:on|for|across|regarding|in terms of)\b", body, maxsplit=1, flags=re.IGNORECASE)[0]
        items = [x.strip(" .,:;?") for x in re.split(r"\b(?:vs\.?|versus)\b|,", subj_part, flags=re.IGNORECASE) if x.strip(" .,:;?")]
        if len(items) >= 2:
            return [f"Analyze {item} in the context of: {s}" for item in items[:MAX_GPU_PARALLEL_WIDTH]]
        return [f"Analyze first option in: {s}", f"Analyze second option in: {s}"]

    # Multi-item cues ("report on X, Y, and Z", "each of ...")
    if _MULTI_PART_RE.search(s):
        m = _MULTI_PART_RE.search(s)
        tail = s[m.end():].strip(" :.-") if m else s
        tail = re.split(r"[.!?\n]", tail, maxsplit=1)[0]
        parts = [p.strip(" ,;:") for p in re.split(r",\s*(?:and\s+)?|\s+and\s+", tail) if len(p.strip(" ,;:")) >= 2]
        if len(parts) >= 2:
            return [f"Focus specifically on '{p}' for: {s}" for p in parts[:MAX_GPU_PARALLEL_WIDTH]]
        return [f"Cover part 1 of: {s}", f"Cover part 2 of: {s}"]

    return []


def small_model_rank(model: str) -> int:
    """Rank Qwencoin-family models smallest/fastest first (for micro metadata/title turns)."""
    low = (model or "").strip().lower()
    if any(k in low for k in ("0.8b", "1b", "1.5b", "2b", "3b", "4b")):
        return 0
    if any(k in low for k in ("7b", "8b", "9b")):
        return 1
    if any(k in low for k in ("14b", "26b", "27b", "30b", "35b", "inkling")):
        return 2
    return 1


def _select_recommended_slots(
    topology: str,
    slots: list[dict[str, Any]],
    max_width: int,
    heavy_kv_ports: set[int] | None = None,
    prefer_small_zero: bool = False,
) -> list[dict[str, Any]]:
    """Build concrete slot recommendations from live `fleet_state['slots']`.

    Deprioritizes ports in `heavy_kv_ports` (e.g. `:19401` holding `@amd`'s warm 19.5K KV cache)
    whenever any other idle slot is available, preventing swarm workers/synthesizers from evicting
    stateful agents' KV caches!
    """
    heavy_set = {int(p) for p in (heavy_kv_ports or set())}
    idle = [s for s in slots if s.get("idle", True)]
    if not idle:
        idle = list(slots)
    thinking = [s for s in idle if str(s.get("thinking_rating") or "thinking") == "thinking"]
    zero = [s for s in idle if str(s.get("thinking_rating") or "") == "zero"]

    # Deprioritize heavy-KV-protected ports FIRST, then prefer Inkling flagships (or smallest fast 4B for metadata_micro)
    thinking.sort(key=lambda s: (1 if int(s.get("port") or 0) in heavy_set else 0, 0 if "inkling" in str(s.get("model", "")).lower() else 1, int(s.get("port") or 0)))
    if prefer_small_zero:
        zero.sort(key=lambda s: (1 if int(s.get("port") or 0) in heavy_set else 0, small_model_rank(str(s.get("model", ""))), int(s.get("port") or 0)))
    else:
        zero.sort(key=lambda s: (1 if int(s.get("port") or 0) in heavy_set else 0, 0 if "inkling" in str(s.get("model", "")).lower() else 1, int(s.get("port") or 0)))

    def _fmt(slot: dict[str, Any], role: str, budget: int) -> dict[str, Any]:
        return {
            "role": role,
            "port": int(slot.get("port") or 0),
            "model": str(slot.get("model") or ""),
            "thinking_rating": str(slot.get("thinking_rating") or "thinking"),
            "thinking_budget": budget,
        }

    if topology == "single-zero":
        pick = (zero or idle)[:1]
        return [_fmt(pick[0], "primary", 0)] if pick else []
    if topology == "single-low":
        pick = (thinking or idle)[:1]
        return [_fmt(pick[0], "primary", 48)] if pick else []
    if topology == "single-deep":
        pick = (thinking or idle)[:1]
        return [_fmt(pick[0], "primary", 192)] if pick else []

    if topology == "draft-verify":
        out: list[dict[str, Any]] = []
        author = (thinking or idle)[0] if (thinking or idle) else None
        if author is None:
            return []
        out.append(_fmt(author, "author", 192))
        author_port = int(author.get("port") or 0)
        author_model = str(author.get("model") or "").lower()
        # Prefer non-heavy-KV, 0-think rated or distinct-architecture verifier on a different port
        verifier_pool = [s for s in idle if int(s.get("port") or 0) != author_port]
        verifier_pool.sort(
            key=lambda s: (
                1 if int(s.get("port") or 0) in heavy_set else 0,
                0 if str(s.get("thinking_rating") or "") == "zero" else 1,
                0 if str(s.get("model") or "").lower() != author_model else 1,
                0 if "inkling" in str(s.get("model") or "").lower() else 1,
                int(s.get("port") or 0),
            )
        )
        if verifier_pool:
            v = verifier_pool[0]
            v_budget = 0 if str(v.get("thinking_rating") or "") == "zero" else 48
            out.append(_fmt(v, "verifier", v_budget))
        return out

    if topology == "parallel-map-reduce":
        width = max(1, min(MAX_GPU_PARALLEL_WIDTH, max_width, len(idle)))
        # Fan out across fast/zero-think & secondary slots first, reserving a non-heavy-KV flagship to synthesize
        synth = (thinking or idle)[0] if (thinking or idle) else None
        synth_port = int(synth.get("port") or 0) if synth else -1
        workers_pool = [s for s in idle if int(s.get("port") or 0) != synth_port]
        workers_pool.sort(
            key=lambda s: (
                1 if int(s.get("port") or 0) in heavy_set else 0,
                0 if str(s.get("thinking_rating") or "") == "zero" else 1,
                int(s.get("port") or 0),
            )
        )
        chosen_workers = workers_pool[:width]
        if len(chosen_workers) < width and synth is not None:
            chosen_workers.append(synth)
        out = [
            _fmt(w, f"worker-{i + 1}", 0 if str(w.get("thinking_rating") or "") == "zero" else 48)
            for i, w in enumerate(chosen_workers[:width])
        ]
        if synth is not None:
            out.append(_fmt(synth, "synthesizer", 0))
        return out

    if topology == "best-of-n-consensus":
        out = []
        if not idle:
            return out
        first = (thinking or idle)[0]
        out.append(_fmt(first, "perspective-1", 192))
        first_port = int(first.get("port") or 0)
        first_model = str(first.get("model") or "").lower()
        others = [s for s in idle if int(s.get("port") or 0) != first_port]
        # Prefer non-heavy-KV, distinct model family/size (e.g. qwen3.5-9b-qwencoin alongside inkling-iq4), then 2nd Inkling
        others.sort(
            key=lambda s: (
                1 if int(s.get("port") or 0) in heavy_set else 0,
                0 if (str(s.get("model") or "").lower() != first_model and str(s.get("thinking_rating") or "") == "thinking") else 1,
                0 if str(s.get("model") or "").lower() != first_model else 1,
                0 if "inkling" in str(s.get("model") or "").lower() else 1,
                int(s.get("port") or 0),
            )
        )
        if others:
            p2 = others[0]
            p2_budget = 0 if str(p2.get("thinking_rating") or "") == "zero" else 192
            out.append(_fmt(p2, "perspective-2", p2_budget))
        return out

    return []


def classify_topology(
    orig_msgs: list[Any],
    tools: list[Any] | None = None,
    requested_model: str = "",
    headers: Any = None,
    fleet_state: dict[str, Any] | None = None,
    *,
    is_stream: bool = False,
    max_tokens: int | None = None,
) -> dict[str, Any]:
    """Classify prompt + live fleet resources into one of 6 topologies in `<0.5ms`."""
    fs = fleet_state if isinstance(fleet_state, dict) else {}
    slots = list(fs.get("slots") or [])
    total_slots = int(fs.get("total_slots", len(slots)))
    idle_slots = int(fs.get("idle_slots", sum(1 for s in slots if s.get("idle", True))))
    zero_think_idle = int(
        fs.get("zero_think_idle", sum(1 for s in slots if s.get("idle", True) and s.get("thinking_rating") == "zero"))
    )
    thinking_idle = int(
        fs.get("thinking_idle", sum(1 for s in slots if s.get("idle", True) and s.get("thinking_rating") != "zero"))
    )
    ram_free_gib = float(fs.get("ram_free_gib", 32.0))
    p4i_busy = bool(fs.get("p4i_busy", False))

    resources = {
        "idle_slots": idle_slots,
        "zero_think_idle": zero_think_idle,
        "thinking_idle": thinking_idle,
        "ram_free_gib": round(ram_free_gib, 2),
        "p4i_busy": p4i_busy,
        "total_slots": total_slots,
    }

    msgs = orig_msgs if isinstance(orig_msgs, list) else []
    has_tools = bool(tools and len(tools) > 0)
    total_prompt_chars = sum(len(msg_text(m)) for m in msgs)
    last_role = str(msgs[-1].get("role") or "").lower() if (msgs and isinstance(msgs[-1], dict)) else ""
    raw_last_user = ""
    for m in reversed(msgs):
        if isinstance(m, dict) and str(m.get("role") or "").lower() == "user":
            raw_last_user = msg_text(m).strip()
            break
    last_user_text = _strip_wrapper_tags(raw_last_user)
    u_len = len(last_user_text)
    verify_text = _DOMAIN_NOUN_MASK_RE.sub(" ", last_user_text)

    # Detect Goose / harness background session-title / description / metadata micro-prompts
    sys_parts: list[str] = []
    for m in msgs:
        if isinstance(m, dict) and str(m.get("role") or "").lower() == "system":
            stxt = msg_text(m)
            # Exclude our injected self-awareness block when scanning for harness metadata directives
            marker_i = stxt.find("[STACCS_QWENCOIN_SELF_AWARENESS_V1]")
            if marker_i >= 0:
                stxt = stxt[:marker_i]
            if stxt.strip():
                sys_parts.append(stxt.strip())
    sys_text_clean = "\n".join(sys_parts)
    is_small_max_tokens = False
    if max_tokens is not None:
        try:
            mt_val = int(max_tokens)
            if 0 < mt_val <= 64:
                is_small_max_tokens = True
        except (TypeError, ValueError):
            pass
    is_metadata_prompt = (not has_tools) and (
        is_small_max_tokens
        or bool(_METADATA_TITLE_RE.search(sys_text_clean))
        or bool(_METADATA_TITLE_RE.search(raw_last_user))
    )

    req = (requested_model or "").strip().lower()
    thinking_mode = get_header_ci(headers, "X-Thinking-Mode").strip().lower()
    topo_override = get_header_ci(headers, "X-Swarm-Topology").strip().lower()
    swarm_auto = get_header_ci(headers, "X-Swarm-Auto").strip().lower() or "auto"
    is_subcall = (get_header_ci(headers, "X-Swarm-Subcall").strip() == "1") or (req in SUBCALL_ALIASES)

    subtasks: list[str] = []
    degraded_from: str | None = None
    target_topo: str = "single-low"
    tier: str = "low"
    budget: int = 48
    reason: str = f"medium_prompt:{u_len}c"

    # 1. Explicit header overrides (highest priority)
    if topo_override in VALID_TOPOLOGIES:
        target_topo = topo_override
        reason = f"header:X-Swarm-Topology={topo_override}"
        if target_topo == "single-zero":
            tier, budget = "zero", 0
        elif target_topo == "single-low":
            tier, budget = "low", 48
        elif target_topo == "parallel-map-reduce":
            subtasks = extract_subtasks(last_user_text) or [last_user_text]
            tier = "deep" if (u_len > 700 or _SINGLE_DEEP_RE.search(last_user_text) or _CODE_BLOCK_RE.search(last_user_text)) else "low"
            budget = 192 if tier == "deep" else 48
        else:
            tier, budget = "deep", 192
    elif thinking_mode in ("zero", "off", "none", "0", "nothink", "no-think", "zero-think"):
        target_topo, tier, budget, reason = "single-zero", "zero", 0, "header:X-Thinking-Mode=zero"
    elif thinking_mode in ("low", "light", "brief", "short"):
        target_topo, tier, budget, reason = "single-low", "low", 48, "header:X-Thinking-Mode=low"
    elif thinking_mode in ("deep", "high", "full", "on", "max"):
        target_topo, tier, budget, reason = "single-deep", "deep", 192, "header:X-Thinking-Mode=deep"
    # 2. Explicit zero-think aliases/models
    elif req in ZERO_THINK_ALIASES or any(tok in req for tok in ("zero-think", "zerothink", "nothink", "no-think")):
        target_topo, tier, budget, reason = "single-zero", "zero", 0, f"model:{req}"
    # 2b. Goose / harness session-title / metadata micro-prompts ALWAYS fast-path to single-zero!
    elif is_metadata_prompt:
        meta_tag = f"small_max_tokens:{max_tokens}" if is_small_max_tokens else "session_title_or_metadata"
        target_topo, tier, budget, reason = "single-zero", "zero", 0, f"metadata_micro:{meta_tag}"
    # 3. CRITICAL KV-CACHE PRESERVATION: Turn 2+ of a tool loop MUST short-circuit BEFORE
    #    swarm classification so it never mutates an earlier user turn or busts warm KV cache!
    elif last_role == "tool":
        target_topo, tier, budget, reason = "single-low", "low", 48, "tool_turn"
    # 4. Internal subcalls or explicit single-slot pins never trigger nested swarm topologies
    elif is_subcall or (req not in AUTO_ROUTER_ALIASES and req not in ("swarm-heavy", "heavy")):
        if u_len > 700 or _CODE_BLOCK_RE.search(last_user_text) or _SINGLE_DEEP_RE.search(last_user_text) or _DRAFT_VERIFY_RE.search(verify_text) or last_user_text.count("\n") >= 8:
            target_topo, tier, budget, reason = "single-deep", "deep", 192, "subcall_or_pin:deep"
        elif u_len < 180:
            target_topo, tier, budget, reason = "single-zero", "zero", 0, f"subcall_or_pin:short_{u_len}c"
        else:
            target_topo, tier, budget, reason = "single-low", "low", 48, f"subcall_or_pin:medium_{u_len}c"
    else:
        # 5. Automatic 6-topology classification!
        subtasks = extract_subtasks(last_user_text)
        m_verify = _DRAFT_VERIFY_RE.search(verify_text)
        m_cons = _CONSENSUS_RE.search(last_user_text)
        m_deep = _SINGLE_DEEP_RE.search(last_user_text)

        if len(subtasks) >= 2:
            target_topo = "parallel-map-reduce"
            tier = "deep" if (u_len > 700 or m_deep or _CODE_BLOCK_RE.search(last_user_text)) else "low"
            budget = 192 if tier == "deep" else 48
            reason = f"multi_part:{len(subtasks)}_slices"
        elif m_verify:
            target_topo = "draft-verify"
            tier, budget = "deep", 192
            reason = f"high_stakes_verify:{m_verify.group(1).lower()}"
        elif m_cons:
            target_topo = "best-of-n-consensus"
            tier, budget = "deep", 192
            reason = f"architecture_consensus:{m_cons.group(1).lower()}"
        elif req in ("swarm-heavy", "heavy"):
            target_topo, tier, budget, reason = "single-deep", "deep", 192, f"model:{req}"
        elif u_len > 700:
            target_topo, tier, budget, reason = "single-deep", "deep", 192, f"long_prompt:{u_len}c"
        elif _CODE_BLOCK_RE.search(last_user_text):
            target_topo, tier, budget, reason = "single-deep", "deep", 192, "code_block"
        elif m_deep:
            target_topo, tier, budget, reason = "single-deep", "deep", 192, f"deep_keyword:{m_deep.group(1).lower()}"
        elif last_user_text.count("\n") >= 8:
            target_topo, tier, budget, reason = "single-deep", "deep", 192, "multiline_complex"
        elif u_len < 180:
            target_topo, tier, budget, reason = "single-zero", "zero", 0, f"short_prompt:{u_len}c"
        else:
            target_topo, tier, budget, reason = "single-low", "low", 48, f"medium_prompt:{u_len}c"

    # 6. Live resource gate for swarm topologies (degrade cleanly to single-deep if tight!)
    topology = target_topo
    swarm_eligible = False
    if target_topo in SWARM_TOPOLOGIES:
        if is_subcall:
            degraded_from = target_topo
            topology = "single-deep"
            tier, budget = "deep", 192
            reason = f"degraded:{target_topo}->single-deep(nested_subcall_guard)"
        elif p4i_busy:
            degraded_from = target_topo
            topology = "single-deep"
            tier, budget = "deep", 192
            reason = f"degraded:{target_topo}->single-deep(p4i_busy)"
        elif ram_free_gib < MIN_SWARM_RAM_GIB:
            degraded_from = target_topo
            topology = "single-deep"
            tier, budget = "deep", 192
            reason = f"degraded:{target_topo}->single-deep(ram_free={ram_free_gib:.1f}GiB<{MIN_SWARM_RAM_GIB:.0f}GiB)"
        else:
            min_needed = 2
            if idle_slots < min_needed:
                degraded_from = target_topo
                topology = "single-deep"
                tier, budget = "deep", 192
                reason = f"degraded:{target_topo}->single-deep(idle_slots={idle_slots}<{min_needed})"
            else:
                swarm_eligible = True

    # 7. Determine backend_rating_pref and proactive swarm_action
    if topology == "single-zero":
        # Smart KV-cache preservation: route tool-less short prompts & metadata/title micro-prompts
        # directly to 0-think rated slots (:19403/:19405), while keeping heavy tool-prefix callers
        # on their warm sticky-KV slot with budget=0!
        backend_rating_pref = (
            "zero"
            if is_metadata_prompt or (not has_tools and total_prompt_chars < 4000) or (req in ZERO_THINK_ALIASES)
            else "thinking"
        )
    else:
        backend_rating_pref = "thinking"

    if not swarm_eligible or swarm_auto == "off":
        swarm_action = "none"
    elif has_tools:
        # Stateful tool agents (Goose / @amd): proactive advisor on last user message (zero KV bust!)
        swarm_action = "proactive_advise"
    elif swarm_auto == "advise":
        swarm_action = "proactive_advise"
    else:
        # Tool-less callers (auto / execute): auto-execute ALL 3 swarm topologies on BOTH stream=False & stream=True!
        swarm_action = "auto_execute"

    if not swarm_eligible:
        max_parallel_width = 1
    elif topology == "parallel-map-reduce":
        max_parallel_width = max(1, min(len(subtasks) or 2, idle_slots, MAX_GPU_PARALLEL_WIDTH))
    else:
        max_parallel_width = max(1, min(MAX_GPU_PARALLEL_WIDTH, idle_slots))
    heavy_kv_ports = {int(p) for p in (fs.get("heavy_kv_ports") or [])}
    prefer_small_zero = reason.startswith("metadata_micro:")
    recommended_slots = _select_recommended_slots(
        topology,
        slots,
        max_parallel_width,
        heavy_kv_ports=heavy_kv_ports,
        prefer_small_zero=prefer_small_zero,
    )

    return {
        "topology": topology,
        "tier": tier,
        "thinking_budget": budget,
        "backend_rating_pref": backend_rating_pref,
        "prefer_small_zero": prefer_small_zero,
        "swarm_eligible": swarm_eligible,
        "swarm_action": swarm_action,
        "recommended_slots": recommended_slots,
        "max_parallel_width": max_parallel_width,
        "reason": reason,
        "degraded_from": degraded_from,
        "resources": resources,
        "subtasks": subtasks if topology == "parallel-map-reduce" else [],
    }


def extract_tool_names(tools: list[Any] | None) -> list[str]:
    """Extract tool function names from an OpenAI `tools` list."""
    out: list[str] = []
    for t in (tools or []):
        if isinstance(t, dict):
            fn = t.get("function")
            name = str((fn.get("name") if isinstance(fn, dict) else t.get("name")) or "").strip()
            if name:
                out.append(name)
        elif isinstance(t, str) and t.strip():
            out.append(t.strip())
    return out


def _find_swarm_fanout_tool(tool_names: list[str] | None) -> str | None:
    """Return the preferred swarm fanout tool name, favoring `qwencoin-swarm` MCP tools."""
    fallback: str | None = None
    for nm in (tool_names or []):
        raw = str(nm or "").strip()
        low = raw.lower()
        if not low:
            continue
        is_fanout = low == "swarm_fanout" or low.endswith("__swarm_fanout") or low.endswith("/swarm_fanout")
        if is_fanout and "qwencoin-swarm" in low:
            return raw
        if is_fanout and fallback is None:
            fallback = raw
    return fallback


def _has_swarm_fanout_tool(tool_names: list[str] | None) -> bool:
    return _find_swarm_fanout_tool(tool_names) is not None


def build_swarm_advisor_note(decision: dict[str, Any], tool_names: list[str] | None = None) -> str:
    """Build a crisp 2-line ephemeral advisor note for the last user turn."""
    topo = decision.get("topology", "single-deep")
    res = decision.get("resources") or {}
    recs = decision.get("recommended_slots") or []
    rec_txt = ", ".join(
        f"{r.get('role')}=:{r.get('port')}({r.get('model')},rating={r.get('thinking_rating')})"
        for r in recs[:4]
    ) or "auto"
    fanout_tool = _find_swarm_fanout_tool(tool_names)
    if fanout_tool is not None:
        if "qwencoin-swarm" in fanout_tool.lower():
            hint = (
                f"[Proactive Swarm Hint: Fleet headroom is available — prefer the `{fanout_tool}` MCP tool "
                f"(invoke `swarm_fanout`) for `{topo}` verification/parallel analysis right now without waiting to be asked.]"
            )
        else:
            hint = (
                "[Proactive Swarm Hint: Fleet headroom is available — proactively offer or invoke `swarm_fanout` "
                f"for `{topo}` verification/parallel analysis right now without waiting to be asked.]"
            )
    else:
        hint = (
            "[Proactive Swarm Hint: Fleet headroom is available — you can proactively offer parallel/verified "
            'swarm execution via `POST http://127.0.0.1:19410/swarm/fanout` with `{"prompt":"...","max_workers":3}` '
            f'or `{{"tasks":[...]}}` for `{topo}` analysis right now without waiting to be asked.]'
        )
    return (
        f"{SWARM_ADVISOR_MARKER} topology={topo} | idle_slots={res.get('idle_slots', 0)} "
        f"(thinking={res.get('thinking_idle', 0)}, zero_think={res.get('zero_think_idle', 0)}, "
        f"ram_free={res.get('ram_free_gib', 0)}GiB) | recommended={rec_txt}]\n"
        f"{hint}"
    )


def inject_swarm_advisor_into_last_user(
    messages: list[Any],
    decision: dict[str, Any],
    tool_names: list[str] | None = None,
) -> list[Any]:
    """Append ephemeral 2-line `[Router Swarm Advisor]` ONLY to the last user message.

    CRITICAL KV-CACHE GUARANTEE: NEVER mutates `messages[0]` (system prompt + tools prefix),
    keeping warm 19K+ KV prefixes 100% intact for Goose / `@amd`!
    """
    if not messages or not isinstance(messages, list):
        return messages
    note = build_swarm_advisor_note(decision, tool_names=tool_names)
    out = [dict(m) if isinstance(m, dict) else m for m in messages]
    for idx in range(len(out) - 1, -1, -1):
        m = out[idx]
        if not isinstance(m, dict) or str(m.get("role") or "").lower() != "user":
            continue
        # Never mutate index 0 if index 0 is a system message (role check above already ensures role == 'user')
        content = m.get("content")
        if isinstance(content, str):
            if SWARM_ADVISOR_MARKER not in content:
                m["content"] = content.rstrip() + "\n\n" + note
            return out
        if isinstance(content, list):
            joined = "\n".join(str(p.get("text") or "") for p in content if isinstance(p, dict))
            if SWARM_ADVISOR_MARKER not in joined:
                m["content"] = list(content) + [{"type": "text", "text": "\n\n" + note}]
            return out
        return out
    return out
