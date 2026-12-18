#!/usr/bin/env python3
"""Native vLLM / SGLang Tool & Reasoning Parser for Amazon Ergo (`Ergo-Qwencoin`).

Implements complete streaming and non-streaming extraction for Amazon Ergo's
native control-token wire protocol (verified against `chat_template.jinja` and
`tokenizer_config.json`):

  - Turn separator:      `Label<ctrl0>...<ctrl100>`
  - Assistant anchor:    `Assistant<ctrl0>`
  - Reasoning block:     `<ctrl1> ... <ctrl2>`
  - Tool call block(s):  `<ctrl3>{"name":"...","arguments":{...}}<ctrl4>` (repeatable)
  - Tool result turn:    `CodeExecutor<ctrl0>...<ctrl100>`
  - Turn terminators:    `<ctrl100>`, `<eos>`

Works in three modes with zero mandatory third-party dependencies:
  1. Standalone Python library (standard OpenAI `ChatCompletion` & vLLM structures).
  2. Drop-in vLLM plugin (`--tool-parser-plugin ergo_tool_parser.py --tool-call-parser ergo`
     and `--reasoning-parser-plugin ergo_tool_parser.py --reasoning-parser ergo`) when
     `vllm` is installed in the serving environment.
  3. SGLang-compatible detector (`ErgoSGLangToolDetector`).
"""
from __future__ import annotations

import ast
import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

# ---------------------------------------------------------------------------
# Ergo wire-format constants (exact match to Amazon-FMR/Ergo chat_template)
# ---------------------------------------------------------------------------
ERGO_TURN_SEP = "<ctrl0>"
ERGO_REASONING_START = "<ctrl1>"
ERGO_REASONING_END = "<ctrl2>"
ERGO_TOOL_CALL_START = "<ctrl3>"
ERGO_TOOL_CALL_END = "<ctrl4>"
ERGO_INLINE_RESULT_START = "<ctrl5>"
ERGO_INLINE_RESULT_END = "<ctrl6>"
ERGO_TURN_END = "<ctrl100>"
ERGO_EOS_TOKEN = "<eos>"
ERGO_ASSISTANT_ANCHOR = f"Assistant{ERGO_TURN_SEP}"
ERGO_TOOL_ROLE_LABEL = "CodeExecutor"

ERGO_CONTROL_TOKENS: tuple[str, ...] = (
    ERGO_TURN_SEP,
    ERGO_REASONING_START,
    ERGO_REASONING_END,
    ERGO_TOOL_CALL_START,
    ERGO_TOOL_CALL_END,
    ERGO_INLINE_RESULT_START,
    ERGO_INLINE_RESULT_END,
    ERGO_TURN_END,
    ERGO_EOS_TOKEN,
)

_TRAILING_COMMA_RE = re.compile(r",(\s*[}\]])")
_CODE_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.DOTALL | re.IGNORECASE)


def default_tool_call_id(index: int = 0) -> str:
    """Generate an OpenAI-compatible tool call identifier."""
    return f"call_ergo_{uuid.uuid4().hex[:12]}_{index}"


# ---------------------------------------------------------------------------
# OpenAI / vLLM protocol structures (native vLLM when installed, clean fallbacks otherwise)
# ---------------------------------------------------------------------------
_HAS_VLLM = False
_VLLM_TOOL_PARSER_BASE: type[Any] = object
_VLLM_REASONING_PARSER_BASE: type[Any] = object
_VLLM_TOOL_PARSER_MANAGER: Any = None
_VLLM_REASONING_PARSER_MANAGER: Any = None

try:  # pragma: no cover - active when loaded inside a live vLLM server
    from vllm.entrypoints.openai.protocol import (  # type: ignore[import-not-found]
        DeltaFunctionCall as _VllmDeltaFunctionCall,
        DeltaMessage as _VllmDeltaMessage,
        DeltaToolCall as _VllmDeltaToolCall,
        ExtractedToolCallInformation as _VllmExtractedToolCallInformation,
        FunctionCall as _VllmFunctionCall,
        ToolCall as _VllmToolCall,
    )
    from vllm.entrypoints.openai.tool_parsers import (  # type: ignore[import-not-found]
        ToolParser as _VllmToolParser,
        ToolParserManager as _VllmToolParserManager,
    )

    _HAS_VLLM = True
    _VLLM_TOOL_PARSER_BASE = _VllmToolParser
    _VLLM_TOOL_PARSER_MANAGER = _VllmToolParserManager
    try:
        from vllm.reasoning import (  # type: ignore[import-not-found]
            ReasoningParser as _VllmReasoningParser,
            ReasoningParserManager as _VllmReasoningParserManager,
        )

        _VLLM_REASONING_PARSER_BASE = _VllmReasoningParser
        _VLLM_REASONING_PARSER_MANAGER = _VllmReasoningParserManager
    except Exception:
        pass
except Exception:
    _VllmFunctionCall = None
    _VllmToolCall = None
    _VllmExtractedToolCallInformation = None
    _VllmDeltaFunctionCall = None
    _VllmDeltaToolCall = None
    _VllmDeltaMessage = None


@dataclass
class FunctionCall:
    """OpenAI / vLLM compatible function call payload."""

    name: str
    arguments: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "arguments": self.arguments}

    def model_dump(self, exclude_none: bool = False) -> dict[str, Any]:
        return self.to_dict()


@dataclass
class ToolCall:
    """OpenAI / vLLM compatible tool call entry."""

    id: str
    function: FunctionCall
    type: str = "function"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "function": self.function.to_dict(),
        }

    def model_dump(self, exclude_none: bool = False) -> dict[str, Any]:
        return self.to_dict()


@dataclass
class ExtractedToolCallInformation:
    """vLLM `ExtractedToolCallInformation` compatible return container."""

    tools_called: bool
    tool_calls: list[ToolCall] = field(default_factory=list)
    content: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tools_called": self.tools_called,
            "tool_calls": [tc.to_dict() for tc in self.tool_calls],
            "content": self.content,
        }

    def model_dump(self, exclude_none: bool = False) -> dict[str, Any]:
        data = self.to_dict()
        if exclude_none:
            return {k: v for k, v in data.items() if v is not None}
        return data


@dataclass
class DeltaFunctionCall:
    """OpenAI / vLLM compatible streaming function delta."""

    name: str | None = None
    arguments: str | None = None

    def to_dict(self, exclude_none: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.name is not None or not exclude_none:
            out["name"] = self.name
        if self.arguments is not None or not exclude_none:
            out["arguments"] = self.arguments
        return out

    def model_dump(self, exclude_none: bool = True) -> dict[str, Any]:
        return self.to_dict(exclude_none=exclude_none)


@dataclass
class DeltaToolCall:
    """OpenAI / vLLM compatible streaming tool call delta."""

    index: int
    id: str | None = None
    type: str | None = None
    function: DeltaFunctionCall | None = None

    def to_dict(self, exclude_none: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {"index": self.index}
        if self.id is not None or not exclude_none:
            out["id"] = self.id
        if self.type is not None or not exclude_none:
            out["type"] = self.type
        if self.function is not None:
            out["function"] = self.function.to_dict(exclude_none=exclude_none)
        elif not exclude_none:
            out["function"] = None
        return out

    def model_dump(self, exclude_none: bool = True) -> dict[str, Any]:
        return self.to_dict(exclude_none=exclude_none)


@dataclass
class DeltaMessage:
    """OpenAI / vLLM compatible streaming message delta."""

    role: str | None = None
    content: str | None = None
    reasoning_content: str | None = None
    tool_calls: list[DeltaToolCall] = field(default_factory=list)

    def is_empty(self) -> bool:
        return (
            self.role is None
            and (self.content is None or self.content == "")
            and (self.reasoning_content is None or self.reasoning_content == "")
            and not self.tool_calls
        )

    def to_dict(self, exclude_none: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.role is not None or not exclude_none:
            out["role"] = self.role
        if self.content is not None or not exclude_none:
            out["content"] = self.content
        if self.reasoning_content is not None or not exclude_none:
            out["reasoning_content"] = self.reasoning_content
        if self.tool_calls:
            out["tool_calls"] = [tc.to_dict(exclude_none=exclude_none) for tc in self.tool_calls]
        elif not exclude_none:
            out["tool_calls"] = []
        return out

    def model_dump(self, exclude_none: bool = True) -> dict[str, Any]:
        return self.to_dict(exclude_none=exclude_none)


@dataclass
class MalformedToolCall:
    """Diagnostic record for a `<ctrl3>..<ctrl4>` payload that could not be recovered."""

    raw_text: str
    error: str
    index: int


@dataclass
class ErgoParsedResponse:
    """Complete parsed representation of one Amazon Ergo assistant turn."""

    content: str | None = None
    reasoning_content: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)
    finish_reason: str = "stop"
    malformed_calls: list[MalformedToolCall] = field(default_factory=list)
    inline_tool_results: list[str] = field(default_factory=list)
    saw_turn_end: bool = False

    def to_vllm_extracted(self) -> Any:
        """Convert to vLLM `ExtractedToolCallInformation` (native if vLLM is installed)."""
        if _HAS_VLLM and _VllmExtractedToolCallInformation is not None:  # pragma: no cover
            v_calls = [
                _VllmToolCall(
                    id=tc.id,
                    type=tc.type,
                    function=_VllmFunctionCall(name=tc.function.name, arguments=tc.function.arguments),
                )
                for tc in self.tool_calls
            ]
            return _VllmExtractedToolCallInformation(
                tools_called=bool(v_calls),
                tool_calls=v_calls,
                content=self.content,
            )
        return ExtractedToolCallInformation(
            tools_called=bool(self.tool_calls),
            tool_calls=list(self.tool_calls),
            content=self.content,
        )

    def to_openai_message(self) -> dict[str, Any]:
        """Build a standard OpenAI `ChatCompletionMessage` dict."""
        msg: dict[str, Any] = {
            "role": "assistant",
            "content": self.content,
        }
        if self.reasoning_content is not None:
            msg["reasoning_content"] = self.reasoning_content
        if self.tool_calls:
            msg["tool_calls"] = [tc.to_dict() for tc in self.tool_calls]
        return msg

    def to_chat_completion(
        self,
        *,
        model: str = "staccs/Ergo-mxfp8-Qwencoin",
        completion_id: str | None = None,
        created: int = 0,
        usage: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        """Wrap the parsed turn as a standard OpenAI `chat.completion` object."""
        cid = completion_id or f"chatcmpl-ergo-{uuid.uuid4().hex[:12]}"
        out: dict[str, Any] = {
            "id": cid,
            "object": "chat.completion",
            "created": created,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": self.to_openai_message(),
                    "logprobs": None,
                    "finish_reason": "tool_calls" if self.tool_calls else self.finish_reason,
                }
            ],
        }
        if usage is not None:
            out["usage"] = usage
        return out


# ---------------------------------------------------------------------------
# JSON scanning & malformed-JSON recovery helpers
# ---------------------------------------------------------------------------
def _escape_unescaped_control_chars(text: str) -> str:
    """Escape raw newlines/CR/tabs occurring inside JSON double-quoted strings."""
    out: list[str] = []
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                out.append(ch)
                escaped = False
            elif ch == "\\":
                out.append(ch)
                escaped = True
            elif ch == '"':
                out.append(ch)
                in_str = False
            elif ch == "\n":
                out.append("\\n")
            elif ch == "\r":
                out.append("\\r")
            elif ch == "\t":
                out.append("\\t")
            else:
                out.append(ch)
        else:
            out.append(ch)
            if ch == '"':
                in_str = True
    return "".join(out)


def _strip_trailing_commas(text: str) -> str:
    """Remove trailing commas before `}` or `]` outside of JSON strings."""
    out: list[str] = []
    in_str = False
    escaped = False
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_first_balanced_object(text: str) -> str | None:
    """Return the first balanced `{...}` substring (string/escape aware), if any."""
    start = text.find("{")
    if start < 0:
        return None
    depth = 0
    in_str = False
    escaped = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[start : i + 1]
    return None


def _compute_json_closing_suffix(fragment: str) -> str:
    """Compute the minimal closing suffix (`"`, `]`, `}`) for a truncated JSON fragment."""
    stack: list[str] = []
    in_str = False
    escaped = False
    for ch in fragment:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                stack.append("}")
            elif ch == "[":
                stack.append("]")
            elif ch in ("}", "]"):
                if stack and stack[-1] == ch:
                    stack.pop()

    suffix_parts: list[str] = []
    if in_str:
        if escaped:
            suffix_parts.append("\\")
        suffix_parts.append('"')
    # If truncated right after a key separator `:`, supply `null` so it parses cleanly.
    stripped = (fragment + "".join(suffix_parts)).rstrip()
    if stripped.endswith(":"):
        suffix_parts.append("null")
    suffix_parts.extend(reversed(stack))
    return "".join(suffix_parts)


def _repair_truncated_json(text: str) -> str:
    """Attempt to turn a truncated/slightly malformed JSON object into valid JSON."""
    candidate = text.strip()
    m_fence = _CODE_FENCE_RE.match(candidate)
    if m_fence:
        candidate = m_fence.group(1).strip()

    first_brace = candidate.find("{")
    if first_brace > 0:
        candidate = candidate[first_brace:]

    candidate = _escape_unescaped_control_chars(candidate)
    candidate = _strip_trailing_commas(candidate)

    # Trim dangling comma right at EOF before closing braces
    stripped = candidate.rstrip()
    if stripped.endswith(","):
        candidate = stripped[:-1]

    suffix = _compute_json_closing_suffix(candidate)
    repaired = candidate + suffix
    repaired = _strip_trailing_commas(repaired)
    return repaired


def _normalize_arguments(raw_args: Any) -> str:
    """Normalize a tool call's `arguments` field into a canonical JSON object string."""
    if raw_args is None:
        return "{}"
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if not stripped:
            return "{}"
        # Unwrap stringified JSON arguments if valid JSON
        for attempt in (stripped, _strip_trailing_commas(_escape_unescaped_control_chars(stripped))):
            try:
                parsed = json.loads(attempt)
                if isinstance(parsed, (dict, list)):
                    return json.dumps(parsed, separators=(",", ":"), ensure_ascii=False)
                break
            except Exception:
                continue
        return json.dumps({"raw": raw_args}, separators=(",", ":"), ensure_ascii=False)
    if isinstance(raw_args, (dict, list)):
        return json.dumps(raw_args, separators=(",", ":"), ensure_ascii=False)
    return json.dumps({"value": raw_args}, separators=(",", ":"), ensure_ascii=False)


def parse_ergo_tool_payload(raw_payload: str) -> tuple[str, str] | tuple[None, str]:
    """Parse (or recover) a single Ergo `<ctrl3>...<ctrl4>` JSON payload.

    Returns:
      - `(name, canonical_arguments_json)` on success
      - `(None, error_message)` if completely unrecoverable
    """
    text = raw_payload.strip()
    if not text:
        return None, "empty tool call payload"

    m_fence = _CODE_FENCE_RE.match(text)
    if m_fence:
        text = m_fence.group(1).strip()

    attempts: list[str] = [text]
    balanced = _extract_first_balanced_object(text)
    if balanced and balanced != text:
        attempts.append(balanced)

    cleaned = _strip_trailing_commas(_escape_unescaped_control_chars(text))
    if cleaned not in attempts:
        attempts.append(cleaned)
    cleaned_bal = _extract_first_balanced_object(cleaned)
    if cleaned_bal and cleaned_bal not in attempts:
        attempts.append(cleaned_bal)

    repaired = _repair_truncated_json(text)
    if repaired not in attempts:
        attempts.append(repaired)

    parsed_obj: Any = None
    last_err = "invalid json"
    for cand in attempts:
        try:
            obj = json.loads(cand)
            if isinstance(obj, dict):
                parsed_obj = obj
                break
        except Exception as exc:
            last_err = str(exc)

    # Last-resort safe Python literal dict recovery (e.g. single-quoted keys/values)
    if parsed_obj is None:
        for cand in (balanced or text, repaired):
            try:
                lit = ast.literal_eval(cand)
                if isinstance(lit, dict):
                    parsed_obj = lit
                    break
            except Exception:
                continue

    if not isinstance(parsed_obj, dict):
        return None, f"unrecoverable tool call JSON: {last_err}"

    # Support standard Ergo `{"name": ..., "arguments": ...}` and OpenAI nested `{"function": {...}}`
    if "name" not in parsed_obj and isinstance(parsed_obj.get("function"), dict):
        parsed_obj = parsed_obj["function"]

    name = parsed_obj.get("name")
    if not isinstance(name, str) or not name.strip():
        return None, "missing or non-string tool 'name'"
    name = name.strip()

    if "arguments" in parsed_obj:
        raw_args = parsed_obj["arguments"]
    elif "parameters" in parsed_obj:
        raw_args = parsed_obj["parameters"]
    elif "args" in parsed_obj:
        raw_args = parsed_obj["args"]
    else:
        raw_args = {}

    return name, _normalize_arguments(raw_args)


# ---------------------------------------------------------------------------
# Marker prefix helper for zero-leak streaming
# ---------------------------------------------------------------------------
def _pending_marker_prefix_len(text: str, markers: tuple[str, ...]) -> int:
    """Return length of the longest non-empty suffix of `text` that is a strict prefix of any marker."""
    if not text:
        return 0
    max_len = 0
    tlen = len(text)
    for marker in markers:
        upper = min(tlen, len(marker) - 1)
        for k in range(upper, max_len, -1):
            if text.endswith(marker[:k]):
                max_len = k
                break
    return max_len


def _find_earliest_marker(text: str, markers: tuple[str, ...]) -> tuple[int, str | None]:
    """Find the earliest occurrence of any marker in `text`. Returns `(index, marker)` or `(-1, None)`."""
    best_pos = -1
    best_marker: str | None = None
    for marker in markers:
        pos = text.find(marker)
        if pos != -1 and (best_pos == -1 or pos < best_pos):
            best_pos = pos
            best_marker = marker
    return best_pos, best_marker


# ---------------------------------------------------------------------------
# Incremental JSON tool-call scanner for streaming `<ctrl3>...<ctrl4>` deltas
# ---------------------------------------------------------------------------
class _IncrementalToolCallScanner:
    """Incrementally extracts `name` and streams `arguments` JSON object deltas from a `<ctrl3>` body."""

    def __init__(self, index: int, call_id: str) -> None:
        self.index = index
        self.call_id = call_id
        self.raw = ""
        self.name: str | None = None
        self.header_emitted = False
        self.args_started = False
        self.args_complete = False
        self.streamed_args_parts: list[str] = []

        # Scanner state inside `arguments` JSON object
        self._args_obj_start: int = -1
        self._scan_pos: int = 0
        self._in_str: bool = False
        self._escaped: bool = False
        self._brace_depth: int = 0
        self._bracket_depth: int = 0
        self._held_comma: str = ""
        self._args_is_object: bool = False

    def feed(self, chunk: str) -> list[DeltaToolCall]:
        """Append new text inside `<ctrl3>...` and return any ready `DeltaToolCall` chunks."""
        if not chunk:
            return []
        self.raw += chunk
        deltas: list[DeltaToolCall] = []

        if not self.args_started:
            self._probe_header()
            if self.name is not None and self._args_is_object and self._args_obj_start >= 0:
                self.args_started = True
                self._scan_pos = self._args_obj_start
                arg_delta = self._advance_args_object()
                self.header_emitted = True
                deltas.append(
                    DeltaToolCall(
                        index=self.index,
                        id=self.call_id,
                        type="function",
                        function=DeltaFunctionCall(name=self.name, arguments=arg_delta),
                    )
                )
            return deltas

        if self.args_started and not self.args_complete:
            arg_delta = self._advance_args_object()
            if arg_delta:
                deltas.append(
                    DeltaToolCall(
                        index=self.index,
                        function=DeltaFunctionCall(arguments=arg_delta),
                    )
                )
        return deltas

    def _probe_header(self) -> None:
        """Scan top-level JSON object keys for `"name"` and `"arguments"`."""
        s = self.raw
        n = len(s)
        i = 0
        while i < n and s[i] in " \t\r\n":
            i += 1
        if i >= n or s[i] != "{":
            return
        i += 1

        while i < n:
            while i < n and s[i] in " \t\r\n,":
                i += 1
            if i >= n or s[i] != '"':
                return
            key, next_i = self._read_json_string(s, i)
            if key is None:
                return
            i = next_i
            while i < n and s[i] in " \t\r\n":
                i += 1
            if i >= n or s[i] != ":":
                return
            i += 1
            while i < n and s[i] in " \t\r\n":
                i += 1
            if i >= n:
                return

            if key == "name":
                if s[i] != '"':
                    return
                val, next_i = self._read_json_string(s, i)
                if val is None:
                    return
                self.name = val.strip() or None
                i = next_i
                continue

            if key in ("arguments", "parameters", "args"):
                if s[i] == "{":
                    self._args_obj_start = i
                    self._args_is_object = True
                    return
                # Non-object arguments (e.g. stringified JSON or null) are emitted on finalize
                self._args_is_object = False
                return

            # Skip unknown top-level value cleanly
            next_i = self._skip_json_value(s, i)
            if next_i < 0:
                return
            i = next_i

    @staticmethod
    def _read_json_string(s: str, start: int) -> tuple[str | None, int]:
        """Parse a complete double-quoted JSON string starting at `start`."""
        n = len(s)
        if start >= n or s[start] != '"':
            return None, start
        escaped = False
        i = start + 1
        while i < n:
            ch = s[i]
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                raw_lit = s[start : i + 1]
                try:
                    return json.loads(_escape_unescaped_control_chars(raw_lit)), i + 1
                except Exception:
                    return None, start
            i += 1
        return None, start

    @staticmethod
    def _skip_json_value(s: str, start: int) -> int:
        """Advance past one complete JSON value starting at `start`, or return -1 if incomplete."""
        n = len(s)
        if start >= n:
            return -1
        ch = s[start]
        if ch == '"':
            val, next_i = _IncrementalToolCallScanner._read_json_string(s, start)
            return next_i if val is not None else -1
        if ch in "{[":
            depth = 0
            in_str = False
            escaped = False
            for i in range(start, n):
                c = s[i]
                if in_str:
                    if escaped:
                        escaped = False
                    elif c == "\\":
                        escaped = True
                    elif c == '"':
                        in_str = False
                else:
                    if c == '"':
                        in_str = True
                    elif c in "{[":
                        depth += 1
                    elif c in "}]":
                        depth -= 1
                        if depth == 0:
                            return i + 1
            return -1
        # Primitive (number, true, false, null)
        i = start
        while i < n and s[i] not in " \t\r\n,}]":
            i += 1
        if i >= n:
            return -1
        return i

    def _advance_args_object(self) -> str:
        """Incrementally scan `arguments` JSON object, repairing trailing commas and raw control chars live."""
        s = self.raw
        n = len(s)
        emitted: list[str] = []

        while self._scan_pos < n and not self.args_complete:
            ch = s[self._scan_pos]
            self._scan_pos += 1

            if self._in_str:
                if self._escaped:
                    emitted.append(ch)
                    self._escaped = False
                elif ch == "\\":
                    emitted.append(ch)
                    self._escaped = True
                elif ch == '"':
                    emitted.append(ch)
                    self._in_str = False
                elif ch == "\n":
                    emitted.append("\\n")
                elif ch == "\r":
                    emitted.append("\\r")
                elif ch == "\t":
                    emitted.append("\\t")
                else:
                    emitted.append(ch)
                continue

            # Outside string: if we are holding a potential trailing comma, resolve it
            if self._held_comma:
                if ch in " \t\r\n":
                    self._held_comma += ch
                    continue
                if ch in "}]":
                    # Drop the trailing comma, keep only following whitespace if any
                    self._held_comma = ""
                else:
                    emitted.append(self._held_comma)
                    self._held_comma = ""

            if ch == ",":
                self._held_comma = ","
                continue

            if ch == '"':
                self._in_str = True
                emitted.append(ch)
            elif ch == "{":
                self._brace_depth += 1
                emitted.append(ch)
            elif ch == "}":
                self._brace_depth -= 1
                emitted.append(ch)
                if self._brace_depth == 0:
                    self.args_complete = True
            elif ch == "[":
                self._bracket_depth += 1
                emitted.append(ch)
            elif ch == "]":
                self._bracket_depth -= 1
                emitted.append(ch)
            else:
                emitted.append(ch)

        chunk_out = "".join(emitted)
        if chunk_out:
            self.streamed_args_parts.append(chunk_out)
        return chunk_out

    def finalize(self) -> tuple[ToolCall | None, list[DeltaToolCall], MalformedToolCall | None]:
        """Finalize when `<ctrl4>` or EOF arrives; emits any closing/recovered delta needed."""
        deltas: list[DeltaToolCall] = []

        if self.header_emitted and self.name is not None:
            # Drop any dangling held comma at truncation boundary
            self._held_comma = ""
            streamed = "".join(self.streamed_args_parts)
            if self.args_complete:
                try:
                    json.loads(streamed)
                    tc = ToolCall(
                        id=self.call_id,
                        function=FunctionCall(name=self.name, arguments=streamed),
                    )
                    return tc, deltas, None
                except Exception:
                    pass
            # Streamed arguments were truncated or slightly invalid: repair by appending closing suffix
            suffix = _compute_json_closing_suffix(streamed)
            candidate = streamed + suffix
            try:
                json.loads(candidate)
                if suffix:
                    self.streamed_args_parts.append(suffix)
                    deltas.append(
                        DeltaToolCall(
                            index=self.index,
                            function=DeltaFunctionCall(arguments=suffix),
                        )
                    )
                tc = ToolCall(
                    id=self.call_id,
                    function=FunctionCall(name=self.name, arguments=candidate),
                )
                return tc, deltas, None
            except Exception as exc:
                return (
                    None,
                    deltas,
                    MalformedToolCall(raw_text=self.raw, error=str(exc), index=self.index),
                )

        # Header was not emitted yet (reversed key order, missing/stringified arguments, or malformed JSON)
        name, args_or_err = parse_ergo_tool_payload(self.raw)
        if name is None:
            return (
                None,
                deltas,
                MalformedToolCall(raw_text=self.raw, error=args_or_err, index=self.index),
            )
        deltas.append(
            DeltaToolCall(
                index=self.index,
                id=self.call_id,
                type="function",
                function=DeltaFunctionCall(name=name, arguments=args_or_err),
            )
        )
        tc = ToolCall(id=self.call_id, function=FunctionCall(name=name, arguments=args_or_err))
        return tc, deltas, None


# ---------------------------------------------------------------------------
# Streaming Ergo State Machine (`ErgoStreamParser`)
# ---------------------------------------------------------------------------
class ErgoStreamParser:
    """Zero-leak streaming state-machine parser for Amazon Ergo assistant turns.

    Handles arbitrary chunk boundaries (including 1-byte/1-char splits across
    `<ctrl0>`, `<ctrl1>`, `<ctrl2>`, `<ctrl3>`, `<ctrl4>`, `<ctrl100>`, `<eos>`),
    nested JSON braces/strings, multiple parallel tool calls, and malformed-JSON
    recovery.
    """

    _STATE_START = "start"
    _STATE_CONTENT = "content"
    _STATE_REASONING = "reasoning"
    _STATE_TOOL_CALL = "tool_call"
    _STATE_INLINE_RESULT = "inline_result"
    _STATE_DONE = "done"

    _REASONING_MARKERS: tuple[str, ...] = (
        ERGO_REASONING_END,
        ERGO_TOOL_CALL_START,
        ERGO_INLINE_RESULT_START,
        ERGO_TURN_END,
        ERGO_EOS_TOKEN,
    )
    _CONTENT_MARKERS: tuple[str, ...] = (
        ERGO_REASONING_START,
        ERGO_REASONING_END,
        ERGO_TOOL_CALL_START,
        ERGO_INLINE_RESULT_START,
        ERGO_TURN_END,
        ERGO_EOS_TOKEN,
    )
    _TOOL_MARKERS: tuple[str, ...] = (
        ERGO_TOOL_CALL_END,
        ERGO_TOOL_CALL_START,
        ERGO_TURN_END,
        ERGO_EOS_TOKEN,
    )
    _INLINE_RESULT_MARKERS: tuple[str, ...] = (
        ERGO_INLINE_RESULT_END,
        ERGO_REASONING_END,
        ERGO_TOOL_CALL_START,
        ERGO_TURN_END,
        ERGO_EOS_TOKEN,
    )
    _ANCHORS: tuple[str, ...] = (
        ERGO_ASSISTANT_ANCHOR,
        f"\n{ERGO_ASSISTANT_ANCHOR}",
    )

    def __init__(
        self,
        *,
        in_reasoning_at_start: bool = False,
        strip_start_anchor: bool = True,
        stop_on_turn_end: bool = True,
        stream_tool_arguments: bool = True,
        keep_malformed_as_content: bool = False,
        id_generator: Callable[[int], str] | None = None,
    ) -> None:
        self.in_reasoning_at_start = in_reasoning_at_start
        self.strip_start_anchor = strip_start_anchor
        self.stop_on_turn_end = stop_on_turn_end
        self.stream_tool_arguments = stream_tool_arguments
        self.keep_malformed_as_content = keep_malformed_as_content
        self._id_gen = id_generator or default_tool_call_id

        self._state: str = (
            self._STATE_REASONING
            if in_reasoning_at_start
            else (self._STATE_START if strip_start_anchor else self._STATE_CONTENT)
        )
        self._buf: str = ""
        self._content_parts: list[str] = []
        self._reasoning_parts: list[str] = []
        self.tool_calls: list[ToolCall] = []
        self.malformed_calls: list[MalformedToolCall] = []
        self.inline_tool_results: list[str] = []
        self._active_inline_result: list[str] = []
        self._active_tool: _IncrementalToolCallScanner | None = None
        self._return_state_after_tool: str = self._STATE_CONTENT
        self._return_state_after_inline: str = self._STATE_REASONING
        self._next_tool_index: int = 0
        self.saw_turn_end: bool = False
        self._finished: bool = False

    def feed(self, chunk: str) -> DeltaMessage | None:
        """Feed the next text delta chunk and return an OpenAI/vLLM `DeltaMessage` (or `None`)."""
        if self._finished or not chunk or self._state == self._STATE_DONE:
            return None

        self._buf += chunk
        content_deltas: list[str] = []
        reasoning_deltas: list[str] = []
        tool_deltas: list[DeltaToolCall] = []

        self._drain(content_deltas, reasoning_deltas, tool_deltas, eof=False)
        return self._build_delta(content_deltas, reasoning_deltas, tool_deltas)

    def finish(self) -> DeltaMessage | None:
        """Flush buffered fragments and finalize any open tool call at end-of-stream."""
        if self._finished:
            return None
        self._finished = True

        content_deltas: list[str] = []
        reasoning_deltas: list[str] = []
        tool_deltas: list[DeltaToolCall] = []

        self._drain(content_deltas, reasoning_deltas, tool_deltas, eof=True)
        return self._build_delta(content_deltas, reasoning_deltas, tool_deltas)

    def result(self) -> ErgoParsedResponse:
        """Return the accumulated `ErgoParsedResponse` (auto-finishing if needed)."""
        if not self._finished:
            self.finish()
        content = "".join(self._content_parts)
        reasoning = "".join(self._reasoning_parts)
        return ErgoParsedResponse(
            content=content if content != "" else None,
            reasoning_content=reasoning if reasoning != "" else None,
            tool_calls=list(self.tool_calls),
            finish_reason="tool_calls" if self.tool_calls else "stop",
            malformed_calls=list(self.malformed_calls),
            inline_tool_results=list(self.inline_tool_results),
            saw_turn_end=self.saw_turn_end,
        )

    def _build_delta(
        self,
        content_deltas: list[str],
        reasoning_deltas: list[str],
        tool_deltas: list[DeltaToolCall],
    ) -> DeltaMessage | None:
        content = "".join(content_deltas) or None
        reasoning = "".join(reasoning_deltas) or None
        if content is None and reasoning is None and not tool_deltas:
            return None
        return DeltaMessage(
            content=content,
            reasoning_content=reasoning,
            tool_calls=tool_deltas,
        )

    def _start_tool_call(self) -> None:
        idx = self._next_tool_index
        self._active_tool = _IncrementalToolCallScanner(index=idx, call_id=self._id_gen(idx))

    def _finalize_active_tool(
        self,
        content_deltas: list[str],
        tool_deltas: list[DeltaToolCall],
    ) -> None:
        scanner = self._active_tool
        self._active_tool = None
        if scanner is None:
            return
        tc, extra_deltas, err = scanner.finalize()
        tool_deltas.extend(extra_deltas)
        if tc is not None:
            self.tool_calls.append(tc)
            self._next_tool_index += 1
        elif err is not None:
            self.malformed_calls.append(err)
            if self.keep_malformed_as_content and scanner.raw:
                content_deltas.append(scanner.raw)
                self._content_parts.append(scanner.raw)

    def _drain(
        self,
        content_deltas: list[str],
        reasoning_deltas: list[str],
        tool_deltas: list[DeltaToolCall],
        *,
        eof: bool,
    ) -> None:
        while True:
            if self._state == self._STATE_DONE:
                self._buf = ""
                return

            if self._state == self._STATE_START:
                matched_anchor = False
                for anchor in self._ANCHORS:
                    if self._buf.startswith(anchor):
                        self._buf = self._buf[len(anchor) :]
                        self._state = self._STATE_CONTENT
                        matched_anchor = True
                        break
                if matched_anchor:
                    continue
                if not eof and any(anchor.startswith(self._buf) for anchor in self._ANCHORS) and self._buf:
                    return
                self._state = self._STATE_CONTENT
                continue

            if self._state == self._STATE_REASONING:
                pos, marker = _find_earliest_marker(self._buf, self._REASONING_MARKERS)
                if marker is not None:
                    before = self._buf[:pos]
                    if before:
                        reasoning_deltas.append(before)
                        self._reasoning_parts.append(before)
                    self._buf = self._buf[pos + len(marker) :]
                    if marker == ERGO_REASONING_END:
                        self._state = self._STATE_CONTENT
                    elif marker == ERGO_TOOL_CALL_START:
                        # Support mid-thought tool calls (<ctrl1>...<ctrl3>...<ctrl4>...<ctrl2>)
                        self._return_state_after_tool = self._STATE_REASONING
                        self._start_tool_call()
                        self._state = self._STATE_TOOL_CALL
                    elif marker == ERGO_INLINE_RESULT_START:
                        self._return_state_after_inline = self._STATE_REASONING
                        self._active_inline_result = []
                        self._state = self._STATE_INLINE_RESULT
                    else:  # <ctrl100> or <eos>
                        self.saw_turn_end = True
                        if self.stop_on_turn_end:
                            self._state = self._STATE_DONE
                        else:
                            self._state = self._STATE_CONTENT
                    continue

                hold = 0 if eof else _pending_marker_prefix_len(self._buf, self._REASONING_MARKERS)
                emit_len = len(self._buf) - hold
                if emit_len > 0:
                    emit = self._buf[:emit_len]
                    reasoning_deltas.append(emit)
                    self._reasoning_parts.append(emit)
                    self._buf = self._buf[emit_len:]
                return

            if self._state == self._STATE_CONTENT:
                pos, marker = _find_earliest_marker(self._buf, self._CONTENT_MARKERS)
                if marker is not None:
                    before = self._buf[:pos]
                    if before:
                        content_deltas.append(before)
                        self._content_parts.append(before)
                    self._buf = self._buf[pos + len(marker) :]
                    if marker == ERGO_REASONING_START:
                        self._state = self._STATE_REASONING
                    elif marker == ERGO_REASONING_END:
                        # Stray <ctrl2> outside reasoning: swallow without leaking
                        pass
                    elif marker == ERGO_TOOL_CALL_START:
                        self._return_state_after_tool = self._STATE_CONTENT
                        self._start_tool_call()
                        self._state = self._STATE_TOOL_CALL
                    elif marker == ERGO_INLINE_RESULT_START:
                        self._return_state_after_inline = self._STATE_CONTENT
                        self._active_inline_result = []
                        self._state = self._STATE_INLINE_RESULT
                    else:  # <ctrl100> or <eos>
                        self.saw_turn_end = True
                        if self.stop_on_turn_end:
                            self._state = self._STATE_DONE
                    continue

                hold = 0 if eof else _pending_marker_prefix_len(self._buf, self._CONTENT_MARKERS)
                emit_len = len(self._buf) - hold
                if emit_len > 0:
                    emit = self._buf[:emit_len]
                    content_deltas.append(emit)
                    self._content_parts.append(emit)
                    self._buf = self._buf[emit_len:]
                return

            if self._state == self._STATE_TOOL_CALL:
                assert self._active_tool is not None
                pos, marker = _find_earliest_marker(self._buf, self._TOOL_MARKERS)
                if marker is not None:
                    before = self._buf[:pos]
                    if before:
                        if self.stream_tool_arguments:
                            tool_deltas.extend(self._active_tool.feed(before))
                        else:
                            self._active_tool.raw += before
                    self._buf = self._buf[pos + len(marker) :]
                    self._finalize_active_tool(content_deltas, tool_deltas)
                    if marker == ERGO_TOOL_CALL_END:
                        self._state = self._return_state_after_tool
                    elif marker == ERGO_TOOL_CALL_START:
                        self._start_tool_call()
                        self._state = self._STATE_TOOL_CALL
                    else:  # <ctrl100> or <eos>
                        self.saw_turn_end = True
                        if self.stop_on_turn_end:
                            self._state = self._STATE_DONE
                        else:
                            self._state = self._return_state_after_tool
                    continue

                hold = 0 if eof else _pending_marker_prefix_len(self._buf, self._TOOL_MARKERS)
                emit_len = len(self._buf) - hold
                if emit_len > 0:
                    emit = self._buf[:emit_len]
                    self._buf = self._buf[emit_len:]
                    if self.stream_tool_arguments:
                        tool_deltas.extend(self._active_tool.feed(emit))
                    else:
                        self._active_tool.raw += emit
                if eof:
                    self._finalize_active_tool(content_deltas, tool_deltas)
                    self._state = self._return_state_after_tool
                return

            if self._state == self._STATE_INLINE_RESULT:
                pos, marker = _find_earliest_marker(self._buf, self._INLINE_RESULT_MARKERS)
                if marker is not None:
                    before = self._buf[:pos]
                    if before:
                        self._active_inline_result.append(before)
                    self._buf = self._buf[pos + len(marker) :]
                    self.inline_tool_results.append("".join(self._active_inline_result))
                    self._active_inline_result = []
                    if marker == ERGO_INLINE_RESULT_END:
                        self._state = self._return_state_after_inline
                    elif marker == ERGO_REASONING_END:
                        self._state = self._STATE_CONTENT
                    elif marker == ERGO_TOOL_CALL_START:
                        self._return_state_after_tool = self._return_state_after_inline
                        self._start_tool_call()
                        self._state = self._STATE_TOOL_CALL
                    else:  # <ctrl100> or <eos>
                        self.saw_turn_end = True
                        if self.stop_on_turn_end:
                            self._state = self._STATE_DONE
                        else:
                            self._state = self._return_state_after_inline
                    continue

                hold = 0 if eof else _pending_marker_prefix_len(self._buf, self._INLINE_RESULT_MARKERS)
                emit_len = len(self._buf) - hold
                if emit_len > 0:
                    self._active_inline_result.append(self._buf[:emit_len])
                    self._buf = self._buf[emit_len:]
                if eof:
                    self.inline_tool_results.append("".join(self._active_inline_result))
                    self._active_inline_result = []
                    self._state = self._return_state_after_inline
                return


# ---------------------------------------------------------------------------
# High-level convenience functions (non-streaming & formatting)
# ---------------------------------------------------------------------------
def _detect_implicit_open_reasoning(text: str) -> bool:
    """Detect when Ergo's generation prompt already supplied `<ctrl1>` before generated tokens.

    In `chat_template.jinja`, `add_generation_prompt=True` emits `\\nAssistant<ctrl0><ctrl1>`.
    If `<ctrl2>` appears outside `<ctrl3>..<ctrl4>` before any `<ctrl1>`, the prefix prior to
    `<ctrl2>` is reasoning content (including mid-thought `<ctrl3>..<ctrl4>` calls).
    """
    pos_open = text.find(ERGO_REASONING_START)
    # Strip <ctrl3>...<ctrl4> spans before checking for <ctrl2>
    idx = 0
    n = len(text)
    while idx < n:
        p_tstart = text.find(ERGO_TOOL_CALL_START, idx)
        p_close = text.find(ERGO_REASONING_END, idx)
        if p_close == -1:
            return False
        if pos_open != -1 and pos_open < p_close:
            return False
        if p_tstart != -1 and p_tstart < p_close:
            p_tend = text.find(ERGO_TOOL_CALL_END, p_tstart + len(ERGO_TOOL_CALL_START))
            if p_tend == -1:
                return False
            idx = p_tend + len(ERGO_TOOL_CALL_END)
            continue
        return True
    return False


def parse_ergo_output(
    text: str,
    *,
    in_reasoning_at_start: bool | None = None,
    strip_start_anchor: bool = True,
    stop_on_turn_end: bool = True,
    keep_malformed_as_content: bool = False,
    id_generator: Callable[[int], str] | None = None,
) -> ErgoParsedResponse:
    """Parse a complete Amazon Ergo assistant turn into reasoning, content, and tool calls."""
    work = text
    if strip_start_anchor:
        for anchor in (f"\n{ERGO_ASSISTANT_ANCHOR}", ERGO_ASSISTANT_ANCHOR):
            if work.startswith(anchor):
                work = work[len(anchor) :]
                break

    if in_reasoning_at_start is None:
        start_reasoning = _detect_implicit_open_reasoning(work)
    else:
        start_reasoning = in_reasoning_at_start

    parser = ErgoStreamParser(
        in_reasoning_at_start=start_reasoning,
        strip_start_anchor=False,
        stop_on_turn_end=stop_on_turn_end,
        stream_tool_arguments=False,
        keep_malformed_as_content=keep_malformed_as_content,
        id_generator=id_generator,
    )
    parser.feed(work)
    parser.finish()
    return parser.result()


def format_ergo_tool_call(name: str, arguments: dict[str, Any] | str) -> str:
    """Render a tool call into Ergo's native `<ctrl3>{"name":...,"arguments":...}<ctrl4>` wire format."""
    if isinstance(arguments, str):
        args_json = _normalize_arguments(arguments)
    else:
        args_json = json.dumps(arguments, separators=(",", ":"), ensure_ascii=False)
    name_json = json.dumps(name, ensure_ascii=False)
    return f'{ERGO_TOOL_CALL_START}{{"name":{name_json},"arguments":{args_json}}}{ERGO_TOOL_CALL_END}'


def format_ergo_tool_response(result: Any) -> str:
    """Render a tool result into Ergo's native `CodeExecutor<ctrl0>...<ctrl100>` turn."""
    if isinstance(result, str):
        payload = result
    else:
        payload = json.dumps(result, separators=(",", ":"), ensure_ascii=False)
    return f"{ERGO_TOOL_ROLE_LABEL}{ERGO_TURN_SEP}{payload}{ERGO_TURN_END}"


def format_ergo_inline_tool_response(result: Any) -> str:
    """Render a mid-thought inline tool result into `<ctrl5>...<ctrl6>` framing."""
    if isinstance(result, str):
        payload = result
    else:
        payload = json.dumps(result, separators=(",", ":"), ensure_ascii=False)
    return f"{ERGO_INLINE_RESULT_START}{payload}{ERGO_INLINE_RESULT_END}"


# ---------------------------------------------------------------------------
# vLLM Native Plugin Classes (`ErgoToolParser` & `ErgoReasoningParser`)
# ---------------------------------------------------------------------------
def _to_vllm_delta(delta: DeltaMessage | None) -> Any:
    """Convert internal `DeltaMessage` to native vLLM `DeltaMessage` when running inside vLLM."""
    if delta is None:
        return None
    if _HAS_VLLM and _VllmDeltaMessage is not None:  # pragma: no cover
        v_tcs = [
            _VllmDeltaToolCall(
                index=tc.index,
                id=tc.id,
                type=tc.type,
                function=(
                    _VllmDeltaFunctionCall(name=tc.function.name, arguments=tc.function.arguments)
                    if tc.function is not None
                    else None
                ),
            )
            for tc in delta.tool_calls
        ]
        kwargs: dict[str, Any] = {}
        if delta.role is not None:
            kwargs["role"] = delta.role
        if delta.content is not None:
            kwargs["content"] = delta.content
        if delta.reasoning_content is not None:
            kwargs["reasoning_content"] = delta.reasoning_content
        if v_tcs:
            kwargs["tool_calls"] = v_tcs
        return _VllmDeltaMessage(**kwargs)
    return delta


class ErgoToolParser(_VLLM_TOOL_PARSER_BASE):  # type: ignore[misc]
    """vLLM-compatible tool parser for Amazon Ergo (`<ctrl1>..<ctrl2>`, `<ctrl3>..<ctrl4>`).

    Usage with vLLM:
      `vllm serve staccs/Ergo-mxfp8-Qwencoin --enable-auto-tool-choice \\`
      `  --tool-parser-plugin ergo_tool_parser.py --tool-call-parser ergo`
    """

    def __init__(
        self,
        tokenizer: Any = None,
        *,
        in_reasoning_at_start: bool = False,
        strip_reasoning_in_tool_parser: bool = True,
        id_generator: Callable[[int], str] | None = None,
    ) -> None:
        if _HAS_VLLM and tokenizer is not None:  # pragma: no cover
            super().__init__(tokenizer)
        self.model_tokenizer = tokenizer
        self.in_reasoning_at_start = in_reasoning_at_start
        self.strip_reasoning_in_tool_parser = strip_reasoning_in_tool_parser
        self._id_gen = id_generator
        self._stream_parser: ErgoStreamParser | None = None
        self._last_seen_len: int = 0

    def reset_stream(self, *, in_reasoning_at_start: bool | None = None) -> None:
        use_reasoning = self.in_reasoning_at_start if in_reasoning_at_start is None else in_reasoning_at_start
        self._stream_parser = ErgoStreamParser(
            in_reasoning_at_start=use_reasoning,
            id_generator=self._id_gen,
        )
        self._last_seen_len = 0

    def extract_tool_calls(
        self,
        model_output: str,
        request: Any = None,
    ) -> ExtractedToolCallInformation:
        """Non-streaming extraction matching vLLM `ToolParser.extract_tool_calls`."""
        parsed = parse_ergo_output(
            model_output,
            in_reasoning_at_start=None if not self.in_reasoning_at_start else True,
            id_generator=self._id_gen,
        )
        return parsed.to_vllm_extracted()

    def extract_tool_calls_streaming(
        self,
        previous_text: str,
        current_text: str,
        delta_text: str,
        previous_token_ids: Sequence[int] = (),
        current_token_ids: Sequence[int] = (),
        delta_token_ids: Sequence[int] = (),
        request: Any = None,
    ) -> DeltaMessage | None:
        """Streaming extraction matching vLLM `ToolParser.extract_tool_calls_streaming`."""
        if self._stream_parser is None or (previous_text == "" and len(current_text) <= len(delta_text)):
            self.reset_stream()
        assert self._stream_parser is not None

        delta = self._stream_parser.feed(delta_text)
        self._last_seen_len = len(current_text)
        if delta is None:
            return None
        if self.strip_reasoning_in_tool_parser and not _HAS_VLLM:
            # Keep reasoning_content intact on DeltaMessage so unified callers get both fields
            return delta
        return _to_vllm_delta(delta)

    def finish_streaming(self) -> DeltaMessage | None:
        """Finalize an active streaming session (flush buffered fragments/unclosed tool calls)."""
        if self._stream_parser is None:
            return None
        return _to_vllm_delta(self._stream_parser.finish())


class ErgoReasoningParser(_VLLM_REASONING_PARSER_BASE):  # type: ignore[misc]
    """vLLM-compatible reasoning parser for Amazon Ergo (`<ctrl1>..<ctrl2>`).

    Splits ONLY on `<ctrl1>` / `<ctrl2>` (leaving `<ctrl3>..<ctrl4>` tool calls intact
    in `content` so vLLM's downstream `ErgoToolParser` receives them cleanly).

    Because Ergo's `chat_template.jinja` appends `\\nAssistant<ctrl0><ctrl1>` when
    `enable_thinking` is enabled (the default), `in_reasoning_at_start` defaults to `True`
    for streaming reasoning extraction unless the request disables thinking.
    """

    _OPEN_MARKERS: tuple[str, ...] = (ERGO_REASONING_START, ERGO_REASONING_END, ERGO_TURN_END, ERGO_EOS_TOKEN)
    _CLOSE_MARKERS: tuple[str, ...] = (ERGO_REASONING_END, ERGO_TURN_END, ERGO_EOS_TOKEN)

    def __init__(self, tokenizer: Any = None, *, in_reasoning_at_start: bool = True) -> None:
        if _HAS_VLLM and tokenizer is not None:  # pragma: no cover
            super().__init__(tokenizer)
        self.model_tokenizer = tokenizer
        self.in_reasoning_at_start = in_reasoning_at_start
        self._end_token_id: int | None = self._resolve_end_token_id(tokenizer)
        self._in_reasoning: bool = False
        self._buf: str = ""
        self._done: bool = False
        self._initialized: bool = False

    @staticmethod
    def _resolve_end_token_id(tokenizer: Any) -> int | None:
        if tokenizer is None:
            return None
        conv = getattr(tokenizer, "convert_tokens_to_ids", None)
        if callable(conv):
            try:
                tid = conv(ERGO_REASONING_END)
                if isinstance(tid, int) and tid >= 0:
                    return tid
            except Exception:
                pass
        enc = getattr(tokenizer, "encode", None)
        if callable(enc):
            try:
                ids = enc(ERGO_REASONING_END, add_special_tokens=False)
                if isinstance(ids, list) and len(ids) == 1 and isinstance(ids[0], int):
                    return ids[0]
            except Exception:
                pass
        return None

    @staticmethod
    def _request_thinking_enabled(request: Any, default: bool) -> bool:
        if request is None:
            return default
        kwargs = getattr(request, "chat_template_kwargs", None)
        if isinstance(kwargs, dict) and "enable_thinking" in kwargs:
            return bool(kwargs["enable_thinking"])
        return default

    def is_reasoning_end(self, input_ids: Sequence[int]) -> bool:
        """Return True if the `<ctrl2>` reasoning-end token appears in `input_ids`."""
        if self._end_token_id is None:
            return False
        return self._end_token_id in input_ids

    def extract_content_ids(self, input_ids: list[int]) -> list[int]:
        """Return token IDs following `<ctrl2>` (matching vLLM `ReasoningParser` API)."""
        if self._end_token_id is None:
            return list(input_ids)
        try:
            idx = input_ids.index(self._end_token_id)
            return list(input_ids[idx + 1 :])
        except ValueError:
            return []

    def extract_reasoning_content(
        self,
        model_output: str,
        request: Any = None,
    ) -> tuple[str | None, str | None]:
        """Split `model_output` into `(reasoning_content, remaining_text)`."""
        work = model_output
        for anchor in (f"\n{ERGO_ASSISTANT_ANCHOR}", ERGO_ASSISTANT_ANCHOR):
            if work.startswith(anchor):
                work = work[len(anchor) :]
                break

        if work.startswith(ERGO_REASONING_START):
            work = work[len(ERGO_REASONING_START) :]
            end_idx = work.find(ERGO_REASONING_END)
            if end_idx == -1:
                return (work or None), None
            reasoning = work[:end_idx] or None
            rest = work[end_idx + len(ERGO_REASONING_END) :] or None
            return reasoning, rest

        if _detect_implicit_open_reasoning(work):
            end_idx = work.find(ERGO_REASONING_END)
            reasoning = work[:end_idx] or None
            rest = work[end_idx + len(ERGO_REASONING_END) :] or None
            return reasoning, rest

        thinking_on = self._request_thinking_enabled(request, False)
        if thinking_on and ERGO_TOOL_CALL_START not in work:
            return (work or None), None
        return None, (work or None)

    def _drain_reasoning(self, *, eof: bool) -> DeltaMessage | None:
        r_parts: list[str] = []
        c_parts: list[str] = []
        while not self._done:
            if self._in_reasoning:
                pos, marker = _find_earliest_marker(self._buf, self._CLOSE_MARKERS)
                if marker is not None:
                    if pos > 0:
                        r_parts.append(self._buf[:pos])
                    self._buf = self._buf[pos + len(marker) :]
                    if marker == ERGO_REASONING_END:
                        self._in_reasoning = False
                    else:
                        self._done = True
                    continue
                hold = 0 if eof else _pending_marker_prefix_len(self._buf, self._CLOSE_MARKERS)
                emit_len = len(self._buf) - hold
                if emit_len > 0:
                    r_parts.append(self._buf[:emit_len])
                    self._buf = self._buf[emit_len:]
                break
            else:
                pos, marker = _find_earliest_marker(self._buf, self._OPEN_MARKERS)
                if marker is not None:
                    if pos > 0:
                        c_parts.append(self._buf[:pos])
                    self._buf = self._buf[pos + len(marker) :]
                    if marker == ERGO_REASONING_START:
                        self._in_reasoning = True
                    elif marker == ERGO_REASONING_END:
                        pass
                    else:
                        self._done = True
                    continue
                hold = 0 if eof else _pending_marker_prefix_len(self._buf, self._OPEN_MARKERS)
                emit_len = len(self._buf) - hold
                if emit_len > 0:
                    c_parts.append(self._buf[:emit_len])
                    self._buf = self._buf[emit_len:]
                break
        if self._done:
            self._buf = ""
        r_str = "".join(r_parts) or None
        c_str = "".join(c_parts) or None
        if r_str is None and c_str is None:
            return None
        return _to_vllm_delta(DeltaMessage(content=c_str, reasoning_content=r_str))

    def extract_reasoning_content_streaming(
        self,
        previous_text: str,
        current_text: str,
        delta_text: str,
        previous_token_ids: Sequence[int] = (),
        current_token_ids: Sequence[int] = (),
        delta_token_ids: Sequence[int] = (),
        request: Any = None,
    ) -> DeltaMessage | None:
        """Streaming reasoning extraction matching vLLM `ReasoningParser`."""
        if not self._initialized or (previous_text == "" and len(current_text) <= len(delta_text)):
            self._in_reasoning = self._request_thinking_enabled(request, self.in_reasoning_at_start)
            self._buf = ""
            self._done = False
            self._initialized = True
        if self._done or not delta_text:
            return None
        self._buf += delta_text
        return self._drain_reasoning(eof=False)

    def finish_streaming(self) -> DeltaMessage | None:
        if not self._initialized or self._done:
            return None
        return self._drain_reasoning(eof=True)


if _HAS_VLLM and _VLLM_TOOL_PARSER_MANAGER is not None:  # pragma: no cover
    try:
        _VLLM_TOOL_PARSER_MANAGER.register_module(name="ergo", force=True, module=ErgoToolParser)
    except Exception:
        pass

if _HAS_VLLM and _VLLM_REASONING_PARSER_MANAGER is not None:  # pragma: no cover
    try:
        _VLLM_REASONING_PARSER_MANAGER.register_module(name="ergo", force=True, module=ErgoReasoningParser)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# SGLang-Compatible Detector (`ErgoSGLangToolDetector`)
# ---------------------------------------------------------------------------
class ErgoSGLangToolDetector:
    """SGLang `BaseFormatDetector`-compatible detector for Amazon Ergo control tokens."""

    bot_token: str = ERGO_TOOL_CALL_START
    eot_token: str = ERGO_TOOL_CALL_END

    def __init__(
        self,
        *,
        in_reasoning_at_start: bool = False,
        id_generator: Callable[[int], str] | None = None,
    ) -> None:
        self._in_reasoning_at_start = in_reasoning_at_start
        self._id_gen = id_generator
        self._stream = ErgoStreamParser(
            in_reasoning_at_start=in_reasoning_at_start,
            id_generator=id_generator,
        )

    def reset(self) -> None:
        self._stream = ErgoStreamParser(
            in_reasoning_at_start=self._in_reasoning_at_start,
            id_generator=self._id_gen,
        )

    def has_tool_call(self, text: str) -> bool:
        return self.bot_token in text

    def detect_and_parse(
        self,
        text: str,
        tools: list[Any] | None = None,
    ) -> dict[str, Any]:
        """Non-streaming parse returning SGLang-style `normal_text`, `reasoning_text`, and `calls`."""
        parsed = parse_ergo_output(text, id_generator=self._id_gen)
        calls = [
            {
                "tool_index": idx,
                "id": tc.id,
                "name": tc.function.name,
                "parameters": tc.function.arguments,
            }
            for idx, tc in enumerate(parsed.tool_calls)
        ]
        return {
            "normal_text": parsed.content or "",
            "reasoning_text": parsed.reasoning_content or "",
            "calls": calls,
        }

    def parse_streaming_increment(
        self,
        new_text: str,
        tools: list[Any] | None = None,
    ) -> dict[str, Any]:
        """Streaming parse increment returning SGLang-style delta dict."""
        delta = self._stream.feed(new_text)
        if delta is None:
            return {"normal_text": "", "reasoning_text": "", "calls": []}
        calls = [
            {
                "tool_index": tc.index,
                "id": tc.id,
                "name": tc.function.name if tc.function else None,
                "parameters": tc.function.arguments if tc.function else "",
            }
            for tc in delta.tool_calls
        ]
        return {
            "normal_text": delta.content or "",
            "reasoning_text": delta.reasoning_content or "",
            "calls": calls,
        }

    def finish(self) -> dict[str, Any]:
        delta = self._stream.finish()
        if delta is None:
            return {"normal_text": "", "reasoning_text": "", "calls": []}
        calls = [
            {
                "tool_index": tc.index,
                "id": tc.id,
                "name": tc.function.name if tc.function else None,
                "parameters": tc.function.arguments if tc.function else "",
            }
            for tc in delta.tool_calls
        ]
        return {
            "normal_text": delta.content or "",
            "reasoning_text": delta.reasoning_content or "",
            "calls": calls,
        }


__all__ = [
    "ERGO_ASSISTANT_ANCHOR",
    "ERGO_CONTROL_TOKENS",
    "ERGO_EOS_TOKEN",
    "ERGO_INLINE_RESULT_END",
    "ERGO_INLINE_RESULT_START",
    "ERGO_REASONING_END",
    "ERGO_REASONING_START",
    "ERGO_TOOL_CALL_END",
    "ERGO_TOOL_CALL_START",
    "ERGO_TOOL_ROLE_LABEL",
    "ERGO_TURN_END",
    "ERGO_TURN_SEP",
    "DeltaFunctionCall",
    "DeltaMessage",
    "DeltaToolCall",
    "ErgoParsedResponse",
    "ErgoReasoningParser",
    "ErgoSGLangToolDetector",
    "ErgoStreamParser",
    "ErgoToolParser",
    "ExtractedToolCallInformation",
    "FunctionCall",
    "MalformedToolCall",
    "ToolCall",
    "default_tool_call_id",
    "format_ergo_inline_tool_response",
    "format_ergo_tool_call",
    "format_ergo_tool_response",
    "parse_ergo_output",
    "parse_ergo_tool_payload",
]
