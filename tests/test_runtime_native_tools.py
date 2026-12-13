"""Regression tests for rails/runtime.py native checkpoint tool pinning (F1 / CI join 48959139277)."""
from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "bake"))

import qwencoin_bake as qb  # noqa: E402
from rails.runtime import NATIVE_TOOLS, Session  # noqa: E402


class _FakeTokenizer:
    def __init__(self) -> None:
        self.calls: list[tuple[list, dict]] = []

    def apply_chat_template(self, msgs, **kwargs):
        self.calls.append((msgs, dict(kwargs)))
        return "<|im_start|>system\nSYS<|im_end|>\n<|im_start|>user\nQ<|im_end|>\n<|im_start|>assistant\n"

    def __call__(self, text, add_special_tokens=False):
        return {"input_ids": [1, 2, 3]}


class TestRuntimeNativeTools(unittest.TestCase):
    def _make_stub_session(self) -> tuple[Session, _FakeTokenizer]:
        s = object.__new__(Session)
        tok = _FakeTokenizer()
        s.tok = tok
        s.cache = None
        s.sys_cache = None
        s.n_ctx = 0
        s.turns = 0
        s._feed = lambda ids, wording=False: 0  # type: ignore[method-assign]
        return s, tok

    def test_open_passes_native_tools_on_first_turn(self) -> None:
        s, tok = self._make_stub_session()
        s._open("What is the SHA-256 of the bytes 616263?")
        self.assertEqual(len(tok.calls), 1)
        _, kw = tok.calls[0]
        self.assertEqual(kw.get("qwencoin_tools"), NATIVE_TOOLS["qwencoin_tools"])
        self.assertEqual(kw.get("qwencoin_tools"), "off")

    def test_open_subsequent_turn_uses_empty_tools(self) -> None:
        s, tok = self._make_stub_session()
        s.cache = object()
        s._open("Next?")
        self.assertEqual(len(tok.calls), 1)
        _, kw = tok.calls[0]
        self.assertEqual(kw.get("tools"), [])
        self.assertNotIn("qwencoin_tools", kw)

    def test_converse_passes_native_tools_only_when_tools_is_none(self) -> None:
        s, tok = self._make_stub_session()
        s._run = lambda turn, nxt, max_new, max_calls, t0, prose=True: turn  # type: ignore[method-assign]
        s.converse("SYS", [{"role": "user", "content": "hi"}], tools=None)
        _, kw_none = tok.calls[-1]
        self.assertEqual(kw_none.get("qwencoin_tools"), "off")

        custom = [{"type": "function", "function": {"name": "x", "description": "x", "parameters": {"type": "object", "properties": {}, "required": []}}}]
        s.converse("SYS", [{"role": "user", "content": "hi"}], tools=custom)
        _, kw_custom = tok.calls[-1]
        self.assertNotIn("qwencoin_tools", kw_custom)
        self.assertEqual(kw_custom.get("tools"), custom)

    def test_jinja_guard_with_native_tools_off_exposes_sha256(self) -> None:
        try:
            from jinja2.sandbox import ImmutableSandboxedEnvironment
        except ImportError:
            self.skipTest("jinja2 not installed")

        # Simulate the broken published template: compact guard prepended over native node functions.
        native_block = (
            f"{qb.NATIVE_QWENCOIN_TOOLS_MARK}\n"
            "{%- if tools is not defined or tools is none %}\n"
            '    {%- set tools = [{"type":"function","function":{"name":"sha256","description":"SHA-256","parameters":{"type":"object","properties":{"hex":{"type":"string"}},"required":["hex"]}}}] %}\n'
            "{%- endif %}\n"
            "<|im_start|>system\n{%- if tools %}<tools>{%- for t in tools %}{{ t | tojson }}{%- endfor %}</tools>{%- endif %}<|im_end|>\n"
            "{%- for m in messages %}<|im_start|>{{ m.role }}\n{{ m.content }}<|im_end|>\n{%- endfor %}<|im_start|>assistant\n"
        )
        # Old pre-fix guard (native_default=False) that broke staccs/Qwen3.5-0.8B-qwencoin:
        legacy_head = qb._make_universal_guard_header(
            qb._dump_minja_safe_jinja_literal(qb.COMPACT_META_3_TOOLS, compact=True),
            qb._dump_minja_safe_jinja_literal(qb.QWENCOIN_PREFACE, compact=False),
            native_default=False,
        )
        broken_published_tpl = legacy_head + native_block

        env = ImmutableSandboxedEnvironment(trim_blocks=True, lstrip_blocks=True)
        env.filters["tojson"] = lambda x, **kw: json.dumps(x, ensure_ascii=False)
        msgs = [{"role": "user", "content": "What is the SHA-256 of the bytes 616263?"}]

        # Without NATIVE_TOOLS, broken published template hides sha256 behind aichat_exec.
        without_fix = env.from_string(broken_published_tpl).render(messages=msgs)
        names_without = re.findall(r'"name": ?"([a-z_0-9]+)"', without_fix)
        self.assertNotIn("sha256", names_without)
        self.assertIn("aichat_exec", names_without)

        # With NATIVE_TOOLS (**NATIVE_TOOLS), broken published template restores sha256.
        with_fix = env.from_string(broken_published_tpl).render(messages=msgs, **NATIVE_TOOLS)
        names_with = re.findall(r'"name": ?"([a-z_0-9]+)"', with_fix)
        self.assertIn("sha256", names_with)
        self.assertNotIn("aichat_exec", names_with)


if __name__ == "__main__":
    unittest.main()
