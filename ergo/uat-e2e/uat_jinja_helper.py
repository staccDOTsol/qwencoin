#!/usr/bin/env python3
"""Jinja2 template rendering & upstream parity helper for UAT-1.

Executes inside any Python interpreter with `jinja2` installed (e.g.
`spec-exact/.venv-jinja`) and verifies live Hugging Face `chat_template.jinja`
rendering across BOTH:
  - `jinja2.Environment(keep_trailing_newline=True, extensions=["jinja2.ext.loopcontrols"])`
  - HF `ImmutableSandboxedEnvironment(trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True, ...)`

Reads a JSON job request on stdin and emits structured JSON on stdout.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import jinja2
from jinja2 import Environment
from jinja2.sandbox import ImmutableSandboxedEnvironment


def _raise_exception(message: str) -> None:
    raise RuntimeError(message)


def _hf_tojson(
    x: Any,
    ensure_ascii: bool = False,
    indent: int | None = None,
    separators: tuple[str, str] | None = None,
    sort_keys: bool = False,
) -> str:
    return json.dumps(
        x,
        ensure_ascii=ensure_ascii,
        indent=indent,
        separators=separators,
        sort_keys=sort_keys,
    )


def make_envs() -> list[tuple[str, Environment]]:
    exts = ["jinja2.ext.loopcontrols"]
    envs: list[tuple[str, Environment]] = [
        ("standard", Environment(keep_trailing_newline=True, extensions=exts)),
        (
            "hf_sandboxed",
            ImmutableSandboxedEnvironment(
                trim_blocks=True,
                lstrip_blocks=True,
                keep_trailing_newline=True,
                extensions=exts,
            ),
        ),
    ]
    for _, env in envs:
        env.globals["raise_exception"] = _raise_exception
        env.filters["tojson"] = _hf_tojson
    return envs


def extract_tool_defs(rendered: str) -> list[dict[str, Any]]:
    m = re.search(r"\nThe tool definition is:\n\n```json\n(\[.*?\])\n```<ctrl100>", rendered, re.S)
    if m is None:
        raise AssertionError(f"Could not locate Ergo tool definition JSON block in rendered prompt (len={len(rendered)})")
    return json.loads(m.group(1))


def run_job(job: dict[str, Any]) -> dict[str, Any]:
    baked_path = Path(job["baked_template_path"])
    upstream_path = Path(job["upstream_template_path"])
    baked_src = baked_path.read_text(encoding="utf-8").replace("\r\n", "\n")
    upstream_src = upstream_path.read_text(encoding="utf-8").replace("\r\n", "\n")

    envs = make_envs()
    rendered_cases: dict[str, Any] = {}

    for case in job["cases"]:
        cid = case["id"]
        kwargs = dict(case["kwargs"])
        check_upstream = bool(case.get("check_upstream_parity", False))
        extract_tools = bool(case.get("extract_tools", False))

        per_env: dict[str, Any] = {}
        for env_name, env in envs:
            b_tmpl = env.from_string(baked_src)
            b_out = b_tmpl.render(**kwargs)
            entry: dict[str, Any] = {
                "rendered": b_out,
                "chars": len(b_out),
            }
            if check_upstream:
                u_tmpl = env.from_string(upstream_src)
                u_out = u_tmpl.render(**kwargs)
                diff_chars = sum(1 for a, b in zip(b_out, u_out) if a != b) + abs(len(b_out) - len(u_out))
                entry["upstream_exact_match"] = b_out == u_out
                entry["upstream_char_diff"] = diff_chars
            if extract_tools:
                tdefs = extract_tool_defs(b_out)
                entry["tool_count"] = len(tdefs)
                entry["tool_names"] = [t["function"]["name"] for t in tdefs]
            per_env[env_name] = entry
        rendered_cases[cid] = per_env

    # Optional idempotency/strip check if spec-exact module path provided
    idempotency: dict[str, Any] = {}
    spec_dir = job.get("spec_exact_dir")
    if spec_dir:
        sys.path.insert(0, str(spec_dir))
        from bake_ergo_template import ALL_QWENCOIN_TOOLS, QWENCOIN_PREFACE, bake_ergo_template, strip_qwencoin_baking

        idempotency = {
            "bake_idempotent": bake_ergo_template(baked_src) == baked_src,
            "strip_recovers_upstream_exact": strip_qwencoin_baking(baked_src) == upstream_src,
            "expected_tool_count": len(ALL_QWENCOIN_TOOLS),
            "expected_tool_names": [t["function"]["name"] for t in ALL_QWENCOIN_TOOLS],
            "preface_present": QWENCOIN_PREFACE in baked_src,
        }

    return {
        "ok": True,
        "jinja2_version": jinja2.__version__,
        "python_version": sys.version.split()[0],
        "idempotency": idempotency,
        "cases": rendered_cases,
    }


def main() -> int:
    raw = sys.stdin.read()
    job = json.loads(raw)
    result = run_job(job)
    sys.stdout.write(json.dumps(result, ensure_ascii=False))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
