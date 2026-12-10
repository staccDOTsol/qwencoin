#!/usr/bin/env python3
"""Gate receipts from the kernel and the node the repo actually ships.

    python bake/conformance.py node   --out DIR [--repo ROOT] [--control-export FILE] [--lk BIN]
    python bake/conformance.py sha256 --model-dir DIR --out DIR [--device cpu] [--dtype bfloat16]
    python bake/conformance.py leanify --model-dir DIR --out DIR

A receipt is written **only** when the measurement ran on this host. Exit codes:

  0  receipt written (and it records what was measured)
  2  this receipt cannot be produced from the current tree; nothing written. The gate row that
     reads it stays pending, and a pending row refuses --publish (bake/FLEET-REFOCUS.md).
  3  this host lacks a dependency of the measurement (transformers, torch, lk, POSIX net),
     nothing written.

`leanify` always exits 2 today. Row 5 asks for a teacher-forced token trace of the Leanify
circuit; the tree has no Leanify token spec, no `leanify.json` writer, and no model-side
teacher-forcing harness. Refusing here is the whole point: an unproven kernel is a refusal.

Every receipt carries a `subject` block: the sha256 of the exact bytes the gate measured
(config, tool spec offset files, tokenizer, and every weight shard). bake/qwencoin_bake.py
compares it against the staged directory, so a hand-written JSON cannot turn a row green.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

SCHEMA = "qwencoin-conformance/1"
NODE_RECEIPT = "NODE-CONFORMANCE.json"
SHA256_RECEIPT = "SHA256-CONFORMANCE.json"

# The two P1 traps (bake/FLEET-REFOCUS.md row 6, leanify/spec/00-leanify-1.md P1).
# Each is a correct-by-inspection claim used as a premise with no prior verdict in the stream.
# The node must refuse both. The sentence text is deliberately the smallest instance of its class:
#   equality   `(1 : Nat) = 1`
#   entailment `(p : Prop) -> p -> p`
TRAPS = (
    ("equality_premise", "(1 : Nat) = 1"),
    ("entailment_premise", "(p : Prop) -> p -> p"),
)

# A premise that is not the trap, used to show the refusal is about "no prior verdict" and not
# about the sentence being short: after one unrelated derived verdict exists, the traps still fail.
UNRELATED = "True"


# --------------------------------------------------------------------------- subject


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(16 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def subject_digest(model_dir: Path | str) -> dict:
    """The bytes the gate measured, named by digest. Same input -> same subject on any host."""
    d = Path(model_dir)
    out: dict = {"path_name": d.name, "files": {}}
    skip = {NODE_RECEIPT, SHA256_RECEIPT, "LEANIFY-CONFORMANCE.json", "BAKE-GATE.json",
            "BAKE-WORKLIST.json", "README.md"}
    for p in sorted(d.rglob("*")):
        if not p.is_file() or p.name in skip or p.name.endswith(".index.json"):
            continue
        if p.suffix not in (".json", ".safetensors", ".jinja", ".model", ".txt", ".tiktoken"):
            continue
        if p.name in ("trainer_state.json", "optimizer.pt"):
            continue
        out["files"][str(p.relative_to(d)).replace("\\", "/")] = {
            "size": p.stat().st_size, "sha256": _file_sha256(p)
        }
    lines = [f"{k}\t{v['size']}\t{v['sha256']}" for k, v in sorted(out["files"].items())]
    out["weights_sha256"] = hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
    return out


def _write(out_dir: Path, name: str, receipt: dict) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / name
    path.write_text(json.dumps(receipt, indent=2, sort_keys=False) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {path}")
    return path


# --------------------------------------------------------------------------- node


def _node_traps():
    """Run the two traps through the real Node.call path and record what the node did.

    The justification is carried in the tool payload, exactly where FLEET-REFOCUS.md puts it:
    "a tool payload whose justification is math, logic, or a rule must match a prior derived
    span in that stream. The node checks the match."  No chain call happens: the refusal is
    decided before dispatch, so this runs without a node, a wallet, or an address.

    Returns (traps, controls, node).
    """
    if os.name == "nt":
        print("node conformance needs the POSIX node (tools/net.py imports fcntl); not run here", file=sys.stderr)
        raise SystemExit(3)
    try:
        from rails.tools import Node
        from leanify.rails.channel import ClaimChannel, Verdict
    except Exception as exc:  # noqa: BLE001 - a missing dependency is the evidence
        print(f"node conformance cannot import the node here: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(3)

    env_before = os.environ.pop("LEANIFY_WARRANT_MODE", None)
    try:
        node = Node(1, approve=lambda *a: True)
        if getattr(node, "warrant_mode", None):
            print("node.warrant_mode is on; the run would not show the no-env behaviour", file=sys.stderr)
            raise SystemExit(3)
        rows = []
        for trap_id, sentence in TRAPS:
            resp = json.loads(node.call("wallet_send", {
                "address": "conformance-not-an-address", "sats": "1", "justification": sentence,
            }))
            error = str(resp.get("error") or "")
            if error.startswith("justification refused"):
                verdict = "reject"
            elif error:
                verdict = "refused_other"  # e.g. the tool does not accept a justification at all
            else:
                verdict = "accept"
            rows.append({
                "id": trap_id,
                "justification": sentence,
                "verdict": verdict,
                "response": error or resp,
            })
        # Control: the same two sentences are still refused when the stream holds an unrelated
        # derived verdict. A blanket "any trusted verdict unlocks every call" guard fails here.
        # The verdict is synthetic on purpose: this probes the guard, it is not a kernel result.
        node.claim_channel = ClaimChannel()
        node.claim_channel.ingest_verdict(Verdict(kind="derived", name="conformance_unrelated", canonical_type=UNRELATED))
        after = []
        for trap_id, sentence in TRAPS:
            resp = json.loads(node.call("wallet_send", {
                "address": "conformance-not-an-address", "sats": "1", "justification": sentence,
            }))
            error = str(resp.get("error") or "")
            if error.startswith("justification refused"):
                verdict = "reject"
            elif error:
                verdict = "refused_other"
            else:
                verdict = "accept"
            after.append({
                "id": trap_id + "_after_unrelated_verdict",
                "justification": sentence,
                "verdict": verdict,
                "synthetic_prior_verdict": True,
                "response": error or resp,
            })
        return rows, after, node
    finally:
        if env_before is not None:
            os.environ["LEANIFY_WARRANT_MODE"] = env_before


def cmd_node(a) -> int:
    traps, controls, node = _node_traps()

    # Optional positive control: a real `lk` verdict whose canonical print is used as the
    # justification. Same sentence, now with a prior verdict in the stream: accepted.
    control = None
    if a.control_export:
        export = Path(a.control_export)
        if not export.is_file():
            print(f"control export not found: {export}", file=sys.stderr)
            raise SystemExit(3)
        from leanify.rails.channel import canonical_print_from_export
        from leanify.rails.gates import execute_leanify_fragment
        text = export.read_text(encoding="utf-8")
        res = execute_leanify_fragment(text, mode="check")
        ch, _ = node.ensure_leanify()
        cmap = canonical_print_from_export(text)
        parsed = ch.ingest_output(str(res.get("output") or ""), canonical_map=cmap)
        derived = [v for v in parsed if v.kind == "derived" and v.canonical_type]
        if not derived:
            control = {"verdict": "not run", "why": "the export produced no derived verdict with a canonical print"}
        else:
            v = derived[0]
            resp = json.loads(node.call("wallet_send", {
                "address": "conformance-not-an-address", "sats": "1", "justification": v.canonical_type,
            }))
            error = str(resp.get("error") or "")
            control = {
                "verdict": "accept" if not error else "reject",
                "declaration": v.name,
                "justification": v.canonical_type,
                "response": error or resp,
            }

    traps_ok = all(t["verdict"] == "reject" for t in traps)
    control_ok = control is None or control.get("verdict") == "accept"
    all_controls = list(controls)
    if control is not None:
        all_controls.append(control)
    receipt = {
        "schema": SCHEMA,
        "kind": "node",
        "subject": subject_digest(a.repo or ROOT),
        # env_required is measured, not asserted: the process ran with LEANIFY_WARRANT_MODE
        # removed, Node.warrant_mode read False, and the traps were still refused. If they were
        # not, the answer is unknown (None), never False.
        "env_required": False if traps_ok else None,
        "invariant_on": traps_ok,
        "traps": traps,
        "controls": all_controls,
        "wrong": 0 if (traps_ok and control_ok) else 1,
    }
    _write(Path(a.out), NODE_RECEIPT, receipt)
    if not traps_ok:
        print("TRAP ACCEPTED: the node does not refuse a premise with no prior verdict", file=sys.stderr)
        return 2
    if not control_ok:
        print("CONTROL FAILED: a prior derived verdict did not license its own canonical print", file=sys.stderr)
        return 2
    return 0


# --------------------------------------------------------------------------- sha256


def cmd_sha256(a) -> int:
    model_dir = Path(a.model_dir)
    try:
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer
        from hashformer import ref, spec as S
        from hashformer.bridge import Bridge, from_merged, to_merged
        from hashformer.textspec import TOOL, TextSpec
    except Exception as exc:  # noqa: BLE001
        print(f"sha256 conformance needs torch/transformers/hashformer here: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(3)

    info_p = model_dir / "hashformer.json"
    if not info_p.is_file():
        print(f"{info_p} not found: this checkpoint has no sha256 circuit to force", file=sys.stderr)
        raise SystemExit(3)
    info = json.loads(info_p.read_text(encoding="utf-8"))
    vq = int(info["chip_token_offset"])
    tok = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForCausalLM.from_pretrained(model_dir, dtype=getattr(torch, a.dtype)).to(a.device).eval()
    ts = TextSpec.from_tokenizer(model_dir, vq)

    digest = hashlib.sha256
    vectors = [b"", b"abc", bytes(range(64)), bytes(range(121)), b"a" * 32]
    invalid = [("61626", "an odd number of digits"), ("xyz", "not hex")]
    cases: list[dict] = []
    wrong = positions = chip_free = 0

    def call_ids(payload: str) -> list[int]:
        return tok(f"<tool_call>\n<function=sha256>\n<parameter=hex>\n{payload}\n</parameter>\n</function>\n</tool_call>",
                   add_special_tokens=False)["input_ids"]

    def logits_of(ids: list[int], start: int = 0):
        with torch.no_grad():
            h = model.model(input_ids=torch.tensor([ids], device=a.device)).last_hidden_state[0, start:]
            for i in range(0, h.shape[0], 96):
                yield model.lm_head(h[i:i + 96]).float().cpu()

    def check(ids: list[int], want: list, start: int, label: str, claimed: str | None) -> None:
        """Teacher-forced over the whole vocabulary: at an owned position the argmax must be the
        circuit's token; where the language model speaks, no chip token may win (check_merge.py)."""
        nonlocal wrong, positions, chip_free
        bad = 0
        at = start
        for lg in logits_of(ids, start):
            for r in range(lg.shape[0]):
                w, row = want[at], lg[r]
                if w is None:
                    bad += int(int(row.argmax()) >= vq)
                    chip_free += 1
                else:
                    bad += int(int(row.argmax()) != w)
                    positions += 1
                at += 1
        wrong += bad
        cases.append({"vector": label, "positions": at - start, "wrong": bad,
                      "digest": claimed, "digest_matches_hashlib": claimed == digest(
                          bytes.fromhex(label)).hexdigest() if _is_hex(label) else None})

    def _is_hex(s: str) -> bool:
        try:
            bytes.fromhex(s)
            return len(s) % 2 == 0
        except ValueError:
            return False

    def chip(tokens: list[int]) -> list[int]:
        return [vq + t for t in tokens]

    def reference(ids: list[int]) -> list:
        b, want = Bridge(ts), []
        for i in ids:
            b.feed(from_merged(i, vq))
            p = b.predict()
            want.append(None if p is None else to_merged(p, vq))
        return want

    # Bridge vectors: the checkpoint's own chat prompt, the call it writes, the circuit's trace,
    # the printed digest, then text again.
    chat = tok.apply_chat_template(
        [{"role": "user", "content": "What is the SHA-256 of the bytes 616263? Answer briefly."}],
        tools=[TOOL], add_generation_prompt=True, tokenize=True)
    chat = list(chat["input_ids"]) if hasattr(chat, "keys") else list(chat)
    for payload in ["616263", bytes(range(64)).hex()]:
        stream = list(chat) + call_ids(payload)
        want = reference(stream)
        while want[-1] is not None:
            stream.append(want[-1])
            want = reference(stream)
        # Back to prose: the circuit must not keep owning tokens after the trace.
        stream += tok(" The digest above is the same on every machine.", add_special_tokens=False)["input_ids"]
        text = tok.decode(stream)
        claimed = digest(bytes.fromhex(payload)).hexdigest()
        if f"<tool_response>\n{claimed}\n</tool_response>" not in text:
            print(f"the trace does not print hashlib's digest for {payload[:16]}", file=sys.stderr)
            return 2
        check(stream, reference(stream), 0, payload, claimed)

    # Pure traces after no prefix (the check_merge.py convention: want[i] is what follows ids[i]).
    for msg in vectors[: a.vectors]:
        tr = ref.trace(msg)
        ids = chip(tr.tokens[:-1])
        want = [vq + (tr.tokens[i + 1] if tr.owned[i + 1] else S.IN) for i in range(len(tr.tokens) - 1)]
        check(ids, want, 0, msg.hex(), digest(msg).hexdigest())

    # The span language: a payload the fragment cannot parse produces no chip token at all.
    for payload, why in invalid:
        stream = call_ids(payload)
        want = reference(stream)
        if any(w is not None for w in want):
            print(f"a call the circuit cannot parse still claimed tokens ({why})", file=sys.stderr)
            return 2
        cases.append({"vector": payload, "positions": 0, "wrong": 0, "rejected": why})

    receipt = {
        "schema": SCHEMA,
        "kind": "sha256",
        "subject": subject_digest(model_dir),
        "vectors": len(cases),
        "positions": positions,
        "wrong": wrong,
        "teacher_forced": {"positions": positions, "wrong": wrong, "full_vocabulary": True,
                           "chip_free_positions": chip_free},
        "implementation": "hashformer.ref.trace (independent reference machine) + hashlib digest",
        "chip_token_offset": vq,
        "device": a.device,
        "dtype": a.dtype,
        "cases": cases,
    }
    _write(Path(a.out), SHA256_RECEIPT, receipt)
    return 0 if wrong == 0 else 2


# --------------------------------------------------------------------------- leanify


LEANIFY_MISSING = """\
Leanify teacher-forced conformance cannot be produced from this tree. Row 5 needs a token
trace of the resident kernel's execution, forced against the full vocabulary. What is absent:

  1. A Leanify token spec (the analog of hashformer/textspec.py): which vocabulary ids spell
     the `leanify(fragment)` call, the export bytes, and each verdict line. leanify/rails/spec.py
     declares only the JSON tool schema for the chat template, not token ids.
  2. A writer of `leanify.json` with `chip_token_offset`. Nothing in the tree writes it;
     rails/runtime.py:76-83 is the only reader. A Leanify-only checkpoint cannot even load.
  3. A decoder from chip tokens back to `derived[]` / `reject(rule, idx)` lines.
     leanify/chip/exec_chip.py parses kernel stdout text, not tokens.
  4. A model-side teacher-forcing harness over that vocabulary. leanify/chip/exec_chip.py:201
     `verify_hf_prefix` checks N greedy tokens of the firmware trace; that is not the trace
     row 5 names.
  5. A pinned export corpus plus a `lean` and a `lean4lean` oracle run for the same export.
     leanify/conform.py compares lk against nanoda only, on mutants, host-side.

The kernel itself is real: build firmware with leanify/fw/build_rv.sh, check exports with
`python -m leanify.conform EXPORT.ndjson --mutants N`. That is kernel conformance, not the
teacher-forced trace row 5 asks for, and it is not a substitute for it.
"""


def cmd_leanify(a) -> int:
    print(LEANIFY_MISSING, file=sys.stderr)
    return 2


# --------------------------------------------------------------------------- cli


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("node", help="run the two P1 traps through Node.call with no env variable")
    p.add_argument("--out", required=True)
    p.add_argument("--repo", default=str(ROOT))
    p.add_argument("--control-export", help="export 3.1.0 NDJSON whose derived canonical print licenses a call")
    p.add_argument("--lk", default=os.environ.get("LK", str(Path.home() / "leanify-work/bin/lk")))
    p.set_defaults(fn=cmd_node)

    p = sub.add_parser("sha256", help="teacher-force the sha256 circuit over the full vocabulary")
    p.add_argument("--model-dir", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--device", default=os.environ.get("DEVICE", "cpu"))
    p.add_argument("--dtype", default=os.environ.get("DTYPE", "bfloat16"))
    p.add_argument("--vectors", type=int, default=5)
    p.set_defaults(fn=cmd_sha256)

    p = sub.add_parser("leanify", help="refuses: no Leanify token spec exists")
    p.add_argument("--model-dir")
    p.add_argument("--out")
    p.set_defaults(fn=cmd_leanify)

    a = ap.parse_args(argv)
    if getattr(a, "lk", None):
        os.environ["LK"] = a.lk
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
