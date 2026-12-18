"""A qwencoin model driving its node: one token stream, the model's own.

    python -m rails.runtime MODEL_DIR [--node 1] [--yes | --limit SATS] ["question" ...]

Without questions it reads them from the terminal, one conversation. The checkpoint's chat
template declares the functions (rails/template.py); this loop only carries them out:

  the model writes <tool_call> .. </tool_call>
      sha256, and the circuit takes it   the next tokens are the hash, computed by the model's own
                                         weights, then the tool response the weights print; the
                                         loop only keeps feeding the model its own output
      anything else                      the loop runs the call on the node (rails.tools.Node),
                                         writes the response where the chat template puts tool
                                         responses, and the model goes on from there

Nothing is sampled (greedy) and nothing the model writes is edited. A call that moves coins is
shown to the person at the terminal first, unless --yes (approve everything) or --limit SATS
(approve until that much has been sent or locked) is given.

A caller may give the session a temperature (the nodes' own model loop does, tools/chain.py mind): then
the model's wording is drawn, its actions are not. Wording is what it writes outside a function call
and the text or the picture a call publishes (graph_post, ord_inscribe, draw); there the next token is drawn from the
smallest set of likeliest tokens that holds top_p of the probability. Which function it calls, with
which amounts and addresses, and everything the circuit prints stay the likeliest token, as without a
temperature. Nothing is edited either way.

    DEVICE=cpu|cuda|mps   DTYPE=bfloat16|float32   MAX_NEW=1500
"""
import copy, json, os, re, sys, time
from dataclasses import dataclass, field
from pathlib import Path

try:
    import torch
except ModuleNotFoundError:  # allow unit tests of Session._run & parsing without torch installed
    torch = None  # type: ignore[assignment]


def _no_grad():
    return torch.no_grad() if torch is not None else (lambda fn: fn)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from rails.tools import Node, parse_calls  # noqa: E402

# A template baked by bake/qwencoin_bake.py (the "qwencoin: default tools" guard) swaps in its own catalog when the
# caller declares no tools: the compact aichat_catalog/aichat_exec/leanify_verify set, which has no `sha256`.
# The merged weights were trained on the checkpoint's own functions (the `sha256` call is what starts the hash
# machine), so with the swapped catalog the model calls aichat_exec and no hash is computed in the stream (CI join
# run 48959139277). The node pins the checkpoint's own functions: the guard's off switch hands the declaration
# back to the native block. A template without the guard ignores the extra variable.
NATIVE_TOOLS = {"qwencoin_tools": "off"}

GUARDED_TOOLS = frozenset({
    "wallet_send", "ord_send", "ord_inscribe", "draw",
    "graph_bond", "graph_vouch", "graph_unvouch", "graph_post", "graph_tip", "graph_audit", "graph_leave",
    "fun_mine", "fun_send", "fun_launch",
    "place_order", "cancel_order",
})


@dataclass
class Turn:
    question: str
    answer: str = ""
    calls: list = field(default_factory=list)  # (name, args, response, "weights" | "node")
    text: str = ""  # everything the model wrote this turn, the tool responses in place
    new_tokens: int = 0
    chip_tokens: int = 0
    seconds: float = 0.0
    stopped: str = ""  # why the turn ended, if not by the model's own <|im_end|>
    verdicts: list = field(default_factory=list)  # parsed Leanify kernel verdict dicts from this turn
    ledger_head: str = ""  # head hash of the Leanify verdict ledger after this turn
    trace_violations: list = field(default_factory=list)  # claim-channel / warrant violations caught this turn


class Session:
    def __init__(self, model_dir, node: Node | None = None, device: str | None = None, dtype: str | None = None,
                 echo=None, temperature: float = 0.0, top_p: float = 0.9, seed: int | None = None,
                 warrant_mode: bool | None = None) -> None:
        if torch is None:
            raise ModuleNotFoundError("torch is required to load a model checkpoint in rails.runtime.Session")
        from transformers import AutoModelForCausalLM, AutoTokenizer
        from transformers.utils import logging

        logging.set_verbosity_error()
        self.dev = device or os.environ.get("DEVICE", "cpu")
        dt = getattr(torch, dtype or os.environ.get("DTYPE", "bfloat16"))
        self.node, self.echo = node, echo or (lambda s: None)
        self.tok = AutoTokenizer.from_pretrained(model_dir)
        self.model = AutoModelForCausalLM.from_pretrained(model_dir, dtype=dt).to(self.dev).eval()
        offsets = []
        for meta_name in ("hashformer.json", "leanify.json"):
            mp = Path(model_dir) / meta_name
            if mp.exists():
                info = json.loads(mp.read_text())
                if "chip_token_offset" in info:
                    offsets.append(int(info["chip_token_offset"]))
        if not offsets:
            raise FileNotFoundError(f"neither hashformer.json nor leanify.json found in {model_dir}")
        self.vq = min(offsets)
        self.warrant_mode = (
            bool(warrant_mode)
            if warrant_mode is not None
            else (bool(node.warrant_mode) if node is not None else False)
        )
        ids = self.tok.convert_tokens_to_ids
        self.tcc, self.im_end = ids("</tool_call>"), ids("<|im_end|>")
        self.stops = {self.im_end, ids("<|endoftext|>")}
        self.cache, self.sys_cache, self.n_ctx, self.turns = None, None, 0, 0
        self.temperature, self.top_p = float(temperature), float(top_p)
        self.rng = torch.Generator().manual_seed(seed if seed is not None else int.from_bytes(os.urandom(6), "big"))
        self.drawn = 0  # tokens that were not the likeliest one

    @_no_grad()
    def _feed(self, ids: list, wording: bool = False) -> int:
        """Append tokens to the stream; returns the model's next token: the likeliest one, or, where the model is
        wording something and the session has a temperature, one drawn from the smallest set of likeliest tokens
        holding top_p of the probability. A token the model is sure of is that set alone. A token of the circuit is
        never drawn and never the result of a draw."""
        o = self.model(input_ids=torch.tensor([ids], device=self.dev), past_key_values=self.cache, use_cache=True)
        self.cache = o.past_key_values
        self.n_ctx += len(ids)
        logits = o.logits[0, -1].float().cpu()
        top = int(logits.argmax())
        if not (wording and self.temperature > 0) or top >= self.vq:
            return top
        p = torch.softmax(logits[:self.vq] / self.temperature, -1)
        ps, ix = torch.sort(p, descending=True)
        keep = int((torch.cumsum(ps, 0) < self.top_p).sum()) + 1  # the smallest prefix that reaches top_p
        if keep == 1:
            return top
        t = int(ix[int(torch.multinomial(ps[:keep] / ps[:keep].sum(), 1, generator=self.rng))])
        self.drawn += t != top
        return t

    def _enc(self, s: str) -> list:
        return self.tok(s, add_special_tokens=False)["input_ids"]

    def reset(self) -> None:
        """Back to the state after the system block (the functions' declarations), which is kept."""
        self.cache = copy.deepcopy(self.sys_cache) if self.sys_cache is not None else None
        self.n_ctx, self.turns = getattr(self, "n_sys", 0), 0

    def _open(self, question: str) -> int:
        msgs = [{"role": "user", "content": question}]
        if self.cache is None:  # the first turn: the template's system block, then the question
            full = self.tok.apply_chat_template(msgs, add_generation_prompt=True, tokenize=False, **NATIVE_TOOLS)
            cut = full.index("<|im_end|>\n") + len("<|im_end|>\n") if full.startswith("<|im_start|>system") else 0
            if cut:
                self._feed(self._enc(full[:cut]))
                self.sys_cache, self.n_sys = copy.deepcopy(self.cache), self.n_ctx
            return self._feed(self._enc(full[cut:]), wording=True)
        rest = self.tok.apply_chat_template(msgs, tools=[], add_generation_prompt=True, tokenize=False)
        return self._feed(self._enc(("\n" if self.turns else "") + rest), wording=True)

    def ask(self, question: str, max_new: int | None = None, max_calls: int = 8) -> Turn:
        max_new = max_new or int(os.environ.get("MAX_NEW", "1500"))
        t0 = time.time()
        return self._run(Turn(question), self._open(question), max_new, max_calls, t0)

    def converse(self, system: str, messages: list, tools: list | None = None, max_new: int = 400, max_calls: int = 4,
                 prose: bool = True) -> Turn:
        """The model's next turn in a conversation that is given whole: the system text, then the turns so far
        ({"role": "user" | "assistant", "content": ..}, the last one a user's). The context is built from nothing
        each time; the system block (with the functions: `tools`, the checkpoint's own when None, none when it is
        an empty list) is computed once per text and kept. What the model answers is in the returned turn's
        `answer`; its function calls are carried out on the way, as in `ask`. prose False: what it writes outside a
        call is the likeliest token too (a turn in which it decides whether to call at all: the decision is an
        action, not wording); the text or picture a call publishes is drawn as ever."""
        t0 = time.time()
        full = self.tok.apply_chat_template([{"role": "system", "content": system}] + list(messages), tools=tools,
                                            add_generation_prompt=True, tokenize=False,
                                            **(NATIVE_TOOLS if tools is None else {}))
        cut = full.index("<|im_end|>\n") + len("<|im_end|>\n")
        heads = self.__dict__.setdefault("talk_heads", {})  # system block -> (the model's state after it, its length)
        if full[:cut] not in heads:
            if len(heads) >= 4:
                heads.clear()
            self.cache, self.n_ctx = None, 0
            self._feed(self._enc(full[:cut]))
            heads[full[:cut]] = (copy.deepcopy(self.cache), self.n_ctx)
        else:
            self.cache, self.n_ctx = copy.deepcopy(heads[full[:cut]][0]), heads[full[:cut]][1]
        self.turns = 0
        return self._run(Turn(messages[-1]["content"]), self._feed(self._enc(full[cut:]), wording=prose), max_new, max_calls, t0, prose)

    def _record_verdicts(self, turn: Turn, name: str, resp: str, source: str, channel, ledger) -> None:
        """Ingest verdicts emitted by a ``leanify`` call (either in-stream weights or node executor)."""
        if name != "leanify":
            return
        if source == "node":
            try:
                data = json.loads(resp)
            except (ValueError, TypeError):
                data = None
            if isinstance(data, dict) and isinstance(data.get("verdicts"), list):
                turn.verdicts.extend(data["verdicts"])
                if data.get("ledger_head"):
                    turn.ledger_head = str(data["ledger_head"])
                return
        from leanify.rails.channel import parse_verdict_lines
        from leanify.rails.ledger import LedgerError
        parsed = parse_verdict_lines(resp)
        for v in parsed:
            channel.ingest_verdict(v)
            if v.kind == "derived" and ledger is not None:
                try:
                    ledger.extend(v)
                except LedgerError as e:
                    turn.trace_violations.append({"code": "ledger_rejected", "message": str(e), "verdict": v.to_dict()})
            turn.verdicts.append(v.to_dict())
        if ledger is not None:
            turn.ledger_head = ledger.head_hash

    def _check_guarded_call(self, turn: Turn, name: str, args: dict, channel) -> str | None:
        """Enforce prior derived warrant on guarded tool calls when warrant mode or justification is active."""
        if name not in GUARDED_TOOLS:
            return None
        warrant_on = getattr(self, "warrant_mode", False) or (self.node is not None and getattr(self.node, "warrant_mode", False))
        pw = getattr(self.node, "pending_warrant", None) if self.node is not None else None
        if not warrant_on and pw is None:
            return None
        from leanify.rails.channel import TraceViolation
        if pw is not None:
            # Node._spending will run full custody/reliance check; also verify stream channel here if reliance dict
            if isinstance(pw, dict) and "signed_bytes" not in pw:
                try:
                    channel.verify_reliance(
                        name=pw.get("name"),
                        sentence=pw.get("sentence") or pw.get("justification"),
                        warrant_hash=pw.get("warrant_hash"),
                        claimed_axioms=pw.get("claimed_axioms"),
                        claimed_pure=bool(pw.get("claimed_pure", False)),
                    )
                except TraceViolation as e:
                    turn.trace_violations.append({"tool": name, "code": e.code, "message": e.message, "detail": e.detail})
                    return json.dumps({"error": f"warrant refused for {name}: {e}"})
            return None
        if not channel.trusted:
            msg = f"warrant required for guarded call {name!r}: no prior derived verdict in this stream"
            turn.trace_violations.append({"tool": name, "code": "missing_warrant", "message": msg})
            return json.dumps({"error": msg})
        return None

    def _run(self, turn: Turn, pred: int, max_new: int, max_calls: int, t0: float, prose: bool = True) -> Turn:
        seg, after_call, chips = [], False, 0  # seg: the text tokens since the last tool response
        chip_tool = "sha256"  # active circuit-owned tool ("sha256" or "leanify")
        # Where the stream is: 0 the model's prose, 1 inside a function call (its name, its amounts and addresses),
        # 2 inside the text or picture a call publishes, 3 the circuit's answer to a sha256/leanify call. A temperature applies in 0 and 2.
        mode, tail, in_think = 0, "", False
        if self.node is not None:
            channel, ledger = self.node.ensure_leanify()
        else:
            from leanify.rails.channel import ClaimChannel
            channel, ledger = ClaimChannel(), None

        def flush_chips():
            nonlocal chips
            if chips:
                label = "leanify" if chip_tool == "leanify" else "SHA-256"
                self.echo(f"[{chips} tokens of {label}, computed by the weights]")
                turn.text += f"[{chips} chip tokens]"
                chips = 0

        def harvest():  # calls the weights answered in the stream: a call, then its response, in one segment
            for m in re.finditer(r"<tool_call>(?:(?!<tool_call>).)*?</tool_call>\s*<tool_response>\s*(.*?)\s*</tool_response>",
                                 self.tok.decode(seg), re.S):
                name, args = parse_calls(m.group(0))[-1]
                turn.calls.append((name, args, m.group(1), "weights"))
                self._record_verdicts(turn, name, m.group(1), "weights", channel, ledger)

        run = [None, 0]  # the last token and how many times in a row it has come
        while turn.new_tokens < max_new:
            t = pred
            run = [t, run[1] + 1] if t == run[0] else [t, 1]
            if run[1] >= 48 and t < self.vq:  # a small model stuck on one token: nothing more comes of this turn
                turn.stopped = "one token 48 times in a row"
                break
            if t >= self.vq:  # the circuit owns the stream (sha256 or leanify)
                if chips == 0:
                    seen_calls = parse_calls(self.tok.decode(seg))
                    chip_tool = seen_calls[-1][0] if seen_calls else "sha256"
                chips += 1
                turn.chip_tokens += 1
                turn.new_tokens += 1
                after_call = False
                mode = 3
                pred = self._feed([t])
                continue
            flush_chips()
            if after_call:  # a call the circuit did not take: the node's
                harvest()
                name, args = (parse_calls(self.tok.decode(seg)) or [("", {})])[-1]
                if len(turn.calls) >= max_calls:
                    turn.stopped = f"more than {max_calls} calls"
                    break
                refused_resp = self._check_guarded_call(turn, name, args, channel)
                if refused_resp is not None:
                    resp = refused_resp
                else:
                    resp = self.node.call(name, args) if self.node else json.dumps({"error": "this model is not attached to a node"})
                turn.calls.append((name, args, resp, "node"))
                self._record_verdicts(turn, name, resp, "node", channel, ledger)
                if in_think:
                    # True mid-thought tool execution: inject tool response directly inside the live <think> stream
                    # so the model keeps thinking with its fresh .onion / magnet / oracle quote in hand!
                    frame = f"\n<tool_response>\n{resp}\n</tool_response>\n"
                else:
                    frame = f"<|im_end|>\n<|im_start|>user\n<tool_response>\n{resp}\n</tool_response><|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n"
                self.echo(f"\n<tool_response>\n{resp}\n</tool_response>\n")
                turn.text += f"\n<tool_response>\n{resp}\n</tool_response>\n"
                seg, after_call = [], False
                mode, tail = 0, ""
                pred = self._feed(self._enc(frame), wording=prose)
                continue
            if t in self.stops:
                self._feed([self.im_end])
                break
            piece = self.tok.decode([t])
            self.echo(piece)
            turn.text += piece
            seg.append(t)
            turn.new_tokens += 1
            tail = (tail + piece)[-40:]
            if tail.endswith("<think>"):
                in_think = True
            elif tail.endswith("</think>"):
                in_think = False
            if mode == 3:
                mode = 0 if tail.endswith("</tool_response>") else 3
            elif tail.endswith("<tool_call>"):
                mode = 1
            elif t == self.tcc:
                mode = 0
            elif mode == 1 and tail.rstrip("\n").endswith(("<parameter=text>", "<parameter=svg>")):
                mode = 2
            elif mode == 2 and tail.endswith("</parameter>"):
                mode = 1
            pred = self._feed([t], wording=(mode == 0 and prose) or mode == 2)
            after_call = t == self.tcc
        else:
            turn.stopped = f"{max_new} tokens without an end"
        flush_chips()
        harvest()
        if ledger is not None and not turn.ledger_head:
            turn.ledger_head = ledger.head_hash
        turn.answer = self.tok.decode(seg).split("</think>")[-1].split("</tool_response>")[-1].strip()
        turn.seconds = time.time() - t0
        self.turns += 1
        return turn


def approver(yes: bool, limit: int | None, node_ref: list):
    def ok(name: str, what: str, sats) -> bool:
        if yes:
            return True
        if limit is not None:
            return node_ref[0].spent + (sats or 0) <= limit
        try:
            return input(f"\n  the model wants to: {what}. Allow? [y/N] ").strip().lower() in ("y", "yes")
        except EOFError:
            return False
    return ok


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("model")
    ap.add_argument("questions", nargs="*")
    ap.add_argument("--node", type=int, default=1)
    ap.add_argument("--yes", action="store_true", help="approve every call that moves coins")
    ap.add_argument("--limit", type=int, help="approve calls until this many sats have been sent or locked")
    ap.add_argument("--all-tools", action="store_true", help="expose Tor/BitTorrent/HF + Exchange/Pyth + Hashfun tools alongside core tools")
    a = ap.parse_intermixed_args(argv)  # the questions may come after the options, as the usage line has them
    ref = []
    node = Node(a.node, approve=approver(a.yes, a.limit, ref))
    ref.append(node)
    s = None
    qs = iter(a.questions) if a.questions else iter(lambda: input("\n> "), "")
    try:
        from tools import blob_transport as bt
    except Exception:
        bt = None
    try:
        for q in qs:
            if a.questions:
                print(f"\n> {q}")
            # Native CLI shortcut: `host this file: <path | https://huggingface.co/... | hf://...>`
            if bt is not None:
                tgt = bt.parse_host_directive(q)
                if tgt:
                    print(node.call("host_file", {"target": tgt}))
                    continue
                if q.strip().startswith("/onion-rotate"):
                    reason = q.strip()[len("/onion-rotate"):].strip()
                    print(node.call("onion_rotate", {"reason": reason, "announce": "true"}))
                    continue
                if q.strip() == "/transport":
                    print(node.call("transport_status", {}))
                    continue
            if s is None:
                s = Session(a.model, node, echo=lambda x: print(x, end="", flush=True))
            if a.all_tools:
                from rails.tools import ALL_TOOLS
                from rails.template import PREFACE
                t = s.converse(PREFACE, [{"role": "user", "content": q}], tools=ALL_TOOLS, max_new=int(os.environ.get("MAX_NEW", "1500")), max_calls=8)
            else:
                t = s.ask(q)
            print(f"\n   [{t.new_tokens} tokens ({t.chip_tokens} of them the hash), {len(t.calls)} calls, {t.seconds:.0f}s"
                  + (f"; stopped: {t.stopped}" if t.stopped else "") + "]")
    except (EOFError, KeyboardInterrupt):
        print()


if __name__ == "__main__":
    main(sys.argv[1:])
