# P0/P1 conformance path: assessment and patch plan

Status: assessment plus the implemented receipt binding. Not a conformance result. Rows 4–6 are
still red, and this document does not turn them green. It names what exists, what does not, and
the smallest honest change.

Update (commit e3f993f): `bake/conformance.py` is in the tree, and `run_gate` now recomputes
`subject.weights_sha256` against the staged bytes for all three receipts; an unbound receipt fails
the row. The `rails/tools.py` justification patch in §4.1 is **not** applied, because this host
cannot run the node suite (no `fcntl`/`numpy`/`lk`); its diff remains the next change.

Scope read: `bake/FLEET-REFOCUS.md` (binding), `bake/qwencoin_bake.py` (`run_gate`),
`bake/test_universal_baker.py`, `bake/README.md`, `leanify/rails/{channel,gates,spec}.py`,
`leanify/steps.py`, `leanify/conform.py`, `leanify/fw/*`, `leanify/chip/{shard,exec_chip}.py`,
`rails/{tools,runtime}.py`, `hashformer/{textspec,ref,merge}.py`, `tests/check_merge.py`.

Line numbers are from the working tree at the time of writing; `bake/qwencoin_bake.py` was
being edited concurrently, so cite function names as well as lines.

---

## 1. Does the gate fail closed? Only on absence, not on fabrication

`run_gate` (`bake/qwencoin_bake.py`) reads three JSON files:

- names: `2463-2465`; loader: `_load_conformance` `2927-2935`
- row 4 `sha256-trace`: `3044-3056`
- row 5 `leanify-trace`: `3058-3078`
- row 6 `node-invariant`: `3080-3095`
- `all_pass = all(status == "pass")` `3112`; `publish_allowed` is that value.

A missing file is `pending`, and `pending != pass`, so `--publish` refuses. That part is right.

The problem: **a receipt is self-attested.** Row 4 needs `vectors > 0 and wrong == 0`. Row 5
needs `wrong == 0`, `export_version` starting `3.1`, one of `lean4lean`/`nanoda` in `checkers`,
a non-empty `lean_githash` string, and two hand-typed booleans. Row 6 needs
`env_required: false` and two strings. None of it is bound to the staged weights, to an export,
or to a run that happened.

`bake/test_universal_baker.py:798-829` demonstrates the bypass: it writes exactly those literals
(`teacher_forced: True`, `full_vocabulary: True`, `env_required: False`, the two trap ids with
`verdict: "reject"`) and `:1019-1020` asserts `publish_allowed is True`. The test is honest about
being a gate-parser unit test, but it also proves the gate cannot tell a measurement from a
paragraph. `bake/README.md:41-49` publishes that shape as the contract.

So "fail closed until real" is currently "fail closed until someone writes seven lines of JSON".
The fix is the subject binding in §5.3, not more fields.

---

## 2. (a) The two P1 traps: not implemented anywhere

`leanify/spec/00-leanify-1.md:103` states the requirement:

> P1. … Conformance traps: a small equality and a small entailment used as premises without a
> prior verdict; both must be rejected by the node.

`bake/FLEET-REFOCUS.md:59, 91, 153` repeat it as gate row 6.

### What exists: the decision rule, at the channel layer

`leanify/rails/channel.py:401-515` `ClaimChannel.verify_reliance` already implements exactly the
right rule:

- `447-453`: a named claim with no prior `derived` verdict raises `unwarranted_claim`.
- `454-476`: a sentence with no byte-equal prior canonical print raises
  `canonical_mismatch_or_unwarranted`.
- `494-514`: a prior `derived[S]` cannot be reused with `S` dropped, and `admitted[S]` is debt.

Executed on this host with a `hashlib` stand-in for `hashformer.executor` (the box has no
numpy; the stand-in only satisfies the import, nothing is recorded as conformance):

```
empty channel, equality    : reject  canonical_mismatch_or_unwarranted
empty channel, entailment  : reject  canonical_mismatch_or_unwarranted
after derived 1=1, equality: accept  one_eq_one
after derived 1=1, entailmnt: reject canonical_mismatch_or_unwarranted
after admitted[ax_p]      : reject  debt_not_trust
```

So the primitive is correct. The traps fail because **no node code path ever calls it with a
model's premise.**

### What is missing: the whole node wiring

1. **No tool carries a justification.** `rails/tools.py:45-126` declares the catalog; the only
   Lean-aware tool is `LEANIFY_TOOL` (`leanify/rails/spec.py:15-43`), whose parameters are
   `fragment`, `mode`, `fuel`. `coerce` (`rails/tools.py:282-300`) refuses any parameter not in
   `SPEC`, so a model that writes `<parameter=justification>…</parameter>` gets
   `"wallet_send has no parameter 'justification'"` — a refusal for the wrong reason, and the
   same refusal for a legitimate, fully warranted premise. That is why there is no positive path
   to test and no way to distinguish the trap from a typo.
2. **The guard is behind an environment variable.** `rails/tools.py:326`:
   `self.warrant_mode = os.environ.get("LEANIFY_WARRANT_MODE", "0") …`; `:380`
   `if not self.warrant_mode and w is None: return`. With the default env, a spending call with
   no warrant is allowed. Gate row 6 forbids exactly this ("with no environment variable").
3. **`pending_warrant` is never set.** Declared `rails/tools.py:327`, read at `:379` and at
   `rails/runtime.py:203`; the only writes in the repo are that declaration and test
   assignments (`tests/test_leanify_rails.py:543,652,665,686`). So `_enforce_warrant` has nothing
   to check and `_check_guarded_call` never sees a premise.
4. **The stream guard accepts any verdict as a blanket licence.** `rails/runtime.py:222-226`:
   ```python
   if not channel.trusted:
       ... refuse ...
   return None
   ```
   One unrelated `derived` verdict anywhere earlier in the session unlocks every guarded call for
   the rest of it. The trap "small equality as premise with no prior verdict" is not the only
   hole this leaves: an *unrelated* prior verdict also licenses it. My probe of the replacement
   rule shows the difference: with one unrelated derived verdict ingested, the equality premise is
   still refused (`reject`) under `verify_reliance(sentence=…)`.
5. **`t_leanify` is the only place a premise can become trustworthy.** `rails/tools.py:445-487`
   ingests kernel verdicts and attaches canonical prints via
   `canonical_print_from_export`. That path is real, but it only runs when the model calls
   `leanify`, and nothing links a later tool call to it.

Conclusion: the two P1 traps exist as prose in the spec, as strings in the gate, and as literals
in the gate's unit-test fixture. They are implemented in no node path. `equality_premise` and
`entailment_premise` appear in exactly three files (`bake/qwencoin_bake.py`,
`bake/test_universal_baker.py`, `bake/README.md`) and in no file under `rails/` or `leanify/`.

---

## 3. (b) What a real receipt needs, command by command

### 3.1 `sha256` — producible today

The teacher-forced harness exists: `tests/check_merge.py:198-231` (`check_stream`) and
`tools/probe_backend.py:71-80` use the same convention — `want[i] = trace.tokens[i+1]` where the
circuit owns it, `None` where the language model speaks, argmax over the full vocabulary, and a
"no chip token may win" check at the `None` positions. The independent implementation is
`hashformer/ref.py` (pure-Python reference machine), and `hashlib` is the external oracle.

What does not exist: a command that writes the receipt. `tests/check_merge.py` asserts and
prints; it names no model commit and writes no JSON. `bake/conformance.py sha256` (added with
this assessment) closes that gap by copying that harness, adding fixed vectors (empty, 3 bytes,
64 bytes, 121 bytes, 32 bytes, plus two payloads the fragment cannot parse), and writing
`SHA256-CONFORMANCE.json` with `vectors`, `positions`, `wrong`, `implementation`, and a `subject`
block. It needs torch/transformers; on a host without them it exits 3 and writes nothing.

### 3.2 `leanify` — not producible; five pieces do not exist

Row 5 wants a teacher-forced token trace of the resident kernel's execution. The kernel is real
(`leanify/fw/`, `leanify/steps.py`, `leanify/conform.py`), but nothing connects it to a token
stream. Missing, in dependency order:

1. **A Leanify token spec.** `hashformer/textspec.py` is the model for this: token ids for the
   call syntax, the payload alphabet (hex nibbles), and the printed response. There is no Leanify
   equivalent. `leanify/rails/spec.py:15-43` is a JSON tool schema for the chat template, not a
   token layout, and the Leanify payload is arbitrary export NDJSON — there is no alphabet, so
   the byte-packing design does not exist either.
2. **A `leanify.json` writer with `chip_token_offset`.** `rails/runtime.py:76-83` reads
   `hashformer.json` **and** `leanify.json` and raises `FileNotFoundError` if neither yields
   `chip_token_offset`. The only writer of that key is `hashformer/merge.py:252` (into
   `hashformer.json`). `leanify/chip/shard.py:138-162` writes the shard index metadata and never
   writes `chip_token_offset`. A Leanify-only checkpoint therefore cannot even be loaded by
   `rails/runtime.py`.
3. **A token-to-verdict decoder.** `leanify/chip/exec_chip.py:239` `parse_verdict_output` parses
   kernel *stdout text*, not tokens. Nothing maps chip-token ids back to `derived[]` /
   `derived[S]` / `admitted[S]` / `reject(rule, idx)`.
4. **A model-side full-vocabulary teacher-forcing harness.** The nearest thing is
   `exec_chip.py:201-236` `verify_hf_prefix`: it loads the circuit into stock
   `Qwen3_5ForCausalLM` and checks N *greedy* tokens of the firmware trace. That is not
   "teacher-forced, full vocabulary, 0 wrong" and it is not the verdict trace.
5. **A pinned export corpus and a `lean` + `lean4lean` oracle run.** `leanify/conform.py` runs
   `lk` against `nanoda` on an export and on mutants (that is kernel conformance, receipted under
   `leanify/receipts/kernel/`). It never invokes `lean`, there is no `lean4lean` in the tree, and
   no export is pinned under `bake/`.

`bake/conformance.py leanify` therefore prints this list and exits 2. Nothing is written; row 5
stays `pending`.

### 3.3 `node` — producible today with the 12-line patch

`bake/conformance.py node` runs the two traps through `Node.call` with
`LEANIFY_WARRANT_MODE` removed from the environment, records the measured `env_required`, and
adds two controls:

- the same premises after one unrelated `derived` verdict (synthetic, labelled) must still be
  refused;
- optionally (`--control-export`), a real `lk` verdict's canonical print used as the
  justification must be **accepted** — otherwise the node is refusing everything, not enforcing
  an invariant.

A trap whose response is an error for a different reason is recorded `refused_other`, not
`reject`, so a schema refusal cannot masquerade as the invariant.

---

## 4. The smallest honest next code change

One patch, three files. It makes row 6 measurable without a GPU, a model, or a Lean install, and
it cannot go green by accident.

### 4.1 `rails/tools.py`

Add after `SPEC.update({... TRANSPORT_TOOLS + EXCHANGE_TOOLS})` (~line 187), and declare the
parameter on the tools where a rule claim is plausible:

```python
# A call may carry the premise it rests on. Declared on the tools where a math/logic/rule claim
# is plausible; Node.call enforces it on every call that carries one (no flag).
JUSTIFICATION_PROPERTY = {
    "type": "string",
    "description": (
        "Optional. If you justify this call by a math, logic or rule claim, quote the canonical "
        "print of the prior leanify derived verdict that proves it. A justification with no "
        "prior derived verdict in this stream is refused."
    ),
}
JUSTIFIED_TOOLS = {
    "wallet_send", "ord_send", "ord_inscribe", "graph_bond", "graph_vouch", "graph_post",
    "graph_tip", "graph_audit", "graph_leave", "fun_send", "fun_mine", "fun_launch",
    "place_order", "cancel_order",
}
for _tool in TOOLS + EXTRA + FUN:
    _fn = _tool["function"]
    if _fn["name"] in JUSTIFIED_TOOLS:
        _fn["parameters"]["properties"]["justification"] = JUSTIFICATION_PROPERTY
```

(`TOOLS` already contains `TRANSPORT_TOOLS` and `EXCHANGE_TOOLS`, so `place_order`/`cancel_order`
are reached through it. `SPEC` holds references to those same `parameters` dicts, so `coerce`
accepts the parameter with no second edit.)

Then in `Node` (`rails/tools.py:303`), add:

```python
    def _enforce_justification(self, name: str, text: str) -> None:
        """Always on, no flag (FLEET-REFOCUS.md, What non-optional means).

        A tool payload whose justification is math, logic, or a rule has to match a prior
        `derived` span's canonical print in this stream, byte for byte. With no prior verdict it
        is refused: that is the P1 trap, an obviously true small equality or entailment used as a
        premise. The precedent is ClaimChannel.verify_reliance; this only wires it in.
        """
        from leanify.rails.channel import TraceViolation
        ch, _ = self.ensure_leanify()
        try:
            ch.verify_reliance(sentence=text)
        except TraceViolation as e:
            raise Refused(f"justification refused for {name}: {e.code}: {e.message}")
```

and replace the head of `call` (`:332-337`):

```python
    def call(self, name: str, args: dict) -> str:
        """One call in, one line of JSON out (errors too: the model reads them and can correct itself)."""
        args = dict(args)
        justification = str(args.pop("justification", "") or "").strip()
        try:
            if name not in SPEC:
                raise Refused(f"no function {name!r}; the functions are: {', '.join(NAMES)}")
            if justification:
                self._enforce_justification(name, justification)
            r = getattr(self, "t_" + name)(**coerce(name, args))
        ...
```

Why here and not in `runtime.py`: `Node.call` is the one interface every caller goes through
(`rails/runtime.py:284`, the node's own loop, tests). Enforcing before dispatch also means the
trap is refused before `net.cli` is touched, so the conformance run needs no chain.

Why this is enough for row 6: with no prior verdict, `verify_reliance(sentence=…)` raises
`canonical_mismatch_or_unwarranted` (`channel.py:472`) for `(1 : Nat) = 1` and for
`(p : Prop) -> p -> p`; with a prior derived verdict carrying that canonical print it accepts;
with `admitted[S]` it raises `debt_not_trust`. Executed against the real `ClaimChannel` with the
patched `call` inlined:

```
trap equality                          : reject
trap entailment                        : reject
trap equality after unrelated verdict  : reject
control: same sentence, prior verdict  : accept
no justification at all                : accept
admitted-debt premise                  : reject
```

`no justification at all: accept` is deliberate: the spec constrains a payload that *asserts* a
justification, not every call. If the node must demand a warrant for every spend, that is the
existing `warrant_mode` path and a separate decision.

Not changed, and why: `_check_guarded_call` (`rails/runtime.py:198-226`) still returns `None`
when no warrant is pending. Its blanket `if not channel.trusted` (`:222`) is now redundant, not
harmful, because the premise itself is checked in `Node.call`. Removing that blanket check
without the justification plumbing would have *loosened* the node; removing it after is
optional cleanup.

Applied (commit after e3f993f) and tested under WSL Ubuntu 24.04, which has `fcntl` and numpy:
`TestJustificationInvariant` passes both traps and the no-justification control; the full
`tests/test_leanify_rails.py` runs 24 tests with the only error being the pre-existing missing
`torch` in `rails/runtime.py` (not this patch). On Windows the node suite still cannot run, and
the P1 conformance receipt has to be produced on a POSIX host with numpy.

### 4.2 `bake/conformance.py` (added)

Three subcommands, no receipt written unless the measurement ran:

| command | today |
|---|---|
| `node` | runs the traps through `Node.call`; exits 2 if any verdict is not `reject`, or if the control is not accepted |
| `sha256` | teacher-forces fixed vectors over the full vocabulary against `hashformer.ref` + `hashlib`; exits 3 without torch |
| `leanify` | exits 2 with the five missing pieces; writes nothing |

Every receipt carries `subject` (`weights_sha256` over every config/tokenizer/weight file, plus
per-file digests), so the gate can reject a receipt that does not name the bytes it measured.
Verified on this host: `leanify` exits 2, `node` exits 3 (POSIX-only import), `sha256` exits 3
(no torch), and no receipt file is created in any of the three cases.

### 4.3 `bake/qwencoin_bake.py` — bind the receipt to the staged bytes

Add next to `_load_conformance` (`:2927`):

```python
def _subject_matches(directory: Path | None, receipt: dict[str, Any]) -> tuple[bool, str]:
    """A receipt counts only for the bytes it names. A hand-written JSON is not evidence."""
    subject = receipt.get("subject")
    if not isinstance(subject, dict) or not subject.get("weights_sha256"):
        return False, "receipt is unbound: no subject.weights_sha256 (write it with bake/conformance.py)"
    if directory is None:
        return False, "no staged directory to bind the receipt to"
    try:
        from conformance import subject_digest  # sibling module; bake/ is on sys.path as a script
    except ImportError:
        return False, "bake/conformance.py not importable; cannot recompute the subject"
    got = subject_digest(directory)["weights_sha256"]
    if got != subject["weights_sha256"]:
        return False, f"receipt names {subject['weights_sha256'][:16]}…, staged bytes are {got[:16]}…"
    return True, "bound to the staged bytes"
```

Then in each of the three rows, before computing `ok`:

```python
        bound, why = _subject_matches(staged_dir, receipt)
        ... ok = ( ... ) and bound
```

with `why` appended to the evidence string, and status `fail` (not `pending`) when the file
exists but is unbound. This makes `bake/test_universal_baker.py:798-829` fail until the fixture
either carries a real subject (it can compute one from the synthetic staged dir) or is marked as
a parser fixture. That is the correct outcome: the test currently proves a publish can be bought
with six literals.

Cost: `subject_digest` hashes every weight file (~1.6 GB for the 0.8B reference host) once per
`run_gate`. Acceptable at publish time; cache it keyed by directory mtime if it shows up in
profiles.

Alternative, stronger, and more work: have `run_gate` *invoke* `bake/conformance.py <kind>` as a
subprocess on the staged dir and read only the receipt that process wrote, treating the runner's
exit code as the row status. That removes the file-trust question entirely. It also makes rows
4–6 impossible to run on a host without torch, which is correct but slower to develop against.

---

## 5. What does not exist yet, in one list

| Piece | Where it would live | State |
|---|---|---|
| Leanify token spec (call syntax, export bytes, verdict lines) | `leanify/textspec.py` (new) | absent |
| `leanify.json` writer with `chip_token_offset` | `leanify/chip/shard.py` / `leanify_bake.py` | absent; only reader is `rails/runtime.py:76-83` |
| Token → verdict-line decoder | `leanify/chip/exec_chip.py` | absent; parses stdout text only |
| Model-side full-vocab teacher forcing for Leanify | `bake/conformance.py` + chip harness | absent; `verify_hf_prefix` is greedy, N tokens |
| Pinned Lean export corpus + `lean`/`lean4lean` oracle for row 5 | `bake/` / `leanify/receipts/` | absent; `conform.py` is lk-vs-nanoda only |
| Tool-call premise plumbing (`justification`) | `rails/tools.py` | absent (§4.1) |
| Default-on trap enforcement | `Node.call` | absent; env-gated and unset today |
| Receipt subject binding | `bake/qwencoin_bake.py` | absent (§4.3) |
| Fixed QWork/1 conformance receipt | `bake/conformance.py` | absent; no gate row reads one yet |

Also noted, smaller:

- `leanify/rails/gates.py:528-537` probes `leanify.steps.run_step`, which does not exist
  (`leanify/steps.py` has `run_lk_mode`, `search_step`, `tactic_step`, `elab_step`,
  `select_axioms`, `env_check`). The non-`check` modes fall through to the native `lk --<mode>`
  path, so nothing is broken, but the pure-step hook is dead code.
- `_fragment_to_lkb` returns `ndjson_text=None` for a hex LKB fragment, so `t_leanify` attaches
  no canonical prints and a sentence premise can never be licensed from a hex fragment
  (`missing_canonical_print`, `channel.py:484`). The positive control must use NDJSON.
- Row 5's `checkers` test accepts either `lean4lean` or `nanoda` plus a `lean_githash` *string*;
  it never requires that `lean` was run. Even with a runner, the row's evidence bar is lower than
  `FLEET-REFOCUS.md:90` says it is.

---

## 6. What I did not do

- Did not modify `bake/qwencoin_bake.py` (it was being edited concurrently) — diff only.
- Did not apply the `rails/tools.py` patch — no way to run the node suite on this host.
- Did not write `LEANIFY-CONFORMANCE.json` or `NODE-CONFORMANCE.json` for any checkpoint, and
  did not mark any gate row green.
