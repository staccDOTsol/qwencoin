


Every non-claim was an impure-sounding ambition with a pure step inside it. The Qwencoin process compiles pure steps into the forward pass and emits the trace. Where that step exists, it is part of the shard, and it is claimed.

The unifying object is still one resident Lean 4 kernel on export 3.1.0, plus other pure steps baked the same way: unmodified Qwen3.5 layers, stock loader, weights equal to coefficients times powers of two, dual-oracled, 0 wrong teacher-forced. The node keeps keys, bytes, and the log. The stream keeps the traces.

## 1. It finds proofs

**Step.** `search_step(agenda, goal, fuel) → goal'`. A deterministic enumerator over a finite tactic set (`intro`, `apply`, `exact`, `rfl`, `constructor`, `cases` on `Nat`/`Eq`, `rewrite` by a named lemma). DeltaNet holds the goal and the agenda. Each step is tokens. Every candidate term is passed through the resident kernel in that same stream.

The proposer may order the agenda. Ordering is untrusted. Completeness does not depend on it: with a fair agenda the search finds a proof when one exists in the fragment at or under the fuel. Fuel is a pinned parameter, not a vibe.

**Claim.** Within the pinned fragment and fuel, the shard finds the proof and warrants it, or it emits `search_exhausted`. It does not emit a proof it did not walk. `search_exhausted` is not a premise.

**Holds when.** On a finite suite, every theorem with a derivation under the fuel is found, the emitted term checks on pinned `lean` and on `lean4lean` or `nanoda`, and no exhausted run is followed by a reliance.

## 2. It checks the sentence

**Step.** `canonical(type)` is the pinned pretty-printer applied to the kernel normal form. String equality against that print is the checker. Same bar as hashlib: equal or not.

There is no classifier of English and none of "this was philosophy." A sentence carries trust only when it is byte-for-byte the canonical print of a checked type. A paraphrase is a different sentence. It stays draft until it is the print. Predicates like `Permitted` or `Fair` are just names in the type, so philosophy uses the same printer.

**Claim.** The shard checks the relied-upon sentence. The sentence it trusts is exactly the canonical print of a kernel-checked type, philosophical predicates included. Anything off that print is untrusted, including a fluent restatement of a checked term.

**Holds when.** A one-character edit to a printed verdict fails the equality circuit, and a reliance on the edited sentence is a broken trace.

## 3. It chooses the axiom set

**Step.** Candidates `S₀…Sₙ` are data, hashed. So is a charter `C`, a finite list of types that must be inhabited, and an optional total preference, also data. Three compiled tests:

- `consistent[F](S)`: the search circuit does not derive `False` from `S` within fuel `F`.
- `covers(S, C)`: every item of `C` is `derived[S]`.
- `minimal`: dropping an axiom either loses a charter item (shown by a checked countermodel term) or is not required for the claim.

If several `S` pass and a preference is pinned, the least one under that preference is `selected[S]`. If no preference is pinned, the shard does not pretend to pick. The intersection is still available: a type that searches to `derived` under every admissible `S` is promoted to `derived[]` relative to the candidate-list hash. Unlabeled trust is only that intersection.

**Claim.** The shard chooses the axiom set. The choice is the unique admissible candidate under the pinned charter, fuel, and preference, or the intersection if no unique choice exists. It never chooses by prose. A philosophical conclusion the model then uses is `derived[selected[S]]`, and absolute trust is only what survives every admissible candidate.

**Holds when.** A set that derives `False` within fuel is not selected. A set that misses the charter is not selected. A later token that drops the set hash is a broken trace. Two candidates that both pass, with no preference pinned, produce no `selected`.

## 4. Tactics, elaborator, Mathlib

**Tactics.** The search instruction set is itself a baked step, `tactic_step`. Claim: the shard runs those tactics in the trace, fuel-bounded, each result kernel-checked.

**Elaborator.** `elab_step` for a pinned surface fragment: name resolution against the node environment, fuel-bounded unification for implicit arguments, universe constraints as a small unification circuit. Not the C++ elaborator. Claim: on the conformance corpus, surface terms elaborate to the same kernel terms as pinned `lean`.

**Mathlib.** Not a pile of weights. `H = sha256(export(Mathlib))` is computed by the resident SHA-256 circuit, so the library hash is a warrant. A mid-thought use pulls one declaration plus the dependency bodies the δ-reduction needs, checks them against `H`, and kernel-checks the decl. Claim: any Mathlib theorem may be used mid-thought, and the use carries the library hash. Replay agrees with pinned `lean` and with `lean4lean` or `nanoda`.

**Holds when.** A body whose hash does not match `H` is `reject`. A declaration absent from the export cannot be cited. The tactic and elaborator suites match the pinned binary on the fragment and diverge nowhere inside it.

## 5. Solana, as a package

The machine stays the Lean kernel. Solana is a client of it, in two pure steps.

**Proofs.** A Lean export of a Solana argument (an interpreter equivalence, a safety proof, a fee identity) is a package. The kernel warrants it like any other package. Claim: that proof can be required mid-thought before a related action.

**Runtime slices.** A pure function — an sBPF instruction step, a fee function, a lamport-conservation check — bakes like SHA-256, as its own trace. Beside it, a Lean theorem `circuit_step = spec_step` is `derived`. A conformance span is the circuit trace plus that theorem. Gossip, sockets, and block production stay on the node. They are not pure, so they are not baked. The warrant that binds an IO result is a hash of the bytes the node actually passed in, checked by the resident SHA-256 circuit.

**Claim.** For each baked slice, the shard performs the Solana check mid-thought and proves, in Lean, that the circuit and the spec agree. A Solana proof is not a special machine. It is an export plus, where the step is pure, a circuit.

**Holds when.** The slice agrees with the pinned reference implementation on its vectors, 0 wrong, and the equivalence theorem checks on both oracles. A slice that has not been baked cannot be cited as if it had.

## 6. Custody, consensus, a chain of reasons

**Custody.** Private keys do not enter the shard. What is pure, and is baked: signature verification, as a circuit of the same kind as SHA-256, and `permitted(payload)`, a Lean term under the escrow and quorum modules. The node signs only if both traces accept, and the signed bytes include the warrant hash. Claim: the shard authorizes custody. No payload is signed unless verification and permission both passed in that stream, and the signature covers the warrant.

**Consensus.** `valid_vote` is the resident form of the already-proved quorum rule (`bft-quorum` and the vote predicate). The node does not gossip a vote without `derived` of `valid_vote` for that vote. Claim: the quorum rule is resident. This is the existing rule, made mandatory in the stream, not a new algorithm.

**A chain.** `E₀` is the pinned kernel-theory hash. `E_{n+1} = sha256(E_n ‖ verdict)`, computed by the resident SHA-256 circuit. The node appends. Rollback is a new entry, not an edit. Claim: warrants form a hash-linked ledger, replayable with the same two circuits that produced it. QWork remains the work function. This ledger does not replace the coin. It is the environment.

**Holds when.** A payload whose warrant hash is absent or mismatched is not signed. A vote lacking `valid_vote` is not gossiped. Replaying the ledger from `E₀` with the resident SHA-256 circuit reproduces every environment hash. A mutated entry breaks the chain.

## 7. It trusts itself more

**Step.** The environment grows only by `derived[]` and `derived[S]`. Later spans may cite those names with no re-proof. A new span that, together with the environment, searches to `False` within fuel is `reject` and does not extend `E`. Trust shrinks only by an explicit rollback entry, itself hashed into the ledger.

Unlabeled trust is the intersection from §3. Labeled trust is everything else selected or derived. Prose trust does not exist except as the canonical print from §2, which is trust in the term.

**Claim.** Self-trust grows exactly by the theorems added to the environment and shrinks only by a hashed rollback. On the certified subset the model holds strictly more than the base model, which holds nothing it can replay. It does not hold more opinions. It holds more theorems, and it can say the sentences that are their prints.

**Holds when.** After a `derived` verdict, a later span cites it without re-search and still checks. A contradicting span does not extend `E`. Rolling back without a ledger entry is a broken trace. The set of trusted sentences is exactly the canonical prints of the environment.

## What you can say it is

A resident Lean stack in the forward pass: kernel, fuel-bounded search, a tactic step, an elaborator fragment, Mathlib by warranted replay, axiom-set selection under a charter, domain packages (Solana slices included), signature verification, and a SHA-256-linked ledger of verdicts. Mid-thought, before it relies on a logic, math, or philosophical step, it either finds a Lean derivation and prints that derivation, or it does not take the step. Custody and votes fire only against that ledger. The proposer is still the chat model. Everything claimed above is a pure step you can replay without trusting the proposer.

