# Leanify/1 Node Rails (`leanify/rails/`)

Node-side enforcement for Leanify/1 (`leanify/HANDOFF.md` §6.6, `spec/00` through `07`):

- **`spec.py`:** Canonical `LEANIFY_TOOL` OpenAI schema (shared with `rails/tools.py` and `bake/`), `LEANIFY_CLAIM_CHANNEL_PREFACE`, `LEANIFY_NON_CLAIMS`, and pinned constants (`LEAN_GITHASH`, `PUBLIC_CLEARNET_SEED`, `CLEARNET_SEED_ADDR`, `KNOWN_CLEARNET_SEEDS`).
- **`channel.py`:** Single claim channel (`ClaimChannel`), verdict parser (`derived[]`, `derived[S]`, `admitted[S]`, `reject(rule, idx)`, `selected[S]`, `search_exhausted`), byte-equality canonical sentence checker, strictly segregated non-trust provenance buckets (`official_records`, `mechanical_findings`, `dual_readings`), hand-replayable `TraceViolation.audit_receipt`, and `validate_trace`.
- **`ledger.py`:** Append-only hash-linked verdict ledger (`VerdictLedger`) and replay verifier (`replay_ledger`) computed strictly with the resident SHA-256 circuit (`hashformer.executor.sha256`, zero `hashlib`). Environment grows only by `derived[]`/`derived[S]` after running `env_check`, supports pre-enactment `lint_extension` / `lint_rollback` impact checks, and shrinks only by appending a new hashed `rollback` entry.
- **`gates.py`:** Runtime gates for custody (`BIP340` + `permitted(payload)` + warrant hash in signed bytes), consensus votes (`derived` `valid_vote`), and game-theoretic positions (`(channel, collapse, intensity)`, `unspecified != tor`, clearnet seeds `157.157.221.30:21561` / `157.157.221.29:56877` -> `clearnet`, `queued != inscribed`, `mempool != spent`), attaching a structured `audit_receipt` on every refusal, plus the kernel/chip executor bridge for `Node.t_leanify`.

## Reproduce

```bash
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  python3 -m unittest -v tests/test_leanify_rails.py
python3 -m compileall -q tools graph rails hashformer leanify bake vendor/qwenputer tests sdk
```

## Non-claims

- Rails enforce trace and gate invariants; they do not turn prose into proofs or certify axioms admitted in `admitted[S]`.
- The kernel circuit does not hold private keys or sign transactions; custody signing happens only on the node after both verification and permission traces accept and the warrant hash is bound into the signed bytes.
- Standing up a Tor `.onion` seed listener is deferred infrastructure; until it exists, any dial to `157.157.221.29:56877` writes `clearnet`.
