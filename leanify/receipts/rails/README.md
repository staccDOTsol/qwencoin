# Leanify/1 Node Rails Receipts

Machine-verifiable JSON receipts for Workstream 6.6 (Node Rails: Claim Channel, Hash-Linked Verdict Ledger, Custody/Vote/Position Gates, Samples Dataset) and §6.8 CI/Publish updates.

## Receipts

- `rails-verification.json`: Summary of `tests/test_leanify_rails.py`, `python3 -m compileall`, peer integrations (`leanify.canonical`, `leanify.steps`, `leanify.custody`, `leanify.games`, `leanify.chip.exec_chip`), and hygiene check.
- `ledger-replay.json`: Concrete hash-linked verdict ledger (`E_0` through `derived[]`, `derived[S]`, rejected contradiction, and hashed `rollback`) replayed via resident SHA-256 (`hashformer.executor.sha256`), cross-checked bit-exact against `hashlib.sha256`, plus tamper-detection proof.
- `samples-summary.json`: Summary and resident SHA-256 digest of `leanify/samples/samples.jsonl` covering all 8 required categories.

## Claims

1. Only kernel verdict tokens (`derived[]`, `derived[S]`) enter the trusted claim channel; prose, `admitted[S]`, `reject(rule, idx)`, `search_exhausted`, and `selected[S]` are dropped from trust.
2. Sentence trust requires byte-equality against `canonical(type)` (a 1-character edit fails); dropping any axiom from `S` is caught as a broken trace.
3. Ledger hashes `E_0` and `E_{n+1} = sha256(E_n || verdict)` are computed strictly by the resident SHA-256 circuit (`hashformer.executor.sha256`, zero `hashlib`), and `replay_ledger` detects any mutated entry.
4. Custody signing requires BIP340 trace + `permitted(payload)` trace + warrant hash inside signed bytes; vote gossip requires `derived` `valid_vote`; position certificates require `(channel, collapse, intensity)` with `unspecified != tor` and clearnet seed `157.157.221.29:56877` written as `clearnet`.
5. `tools/publish.py` and `.github/workflows/publish.yml` include `leanify`, `bake`, and `vendor/qwenputer`, and `python -m compileall` passes on every CODE directory.

## Reproduce

```bash
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  python3 -m leanify.samples.generate --out leanify/samples/samples.jsonl
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  python3 -m unittest -v tests/test_leanify_rails.py
python3 -m compileall -q tools graph rails hashformer leanify bake vendor/qwenputer tests sdk
```

## Non-claims

- Rails do not prove theorems or verify English prose; they enforce kernel-verdict gating and hash-linked replay.
- `admitted[S]` is recorded as debt and never promoted to self-trust.
- Tor onion seed listener infrastructure is deferred; until stood up, `157.157.221.29:56877` is `clearnet`.
