# Private E2EE release baseline and disqualifiers

## What is reproducible now

- **Encrypted delivery prototype:** real interactive compose/send and auto-poll/decrypt between isolated Chromium profiles; signed group roster add/remove, rejected stale writes, default-deny private enrollment, restart continuity, and Python interop. No external connections, funds, blockchain inscriptions, or server-readable transcripts.
- **Bounded load check:** 32 separate 4,096-byte messages delivered with two inbox page sizes, exact sequence and text after process restart, no plaintext present in live SQLite or the checked offline snapshot. This is a constrained functional load receipt, not a capacity, latency, or DDoS benchmark.
- **Rollback:** alternate compatible static build was served, the old release detected exact hash mismatch, then original build resumed against the same current relay data; three distinct persistent browser profiles kept identities and verified membership heads. No rollback of authorization, messages, or snapshots. Incompatible future state migration is intentionally outside this route.
- **v8 interoperability:** the pinned Messages renderer optionally exposes a simple local navigation link in its E2EE tab. Without explicit opt-in the link is absent; the original legacy workflow remains. Link goes to a distinct loopback port with no query/token, cookie, referrer, old keys, or POST forwarding. No iframe, identity/account merger, migrated legacy ciphertext, inscription, or production changes. The wrapper serves only the actual Messages read route with an empty isolated graph fixture. It does not run the BTC/node/indexer or attach to the live graph.

The controlled test baseline used Python 3.12, cryptography 50.0.0, Playwright 1.62.0, and Chromium 158.0.8127.0. Current dependency attestations or install artifacts are separate from source hashes. Browser variants and actual target platform build remain to be proven. The exact v8 anchor is Git commit `33f3f426b4424e0b308ac7f605c5c143f91e4487`, Git blob `63bbabdc866ba0f75250de93dd3cd9701f49867b`.

## Pin and inspect independently

A release operator creates a deterministic inventory of selected source, tests, and docs with `python3 -B -m e2ee_relay.release make /new/path/manifest.json`. The tool refuses overwrite. Send only the resulting SHA-256 fingerprint through a separately trusted path. From a **known-good verification copy**, without running candidate code:

```sh
python3 -B -m e2ee_relay.release --root /unpacked/candidate/e2ee_relay verify /unpacked/candidate/e2ee_relay/release-manifest.json --sha256 '<independently authenticated 64-hex fingerprint>'
```

Do not use a fingerprint you only obtained from the same untrusted archive. The fingerprint is a pin, not an independent signer identity, supply-chain audit, or PGP signature. The verifier covers the explicit inventory, not files outside it, the interpreter/dependencies, or an untrusted wrapper's shell environment. Check artifact/archive contents against a separately distributed manifest before running. The stage `status` verifies the exact frozen browser files served against the selected local release, the configured audience, state integrity, and private mode. That local lookup is not a remote binary attestation and cannot make a malicious app origin safe.

## Exercise v8 handoff locally

Use a clean disposable v8 checkout at the pinned revision (not a running server's source). Keep the private stage service running from its own release and terminal. In another terminal:

```sh
python3 -B -m e2ee_relay.v8_preview --v8 /path/to/pristine/v8 --stage-state "$STATE" --port 9848
```

Open the printed `127.0.0.1` Messages URL. With no `--stage-state`, start/see the original page without the private chat link. This helper refuses dirty v8 source and refuses a stage whose readiness/hash check fails. It will not forward or serve mutations. Check the standard stage status from that release first, then confirm the link opens another local origin and ordinary signed private chat works there. Safe fallback: stop this preview only, use the standalone local stage URL, and leave production/legacy routes unchanged.

Additional end-to-end receipts (from `exchange-astra/`):

```sh
ASTRA_CHROMIUM=/absolute/path/to/chromium ASTRA_V8_SOURCE=/path/to/v8 PYTHONPATH=. python3 -B e2ee_relay/browser/check_v8.py
PYTHONPATH=. python3 -B e2ee_relay/browser/check_load.py
```

The first test clones pinned Git source into an isolated disposable checkout and exercises browser send/receive to the enrolled relay; it does not change the supplied checkout. For other acceptance runs use [Private staging](PRIVATE-STAGING.md). Temporary fixture keys and messages are synthetic, never meaningful personal data.

## Gate before an invite-only deployment

1. **Authorization and threat model:** explicit deployment owner, separate verified hostname/origin and restricted ingress/egress; denial default. Authenticate *operators* as well as participant key control, with independently verified directory enrollment/revocation, expiry, audit policies, consent, and no implicit linkage to wallet/auth identities. Exercise real scoped authorization, cross-origin abuse/rollback, operator credential loss, TLS/proxy handling, and network/service outages. The current local Host/Origin gate is deliberately not an Internet reverse proxy.
2. **Crypto and recovery:** independent review of the protocol/implementation/fixture coverage. Select an audited ratcheting DM and modern group protocol (e.g. MLS) if requiring forward secrecy, post-compromise security, durable verified membership state and equivocation protection. Approve explicit backup/recovery/device transfer and revocation model. Do not claim those guarantees now.
3. **Reviewed browser delivery:** pin the reviewed build out of band, separate client's code distribution from the relay, verify hardened CSP/no unexpected scripts, restrict third-party extensions where feasible, rehearse deployment and compatible rollback, and test the target browser versions plus accessibility/polling/network reliability. A hostile origin can misuse WebCrypto keys.
4. **Operational privacy:** provision isolated secrets and restricted service role; set retention, deletion/export, limits, opt-out, abuse reporting, quota, security monitoring redacted of content, spam/DoS/malicious roster controls, backup and incident/runbooks. Verify storage, application logs, access logs, telemetry, crash dumps, CDN caches, and support exports never gain plaintext. No searchable plaintext logs.
5. **Evidence / decision:** approved scope and test accounts, transport success/recoverability, working revocation and recovery, proof that no production legacy secrets migrate, independently accepted audit findings/mitigations, and documented go/no-go. Until then keep loopback-only and treat contact details/ciphertext as private metadata, not anonymized test data.

Do not imply parity with Signal or secrecy from compromised browsers, endpoints, old group participants, or a malicious app distribution channel. No production deployment was performed.
