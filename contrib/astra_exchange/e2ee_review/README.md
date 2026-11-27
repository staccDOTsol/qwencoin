# v8 encrypted messaging audit and scoped compatibility hardening

**Result:** aichat.fyi v8 has browser-local encryption envelopes, not built-in end-to-end private DM/group delivery. The root audit does not mark messaging ready for production. The optional patch hardens the existing offline envelope workflow; it neither changes Bitcoin transport nor introduces send, inbox, ratchet, or membership epochs.

## Observed on the published route

A read-only HTTPS `GET /graph/messages?type=e2ee` returned 200 with a Content Security Policy and a key field, Encrypt & Sign, Copy Ciphertext, Copy Signed qwg JSON, and manual Decrypt. No live key generation, POST, message, or wallet interaction was performed. The local code under review was the pinned Hugging Face v8 commit `33f3f426b4424e0b308ac7f605c5c143f91e4487` (`tools/web.py` blob `63bbabdc866ba0f75250de93dd3cd9701f49867b`).

## What actually works

- Browser creates secp256k1 ECDH / ChaCha20-Poly1305 DMs. For groups it creates a fresh content key for every message and wraps that key separately for each hand-picked recipient, including the originating device. Passing bytes between isolated test clients does not require the server to read message bodies.
- The browser exports a BIP340 signed qwg post. The index cryptographically checks the outer post and can render message ciphertext from the index without body keys. Normal valid DM and group messages open for intended recipients only in fresh browser contexts. Switching a recipient set changes who can open *future envelopes explicitly made with that set*. A removed reader keeps old data; there is no server-enforced state machine nor admin/member commit.
- The native Python supplied RFC 8439 and ECDH self-test passes. The local fixture uses original v8 protocol parser, graph index and HTTP handler, with synthetic ord metadata/payloads supplied by the test. It did not inscribe or fund anything, and cannot attest to live message delivery or general server-side security.

## What the patch does

- A decrypted message is treated as authenticated only after validating the complete original BIP340 outer post in Chromium and binding its exact author key to the matching encrypted-envelope sender. Supports current signed exports and existing signed reply/attachment domains. Python serializes the original sequence as decimal before JSON reaches JavaScript to avoid silently rounding valid 64-bit signatures.
- Manual open now requires signed qwg JSON; bare or unsigned data are never rendered as a verified message. The indexed-bubble UI likewise requires a signed wrapper before unlock. Old persisted snapshots without that wrapper stay locked until a normal index rebuild extracts original signed fields.
- The encrypted tab can actually open its own indexed thread result. Valid developer fixtures re-render on reload with the browser-local key in the same tab. The raw-key input is visually masked; this is not a key vault.
- Label the compatibility UI as a **legacy envelope export**, manually delivered, with recipients chosen per message. Avoid the old claim that BIP340 verification is Bitcoin consensus; this is verified by the application index and by the browser for the protected view.

To stage the exact-anchor patch without touching the baseline or production:

```sh
python -B e2ee_review/patch_auth.py .inputs/v8-clean/tools/web.py /tmp/web-e2ee-reviewed.py
ASTRA_CHROMIUM=/path/to/chromium python -B e2ee_review/test_browser_auth.py --baseline
ASTRA_CHROMIUM=/path/to/chromium python -B e2ee_review/test_browser_auth.py
```

Run from the work folder containing `.inputs/v8-clean`. The patch also applies to the separate v8 copy containing the exchange UI patch. For a pristine Git checkout, `e2ee-auth-v8.patch` is the equivalent unified diff. The check validates four independently isolated Chromium contexts, valid signed DM and group paths, future manual recipient changes and former-recipient exclusion, same-tab key reuse on reload, a real `qwg/post2` indexed reply with attached inscription reference and 64-bit sequence, and outsider locked view. No browser script errors, no browser POSTs, no real key or plaintext in fixture URLs or indexed feed. See the JSON receipts.

## What production true E2EE needs beyond this patch

1. Private delivery: add a ciphertext-only mailbox or relay with validated opaque frames, per-device lookup and cursors, acknowledgement, retry, explicit rate/size policies, retention and no content diagnostic logs. Keep chain inscription optional and different from a private chat send. Public inscriptions expose sender keys, recipient list, group room, timings, lengths and permanently retrievable ciphertext; these are not hidden by an encrypted body.
2. Identity and keys: separate messaging device identity keys from signing OTC/pool actions. Use an independently verifiable, pinned device directory, fingerprint/QR verification and key-change warnings. Same-origin scripts can read sessionStorage and a server-supplied browser app is a trusted code delivery boundary; use strict curated dependencies, CSP and stronger key protection, plus an independently distributed/verified endpoint for a threat model that treats hosting as malicious. Tab isolation and current sessionStorage persistence are not durable, recoverable multi-device keys.
3. Group lifecycle: use audited protocol/library rather than turning hand-edited recipients into persistent group moderation. Require signed membership changes with monotonic epochs and roles, on-device key schedule, old/new users and devices isolated by epoch, stale-message and replay rules, and verification that a relay cannot add a member. Evaluate MLS (RFC 9420) for group key agreement and a reviewed ratcheting DM protocol or two-member groups. Baseline static ECDH does not provide forward secrecy or post-compromise recovery. No attempt to retrofit an unreviewed ratchet here.
4. Release gates: independently check Alice/Bob/third-device send, receive, restart/rejoin, offline queue, DNS and relay outage, admin remove/re-add and old/new epoch isolation, multiple devices per user and revocation, key-change recovery, no private material in storage or telemetry, browser app integrity and multi-client deployment under the real CSP. Do not enable production or claim group management until these pass.
