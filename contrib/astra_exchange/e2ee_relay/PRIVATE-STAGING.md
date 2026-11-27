# Private E2EE staging runbook

This is **loopback-only** staging. It does not expose an endpoint on aichat.fyi, start an Internet tunnel, change DNS, or configure existing application auth. Run as an unprivileged user on a dedicated, trusted staging computer. Keep this shell checked out at the release selected for staging. Use Python 3.12+, `cryptography`, and a browser verified to support the native WebCrypto primitives (Chromium 158 was checked).

## Initialize, start, and verify

Run these from the release's `exchange-astra/`:

```sh
STATE="$HOME/.astra-e2ee-stage"
python3 -B -m e2ee_relay.stage --state "$STATE" init --port 9847
python3 -B -m e2ee_relay.stage --state "$STATE" serve
```

Initialize once only. The dedicated directory must be private (0700), owned by the operator, and not a symlink. Do not expose port 9847 publicly and do not put the staging directory in a shared checkout. The process prints its exact loopback URL. Use an extra terminal for:

```sh
python3 -B -m e2ee_relay.stage --state "$STATE" status
```

Expected: `"mode":"private-stage","status":"ready"`. The local operator verifies the same relay audience, a valid SQLite store, readable private contact policy, and full hashes of the files actually served against that release's local static files. This is a readiness check, not proof of a particular user permission. No client identities, titles, or content are exposed by health.

The server is exclusively locked and runs in the foreground. Use Ctrl-C in **that** terminal or stop it through its own private supervisor; it closes its SQLite handle and releases exactly its lock. The staging CLI must decline a second process on the same directory. There is no broad kill command, PID guessing, public health check, or background restart.

## Enroll and revoke

1. Open the displayed `http://127.0.0.1:9847/chat` in each tester's **separate browser profile**. Copy the public contact card and confirm it via an independently authenticated channel. Each participant has to verify the contacts in the room too; operator approval is not automatic browser trust.
2. Save the verified public card as a JSON file (no private key). The operator enrolls it explicitly:

   ```sh
   python3 -B -m e2ee_relay.stage --state "$STATE" enroll ./verified-contact.json
   ```

3. Enrolled testers import the trusted cards and create a chat or receive a pinned invitation. Send a synthetic test message, check that the recipient sees the text, then perform one reverse send. Verify same-profile browser restart. For group tests, exercise a signed roster change and confirm the removed profile cannot read or send.
4. To immediately revoke a tester across the staging relay, use their exact verified 64-character lowercase Ed25519 public identity ID:

   ```sh
   python3 -B -m e2ee_relay.stage --state "$STATE" revoke "<verified-identity-id>"
   ```

   The operator cannot forge someone else's signed group roster. Global revocation blocks that identity's inbox and writes and blocks all affected rosters from accepting new sends until the group owner publishes a signed new membership epoch. Browser and Python clients both perform an authenticated `send_ready` check before encrypting, so a known revoked roster produces **no message ciphertext request**. The server checks again transactionally at send. A revoked owner or an immutable two-person DM must use a new room, not a recovered or impersonated owner. Users retain any previously delivered plaintext/ciphertext, and authorization changes are not instantaneous if an operation was already in flight.

Local auth is an operator allowlist plus per-request Ed25519 identity control. The allowlist pins each registered Ed25519 key to an independently verified X25519 contact key; no reusable bearer secret, wallet key, or public registration. Room ACLs are a separate signed membership chain. Enrollment can be updated while running (atomic file replacement and validation on the next authenticated operation). Never override these guards to make a demo pass.

## Offline snapshot and safe code rollback

Compatibility for rollback is **wire, identity ACL, and current SQLite schema**, not just visual similarity. Make an offline verified ciphertext snapshot before any candidate update:

```sh
# Stop stage with Ctrl-C on its own terminal first.
python3 -B -m e2ee_relay.stage --state "$STATE" backup "before-candidate"
```

The command refuses a running instance or reused snapshot name. The private directory `$STATE/snapshots/before-candidate` contains a SQLite online-format backup taken while offline, policy, audience/port configuration, and SHA-256 receipt. It contains metadata and ciphertext, not browser master keys. Keep it private. No snapshot restore to serving directory is supported.

For candidate start/reversal:

1. Record the pinned, verified release/checksum for both versions. Only use a version with private-stage, the same wire operations, and no destructive or backward-incompatible state migration. If compatibility isn't established, keep the last release running and rehearse on a **fresh isolated stage**, not the current stage.
2. Stop the current process; from the candidate's release directory run the same `serve` using the exact same state path and port. Run `status` from that candidate's release directory and execute a harmless staged end-to-end test using authorized test identities.
3. If it fails, stop that candidate. From the pinned known-good compatible release directory run the same `serve` with the **current** state, then `status` and the authenticated test again. Leave the current verified room heads, revocations, audience, and port intact. Do not start two versions together.
4. If the database or roster is corrupted, incompatible, lost, or may be stale, keep the relay offline. Start a **fresh stage with a new audience and independently verified invitations** after operator review. Do not replace current state with an old snapshot: it could roll back revocations or group epochs and reopen delivery to removed people.

## Evidence and limits

From the release's `exchange-astra/`:

```sh
python3 -B -m unittest -v e2ee_relay.test_relay
ASTRA_CHROMIUM=/absolute/path/to/chromium PYTHONPATH=. python3 -B e2ee_relay/browser/check_ui.py
ASTRA_CHROMIUM=/absolute/path/to/chromium PYTHONPATH=. python3 -B e2ee_relay/browser/check_stage.py
```

The staging test uses throwaway local files and three separate persistent Chromium profiles. It exercises operator enrollment/revocation, exclusive server startup, stopped-only snapshot, on-disk digest checks, profile and server restart, signed group epoch change, fresh delivery afterward, and refusal to send if the current roster contains a revoked participant. The app/relay do not put plaintext into the HTTP request or persistence. No test authorizes Internet deployment or production clients. The fixture started an alternate compatible static build, verified that its hashes were rejected by the original release's health checker, then resumed the original release on the current dataset and decrypted across restart. Compatibility with an older production datastore or future schema migration is **not verified**.

Browser identities are nonextractable WebCrypto handles in origin-scoped IndexedDB, not a hardware wallet or independently recoverable keystore. Do not reset/reinstall browser data as a rollback step. Trust the client code origin: modified same-origin scripts could misuse key handles and read plaintext. The relay still knows routing, identities, sizes and timing; this is not an audited Signal/MLS protocol, a forward-secrecy guarantee, a malicious-relay membership-freshness oracle, or an abuse-moderated service. Before production: separate and authenticate client code distribution, select and audit an established asynchronous protocol (including recovery, group consistency and abuse controls), design explicit deployment auth, and verify real browser support. Do not attach to the production website without separate authority.
