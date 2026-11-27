# Local encrypted mailbox: DMs and rotating groups

**Verified local application transport, not deployed aichat.fyi messaging.** This is independent of the v8 legacy QWG export envelope, wallet signing key, and on-chain inscription flow. It does not claim Signal, MLS, sender anonymity, forward secrecy, or an audited production protocol.

## Run the end-to-end entry point

From `exchange-astra/`, with Python 3.12+ and `cryptography` installed:

    python3 -B -m unittest -v e2ee_relay.test_relay

The test client starts the actual HTTP process, sends/reads its own generated signed requests over loopback, decrypts on client endpoints, restarts the server against the same database, and tests exclusion. It makes no Internet contacts and never uses a wallet key. To start just the relay:

    python3 -B -m e2ee_relay --db /tmp/astra-mailbox.sqlite --audience "$(python3 -c 'import secrets;print(secrets.token_hex(16))')" --port 9847

Only `127.0.0.1` is supported. For persistent use, keep the same audience string with the DB and protect the filesystem. Relay process prints only its bound port; no message bodies in logs. It does persist immutable signed membership statements, envelope headers, wraps, ciphertext and delivery metadata. Restart preserves the store; no identity/encryption private keys are stored server-side. This local client generates in-memory-only identities; restarting a client without a future securely persisted original key means it cannot read the original mailbox.

## Verified client flow

1. Each participant creates an `Identity` and a `Client(identity, port, audience)`. Participants verify contact card fingerprints independently, then call `client.trust(other.contact)`. For this prototype every participant pre-pins the contact keys needed to traverse the room's history. **Do not bless unverified contacts just because a relay supplied them.**
2. Owner creates a random 16-byte hex room identifier, calls `owner.expect(room, owner_id, "group")` (for DMs, use `"dm"` and `peer=other_id`), then `owner.set_members(room, cards)`. The immutable owner is a member and room creator. Exchange `owner.invitation(room)` via the already trusted channel. Each recipient calls `expect(**invitation)` and, for DMs, also sets `peer=owner_id`. This pins the owner, kind and signed genesis commitment; a DM must contain exactly those two users and cannot change membership.
3. Recipients call `sync(room)` before `send(room, text)`; `sync` returns the sender, authenticated cleartext and local cursor only after verification and decryption. `send` only emits ciphertext+signature, and returns relay acknowledgment rather than delivery or read confirmation.
4. To change a group, the owner calls `set_members` with the complete next set. Remaining and joining clients verify the signed transition on `sync`. Stale epochs cannot publish. Current-member-only reads further restrict relay access; joined members do not receive older envelopes they were not wrapped into. Removed users cannot decrypt newly encrypted, honest-client messages. Access to plaintext or ciphertext they already had is not revocable.

## Wire contract and trust boundaries

- One bounded POST `/v1/mailbox` with JSON `{aud,actor,nonce,ts,op,body,sig}`. Every operation (including inbox and room listing) proves Ed25519 identity control over the exact canonical audience, nonce, signed time, operation, and body. Audience pins the local deployment; accepted nonces are replay-protected during the ±60-second request window, even if an authenticated operation fails. Canonical JSON rejects duplicate keys and unexpected fields.
- Membership statements bind room, immutable owner, roster of signed contact cards, monotonically increasing epoch and hash of the previous signed statement. Writes require current membership, current anchored epoch, and exact sorted wrap recipients; reads require current membership and a delivery entry set at send time.
- The sender draws a fresh ChaCha20-Poly1305 message key and X25519 ephemeral keypair. Each member receives an independent authenticated wrap derived by X25519/HKDF-SHA256, bound to the signed message header and exact member ID. Payload AEAD binds room, epoch, membership commitment, sender, random message ID, ephemeral key and nonce. Each persisted message has a separate Ed25519 sender signature that the receiving client verifies; the relay cannot substitute a key or forge authenticated text. This uses the pinned signed independent X25519 contact key, not a wallet key or server session key.
- A compatible client must retain verified contact/room pins and last verified heads. A malicious relay can drop, delay, observe or equivocate about availability, including withholding a later membership version from an otherwise stale client. Do not treat relay ACKs as distributed membership finality. Protecting against signed equivocation, relay-assisted rollback across client restarts, or removal events withheld before the client learns of them requires independently authenticated fresh room heads / consistency proofs, durable client pins, and an audited protocol. The local honest relay serializes and rejects stale membership, and clients never wrap to removed users once the legitimate removal epoch has been verified.
- The relay sees timing, sender, membership, size, delivery, and other routing metadata. A compromised recipient private key can decrypt that recipient's archived messages; a compromised signing key can impersonate the identity or alter any owned group. An authorized sender or recipient can disclose plaintext outside the protocol. Shape checks cannot prevent a malicious user from deliberately embedding recognizable text in an arbitrary ciphertext field. For honest clients encryption is enforced before any HTTP request.
- Prototype has bounded storage/submissions (128 rooms, 128 epochs per room, 16 members, 4,096 stored envelopes, 4 KiB UTF-8 input, nonce window/cap); no automatic deletion, user invite moderation, spam/abuse controls, identity or key recovery, browser UI, service-worker/CSP safety, push, public publishing, federation, audited load, or TLS. Do not expose the local server publicly.

Production path: choose an audited asynchronous protocol such as MLS for groups, client-held durable secure keystore, verified invites/key rotation, encrypted/signed metadata where compatible, and independent anti-rollback/fork protection. Integrate visible live conversation send/receive with that transport before relabeling the current export studio.

## Browser send and receive (local only)

Start the relay above, then open `http://127.0.0.1:9847/chat`. Use different browser profiles (or separate Playwright browser contexts) for Alice and Bob; tabs in one profile share the same identity. In each profile, copy the **public contact card**, compare it with the person in a trusted channel, and import it under **Trusted contacts**. Select the confirmed identities, create a chat, and give participants the **public room invitation**. After joining, use the ordinary composer; recipients poll and decrypt automatically. The owner can add or remove existing pinned contacts under **Group membership**. Active clients refuse unverified membership or stale send epochs. The relay does not create user accounts or seed a transcript.

The native WebCrypto smoke test verified Chromium 158.0.8127.0. Builds without native Ed25519, X25519, HKDF, and ChaCha20-Poly1305 with `raw-secret` import fail closed instead of switching crypto. There is no remote dependency or CDN. Exact selected static assets and the signed mailbox API are the only routes; literal loopback Host/Origin checks, no CORS, no cross-origin resource use, and CSP are applied. Run:

    ASTRA_CHROMIUM=/absolute/path/to/chromium PYTHONPATH=. python3 -B e2ee_relay/browser/check_ui.py

The browser generates **nonextractable** identity keys in the browser's built-in WebCrypto keystore and persists their structured-cloned handles and verified contacts/room history in that origin's IndexedDB. There is no export or recovery wizard. Clearing site data, rotating to a new port/profile, or losing the browser profile can make old messages irrecoverable. Do not use this for data you need to recover. Decrypted content is held in page memory and rendered in the DOM; never included in a relay request, at-rest relay data, or local application IndexedDB transcript. A local browser or extension with page privileges may read it.

Trust the code serving the client: a malicious server or injected same-origin JavaScript can replace the app and misuse even nonextractable key handles in the browser. This local proof uses reviewed static files, not an independently distributed or authenticated client. For production, separate the role of hosting reviewed app code from the untrusted ciphertext transport, plan durable key/recovery and membership consistency, provide controls against abuse, and independently audit before adopting real users. Multiple tabs for one identity are not coordinated; profile-isolated single active tab per identity is the validated path.

For the enrolled-only operator path, persistent-profile acceptance, and conservative code rollback, follow [Private staging](PRIVATE-STAGING.md). Do not use the open-enrollment developer command for a shared stage.
