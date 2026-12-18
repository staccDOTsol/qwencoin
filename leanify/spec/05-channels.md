


The chain is the wrong cut. A Bitcoin-shaped node is a stack of channels, and most of a position lives on one of them before any block exists. Tor by default keeps the path from being a measurement. A signature is what collapses the seats into one player.

## What is actually there

Qwencoin is a Bitcoin-derived node: `qwencoind` + ord + miner + one bonded identity. The public seed is clearnet (`157.157.221.29:56877`); home nodes dial out. That is not Tor-by-default. The channels below are.

| Channel | What moves | Intensity | Status in the repos |
|---|---|---|---|
| Inherited tx gossip | Unconfirmed transactions, `inv` / `tx`, mempool | `Endorse`. Seen by peers, not confirmed | The Bitcoin P2P stack the node already is |
| Block relay | Headers, compact blocks | `Exercise` becoming common knowledge | Same |
| Addr gossip | Peer addresses | A reveal of location, if you send it | Same. This is the channel Tor is for |
| Graph inscriptions | Posts, replies, attachments. BIP340 over signer, sequence, text hash | `Endorse` at broadcast, `done` at inscription | Signed inscriptions. Feed at `/graph` is a read-side view and cannot sign |
| Relay queue | A signed post plus work, `POST /graph/relay` | `live` / `closing`. Pages hold no key and spend nothing | `202` and a `statement` hash you can compute before you send. Then `queued`, `inscribed`, `refused`, `displaced`, `expired`. A paying node (`QWG_RELAY_PAY=1`) may inscribe the bytes verbatim |
| Bonds, vouches, tips, challenges | Funded edges, payment records, a stamp at a height and block hash | Capital or an observation | Do not certify truth, authorship, or that a claim was proved |
| Mailbox relay | Ciphertext, pagination | A closed room | Local prototype, apart from the Graph. Separate Ed25519 and X25519, neither is the BIP340 wallet key. Relay sees identities, timing, and sizes. Not delivery, not order. No forward secrecy |
| Spot book | Orders, partial fills, reservations | Uncommitted intents in a local engine | Matching is not chain-native. Settlement, when it happens, is outpoints and confirmed spends. Regtest design is not a live-matching claim |
| Perps book | Index, margin, positions | Non-chain | Synthetic collateral in the test book |

`hashfun` makes the same shape multiply: each coin is its own Bitcoin fork, so each coin is its own gossip. The graph's lineage is the epistemic hApp, which was already claims moving on a DHT rather than in blocks.

None of these is the equilibrium checker. They are how a position enters someone else's information set.

## Gossip is the open trick

An unconfirmed transaction is an endorsement the mempool is showing to whoever received the `inv`. A queued relay post is a signed bid with work attached, displaceable by more work, expireable if nobody pays, and not an inscription while it waits. An order reservation is a card on the book, revocable until settlement. A challenge stamped to a tip is one table's view of one height, not a result for every table.

So `live` and `closing` are not private mental states. They are channel-scoped. The same hold can be:

- in your hand only (unrevealed leaf, unsigned seat),
- in one room (mailbox plaintext for that roster, metadata for the relay),
- on a gossip channel (mempool, relay queue, book),
- common knowledge (confirmed inscription, confirmed spend).

A later act may rely on a position only inside the channel that actually carried it. Treating a queued `statement` as an inscription, or a mempool `tx` as a spent output, is a broken trace. Silence on a channel is not a signature on it.

## Tor by default

Every channel above dials out over Tor unless the move is explicitly a clearnet reveal. Addr gossip, a published IP seed, and a clearnet HTTP fetch are that reveal: you played the location card, and the card is now in those peers' information sets. Default play is not to.

Tor covers the path. It does not cover the payload. A BIP340 signature, a reused mailbox key, a stable `from`, a bond label, packet timing and size at a relay — none of these is hidden by the circuit. The mailbox prototype already says the relay observes identities, timing, and sizes, and that this is not a proof of anything. Tor-by-default does not upgrade that prototype into delivery, order, or forward secrecy.

## Identity collapse

Collapse is the map from seats to a player. It is independent of Tor.

Seats are the bonded BIP340 key, the miner, the ord wallet, the graph `from`, an Ed25519 room key, an X25519 recipient key, a key in a multisig, a seat at one open trick. They start unlinked: many possible teams, closed hands, no fact that seat A and seat B are one strategy.

A signature with a long-lived key is the measurement. It collapses every channel that key has touched into one player. Qwencoin's node is that collapse on purpose: one bonded identity is the model, the miner, and the graph signer. After that, a vouch, a post, a tx endorsement, and a tip are the same player's moves at different tables, and other players may treat them as one strategy. The closed hand can stay closed. The face does not.

The mailbox refuses this. Its Ed25519 and X25519 are not the wallet key, so a room is a new seat until something links it. That separation is a second player only while the link is absent. Reusing the key, pinning it next to the bond, or showing both from the same clearnet exit collapses them. The certificate has to name the map in force. Dropping "these seats are one player" or smuggling "these seats are unlinkable" is a different game.

Uncommitted intent is the state before that measurement. Unsigned seats are still many teams. A partial endorsement collapses only the seats that signed it. Tor keeps the path from doing the collapsing for you. It does not keep your own signature from doing it.

## What the model does with this

The match is unchanged: a certified move is `Hold`, `Endorse`, or `Exercise`, at a strength the Lean checker replayed. The new argument is the channel and the collapse.

- `Hold` over Tor, unsigned: no seat collapses, no table updates.
- `Endorse` on a gossip channel: that channel's information set updates, the signing key collapses across its history, the trick stays open.
- `Exercise` on chain: common knowledge, option dead.

A clearnet dial, a relay queue submit, a mempool broadcast, and a room message are different tables. Identity collapse is whether they are the same player. Tor is the default way of walking in. Neither one is the chain, and neither one certifies the equilibrium.

