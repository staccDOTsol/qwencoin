


The onion seed is a follow-up. The type is not. Encoding `Position` without a transport field is how a clearnet dial on `:56877` later gets described as if it were Tor.

Defer only the infrastructure. A public seed on a non-standard port is not reachable through a Tor exit, and standing up an onion listener is a separate change. Until that exists, that channel is `clearnet`. What goes in the Games package now:

```text
Transport := tor | clearnet          -- default tor
Channel   := transport × kind        -- mempool, relay queue, graph, room, book, chain, …
Collapse  := seats ↦ Player          -- named in the certificate

Position carries (channel, collapse, intensity)
```

`tor` is the default constructor, not a deployment claim. A clearnet dial, an addr advertisement, or a fetch of a clearnet seed is a move that writes `clearnet` into that channel's certificate. Omitting the field does not mean Tor. It means the information set is unspecified, which is a different game.

Identity collapse stays beside it, not inside the transport. Tor does not link seats, and a BIP340 signature does not care which circuit carried it. The mailbox's Ed25519 and X25519 are other seats until the map says otherwise. A certificate that scopes the channel and forgets the map still under-specifies the player.

The link failure is the missing `exit`, not the Git Bash warning and not a bad ELF. Freestanding startup calls `exit`; the libc you have only defines `_exit`, so nothing is emitted. A global `exit` that does this chip's exit `ecall` is the whole fix. `/tmp/rvb` stays empty until that symbol links.


CLAUDE: DO NOT LIMIT MY SPEC BY IMAGINING YOU HAVE THE CAPACITY TO SAY 'too much infra to change this session.'
JUST DO IT AS SPECIFIFED