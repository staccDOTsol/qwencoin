# Astra loopback regtest gateway

Real local HTTP/WebSocket requests into the SQLite matching engine. No wallets, public-chain URLs, exchange credentials, live orders or automatic deposits. Startup without explicit initialization returns genuinely empty market and projection lists. The server always binds 127.0.0.1. This is an integration vehicle, **not a hardened mainnet exchange or tested HFT SLA**.

## Reproduce

From the project directory (the parent of `api` and `clob`), using Python 3.10+ and `aiohttp==3.14.5` for transport; the backend integration `api.gateway` is standard library only. These commands create throwaway simulated state:
```sh
D="$(mktemp -d)"
python -m api keygen "$D/maker.key" test-maker
python -m api keygen "$D/taker.key" test-taker
python -m api init-regtest --db "$D/spot.sqlite"
python -m api serve --db "$D/spot.sqlite" --auth-db "$D/auth.sqlite" --key "$D/maker.key" --key "$D/taker.key" --port 8765
```
In a second shell set `D` to the same temporary directory, then:
```sh
python -m api maker --port 8765 --key "$D/maker.key" --symbol TEST/BTC --bid 98 --ask 101 --qty 10 --ttl-ms 30000
curl -s 'http://127.0.0.1:8765/api/v1/book?symbol=TEST%2FBTC'
```
Quoted numbers are integer quote atoms per base lot. A one-shot maker leaves both quotes resting until the server timer expires or they trade. With `--seconds N` the maker renews the timer while up, then cancels its orders. Use a dedicated principal: the dead-man switch cancels **all** spot quotes for that account. A one-shot check is not an adaptive market-maker strategy.

```sh
python -m unittest -v api.test_gateway api.test_transport api.test_risk_transport
python -m api.benchmark --n 80 --lanes 4
```
The network test starts the real CLI in a subprocess and uses the headless maker, real TCP localhost HTTP and WebSockets, not mocked RPC. It observes a 3-lot fill at the resting ask, a 7-lot remainder, account pending vs. available, per-principal streams, restart idempotency and dead-man expiry. Core engine tests cover additional order types and ledger invariants. The benchmark measures order submission through JSON receipt, not chain settlement; `benchmark-local.json` is a single run, not a predictor.

## API

Base `/api/v1`. No CORS. Same-origin or no Origin only; DNS hostnames other than localhost are rejected.

| Route | Auth | Shape |
|---|---|---|
| GET /health | public | status, mode: regtest, live: false |
| GET /instruments | public | instruments[], seq, cursor |
| GET /book?symbol=TEST%2FBTC | public | symbol, bids/asks: [[integer price, quantity],…], seq, cursor |
| GET /events?after=N&limit=100 | public | public page: instrument, trade, level deltas only |
| GET /account | read | account, balances by asset/available/reserved/pending, orders, trades, seq, cursor |
| GET /private/events?after=N&limit=100 | read | private page for authenticated account only |
| GET /ws/public?after=N or /ws/private?after=N | public/read | same page schema over WebSocket; channel bound at upgrade; private subscription determined by signer |
| GET /assets, /references, /contracts | public | {items:[],configured:false} until integrated with a trusted public-only projection |
| POST /command | trade | Matching command; confirmed command seq, visible events and operation-specific result. No HTTP credit, settle, tick, price override, fund transfer or mint. |

REST events page: `{events,from_cursor,next_cursor,head_cursor,more}`. The same envelope is sent over WebSocket with `type:"events"` and `channel`. Sequence cursor is continuous **per stream**, public or private. Command `seq` is global and may have gaps in a filtered stream. L2 `level` events set aggregate qty for side/price; zero removes a level. Drop duplicate cursors; on any gap disconnect and replay from last applied cursor or get a fresh consistent snapshot. Initial WS frame contains available page, even if empty. Subsequent frames carry new rows; independent public/private snapshot cursors must not be interchanged. No retention in this prototype. Private identifiers/balances never appear in public data. Signed client sees its own and public events in its REST receipt; authenticated engine rejections return synchronous errors and also a private, independently sequenced rejects stream at GET /private/rejects or WebSocket /ws/private/rejects. Identical semantic rejections for one request ID are deduplicated. Malformed or unauthenticated traffic does not create account events.

Place example (`Content-Type: application/json`):
```json
{"op":"place","id":"request-0002","symbol":"TEST/BTC","client_order_id":"bid-0002","side":"buy","price":98,"qty":10,"tif":"GTC","post_only":true}
```
Valid trader commands: place (buy/sell, GTC/IOC/FOK, post-only for GTC); amend (price or remaining qty); cancel; batch_cancel (client_order_ids); cancel_all (optional symbol); deadman (`deadline_ms` absolute Unix ms, 1–120,000 ms in future, zero to disable). The adapter injects authenticated account and rejects any mismatched account. A maker may renew/disarm with a new request ID. Due deadlines expire before processing writes, after restart and on the server's idle 100 ms scheduler. Replay an accepted command by re-signing the exact same body with a fresh nonce. Client request IDs are idempotent in their engine scope. Stop the default API process via Ctrl-C. To restore, keep both the engine and auth SQLite files (use SQLite backup API for an online consistent copy), restart with the same keyfile(s). Do not reset the nonce store while reusing credentials; rotate keys if it is lost.

### Signing

All trading and private reads/subscriptions use an HMAC-SHA256 signature over the UTF-8/ASCII bytes of newline-separated:
```
ASTRA-REGTEST/1
<key ID>
<uppercase method>
<exact raw URL path and query, excluding scheme and authority>
<Unix time in ms, decimal>
<positive strictly increasing per-key nonce, decimal>
<lowercase hex SHA256 of exact HTTP body; empty bytes for GET>
```
Send X-Astra-Key, X-Astra-Time, X-Astra-Nonce, X-Astra-Signature (lowercase hex). The signer `api.gateway.signature_headers` implements this contract. Keys are per-instance; never reuse a credential across servers or give its file to a web page. Provide one private mode-0600 key file per signer; the CLI refuses absent/reused destination keys on generation and world-readable files on reading. For independent parallel request streams use separate keys; reordering strictly monotonic nonces on one key rejects the lower one. Timeliness window ±30 seconds, 300 signed requests/minute/key, 64 KiB body, pages 1–500, up to 30 local WebSockets. No persistent multi-node quota, network admission limits or public exchange uptime guarantees. HTTP statuses 400 malformed, 401 auth, 403 wrong account/scope/operation, 404 unknown instrument/route, 409 replay or ahead-of-head, 413 oversized, 415 media type, 422 semantic order rejection, 429 throttled. Error body `{"error":{"code":"...","message":"..."}}`. Never log credentials or signed requests.

### Host integration

`Gateway(engine,keys={...},auth_db=path,clock=millis,projections={...}).dispatch(method,raw_path,headers,body_bytes)` returns `(http_status,json_dict)`. Instantiate w/ no keys for a strictly public read-only mounting; caller should separately allowlist GET routes. Inject only public view callables for assets, references and contracts; never pass an entire risk snapshot or a private oracle operator config. A route with no provider reports not configured rather than inventing observations. No private Pyth proof/publisher keys needed. Real asset issuance, cross-chain settlement, derivative margin transfer and chain confirmation do not happen through the spot command endpoint.

## Isolated derivatives (optional)

No instrument or derivative issuer is created by default. The operator can supply one or more `--risk-config /path/to/contract.json` options on `api serve`. Each file contains `{"db":"relative-journal.sqlite","start":<int>,"contract":{...Contract fields...}}`; the canonical journal must already exist and its genesis must match. Local spot cash, collateral on other books and isolated derivative margin cannot be spent interchangeably. To deliberately create one disposable TEST-PERP with two mock balances and a synthetic mark valid for 90 seconds, run:
```sh
python -m api init-risk-regtest --config "$D/risk-demo.json"
# Append --risk-config "$D/risk-demo.json" to the serve command above.
```
A stale mark blocks risk-increasing trades. An official feeder must record authenticated, policy-checked updates separately. The API never promotes an HTTP number or synthetic fixture to a real reference.

- GET `/api/v1/derivatives/instruments`: includes contract, collateral, mark/index/last, proof_id, publication time, funding and expiry. No accounts nor raw risk journal.
- GET `/api/v1/derivatives/book?symbol=TEST-PERP`, `/derivatives/events?symbol=...&after=N`; subscribed WebSocket `/api/v1/ws/derivatives/public?symbol=...&after=N`.
- Authenticated GET `/api/v1/derivatives/account?symbol=...` returns only that principal's isolated balance, position, lots, margin, orders, watch deadline and private cursor. Authenticated `/api/v1/derivatives/private/events` and `/api/v1/ws/derivatives/private` likewise require symbol. Snapshots and streams are sequenced independently per symbol and channel. Events include public marks, funding, fills and L2 changes; private acks, fills, positions and dead-man expiry. Transport wakes WebSocket readers upon local command commit; journal changes from another writer are polled every 100 ms.
- Signed POST `/api/v1/derivatives/command?symbol=...`: `{"op":"place","id":"p1","order":"o1","side":"sell","qty":4,"price":10010,"tif":"GTC","post_only":true,"reduce_only":false}`. The server supplies authoritative admission time, reuses it only for an identical accepted request ID, and scopes order IDs by account. Also permits amend, cancel, cancel_all and deadman (same deadline semantics as spot, but only this contract). Settling/crediting, mark or time overrides, funding, liquidation or direct fills are inaccessible to the trader. Keep the auth database and each risk journal for restart; expiries use an idempotent cancellation before clearing the persistent watchdog. Rebuilt streams are deterministic and redact other parties. No cross-margin facility, multi-node fencing or automated public-chain liquidator is implied.
- For both books, signed GET `/api/v1/private/rejects` and WebSocket `/api/v1/ws/private/rejects` carry only the authenticated account's semantic rejections (`venue,symbol,request_id,code,message`) in a separate, durable per-account cursor space; auth, malformed transport and rate-limit errors are synchronous only. Keys must not be recycled across principals. Source of truth for command results remains the matching/risk journal, not this diagnostic channel.

### Loopback fan-out performance

Equivalent authenticated WebSocket page requests share one durable page read
and JSON encoding per wake. The key includes the channel, contract instance,
account, cursor and page size. A sole subscriber takes a direct read. Writes
still commit in WAL/FULL before acknowledgment, and independent SQLite writers
are observed by the shared 100 ms fallback. If caught up, skip the empty range
query. Cursor checks, account isolation, reconnect and per-socket backpressure
remain separate from the broker. See `test_stream_fanout.py` for the concurrent
admission, cancellation, page-gap, isolation and external-writer cases.

Reproduce the comparison on the same host, running each variant with the same
load generator and alternating pair order:

```sh
python -m api.benchmark_compare --baseline 2cd6af4 --n 80 --lanes 4 --trials 7 --subscribers 1 12
```

The machine in `benchmark-fanout.json` reported an AMD EPYC 9V74, 9 visible
logical CPUs and Python 3.12.14. Each run used one instrument, 80 request samples
per phase, four burst accounts and one or 12 loopback subscribers. All listeners
reconstructed the exact trade IDs and contiguous event cursors. These are medians
across seven trials; latency columns report the median of trial p99s.

| Public WS subscribers | Steady fills/s | Burst fills/s | Burst IOC reply p99 | Slowest-listener trade feed p99 |
|---:|---:|---:|---:|---:|
| 1 | 965 → 970 | 879 → 931 | 11.58 → 10.10 ms | 9.74 → 9.78 ms |
| 12 | 275 → 781 | 469 → 863 | 22.63 → 10.79 ms | 34.18 → 10.94 ms |

The improvement is principally **multiple-listener fan-out**. The one-listener
throughput change was not consistently repeatable in paired comparisons. Its
steady IOC p99 went from 1.66 to 1.91 ms, while its feed p99 was flat. A trial
variant that removed writer-lock serialization increased single-listener burst
tails and did not ship. Complete trial data, candidate source hashes and median
paired changes remain in the receipt.

This is the isolated loopback exchange and its simulated pending-fill path,
not the canonical native-chain matching adapter. None of the timing measures
block inclusion, PoW confirmations, externally authoritative fills, production
performance, or funded settlement.
