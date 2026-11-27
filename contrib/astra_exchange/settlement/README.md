# v8 swap settlement · regtest only

**Verified result:** a matched CLOB trade settles only after *both* legs have confirmed, inspected claim spends. A matched trade refunds only after *both* legs have confirmed, inspected CLTV refund spends. A signed OTC listing, a pair of txids, a v8 swap state, an unspent lock, a secret or a timer alone is not settlement. The code does not submit orders or transactions outside its own ephemeral test nodes.

## Run

From the directory containing the `settlement` and `clob` packages:

```sh
python -m unittest -v settlement.test_gate settlement.test_venues
ASTRA_V8_ROOT=/path/to/qwencoin-v8 python -m unittest -v settlement.test_venues
python -m settlement regtest --bitcoin-bin /path/to/bitcoin-core/bin
```

Use Python 3.10+ with the `cryptography` package for the regtest spend generator. The gate itself requires stdlib only. The v8 venue test defaults to `.inputs/v8` if present. The native-chain test requires both `bitcoind` and `bitcoin-cli`. Verified on Bitcoin Core 28.1 using the official Linux x86_64 archive; its SHA-256 in the publisher's `SHA256SUMS` was `07f77afd326639145b9ba9562912b2ad2ccec47b8a305bd075b4f4cb127b7ed7`. No binaries are bundled. Confirm authentic release signatures independently before adopting a binary outside this local experiment.

The command makes two disposable wallets on two new, isolated, loopback-only regtest RPC servers, mines their coins locally, sets a mock clock to check CLTV expiry and then deletes both directories. It never opens a live wallet or accepts a user-supplied RPC endpoint. Distinct chains share a Bitcoin regtest **genesis**, but have different height-one block hashes. These are two real regtest chains under **the same Bitcoin Core rules**, not a claim that Bitcoin mainnet, a QWork native binary or any other fork has been exercised.

- `regtest-receipt.json`: actual claim/claim, refund/refund, pending on one claim, rejected premature refund, invalidated funding block before release, restart, duplicate terminal submission, conserved CLOB ledger and successful durable replay. Txids are local regtest receipts, not public explorer links.
- `v8-venue-receipt.json`: pool creation → read → signed swap intent over the actual v8 HTTP routes plus signed OTC post → read → independent verification. The test creates temporary JSON state, uses native SHA-256 for the signature backend and validates exact script bytes against the existing LP solver. This is not a funded v8 hedge or a QWork-model hashing benchmark.

## Trusted inputs and integration

1. Instantiate `Gate(path)` in a dedicated single-writer settlement service. Keep its SQLite DB and the CLOB journal on durable storage. Test keys and balances are strictly separate from any live system.
2. Provision two read-only node adapters from trusted operator configuration, not request inputs. `gate.pin_chain(asset, node.call)` records the genesis and block-one network anchor once. Nodes must identify as regtest; ordinary public HTTP clients cannot choose the RPC.
3. Authenticate owners out of band and provision their compressed secp256k1 keys with `authorize_key(account,pub)`. Every pair of lock beneficiaries/refunders is checked against this mapping. Terms must come from the mutually agreed order, not from one party's unchecked JSON. This release does **not** implement exchange-account key enrollment or off-chain agreement signatures.
4. The buyer locks the **quote chain** with the long expiry; the seller counterlocks the **base chain** with a short expiry. `Terms(trade_id,symbol,buyer,seller,hashlock,base_leg,quote_leg)` commits to both exact outpoints, eight-decimal native atom amounts, cross-checked keys, and CLTV times. `Gate.register` binds these terms to the actual CLOB trade and reserves unique outpoints and a fresh hashlock. Quote amount = fill price × lots; base amount = base_atoms_per_lot × lots. Simulated CLOB fees are ledger entries, not forwarded by the Bitcoin scripts.
5. `Gate.process(terms,engine,nodes,spend_base=...,spend_quote=...)` accepts optional spender txids **only as hints**. Both sides verify the referenced funding transaction/block is active and deep enough, exact output index, exact integer amount, exact P2WSH commitment rebuilt from trusted terms and live unspent status. On spend, the node must have accepted the actual transaction bootstrapped from the configured chain; the witness must reference the exact outpoint, correct script and approved branch. A claim checks the preimage against the hash; a refund checks CLTV and input sequence. Both tips are rechecked just before producing a decision.
6. A `reveal_window` result requires both locks still unspent, at least 1 hour of contractual separation and more than 30 minutes before the short-leg deadline using both nodes' median times. This is a **regtest policy**, not production timing advice. No method reveals or stores a preimage. One-sided/mixed outcomes remain pending, without a simulated credit. A missing node, immature spend, bad proof or changed tip fails closed; re-poll.
7. Both terminal proofs call the CLOB's protected internal `settle` command idempotently. On crash after engine commit, retry the same trade/terms; its command key is stable. Do not expose this command as a trader/admin escape route. A post-finality inconsistency requires operator reconciliation. A unilateral failed swap is *not* automatically unreserved from an unverifiable absence of a counterlock. No net settlement across pairs.

### v8 sources and limits

Pinned Hugging Face `staccs/qwencoin@33f3f426b4424e0b308ac7f605c5c143f91e4487`. `tools/lp_solver.py::build_htlc_script` supplies the script shape. `tools/superchain.py::verify_htlc_tx` is an **optional corroborating precheck**, never the trust anchor: its v8 result is address/aggregate/tolerance based, and an unsupported network is not checked. The stricter gate requires a single exact outpoint, authenticated role keys and active-chain spend evidence. New exchange paths must never use legacy `SETTLED` or `REFUNDED` flags alone.

`settlement.venues.quote_pool` translates v8 native-eight-decimal reserve records and computes exact integer constant-product output. `quote_otc` verifies the exact v8 BIP340 wire message (arbitrary-length message, not an unchecked `verified` flag), pair, amount, age, and record ID. Both are **indicative**, not firm liquidity. The regression actually POSTs a signed swap intent and OTC listing; the actual v8 output floors to 2,641,112 atoms for a 1,000,000-atom input. The separate OTC fixture offers 2,000,000 output atoms for the same input. No open order is automatically fillable until inventory is reserved and the owner accepts/commits settlement.

**Not production custody.** Each ledger/balance is synthetic. This work does not establish a redeemable off-chain CLOB balance or let someone both claim on-chain funds and withdraw corresponding ledger credit. Before any launch choose one accounting/custody model, authenticate exchange-account/key bindings, escrow and reconcile deposits/withdrawals, implement crash-safe failover and ongoing deep-reorg resolution, evaluate confirmation/refund risk for each actual fork, re-audit the *old* standalone v8 swap transitions, and test real cross-implementation script/finality compatibility. Full-node verification, not remote proof compression, is the trust model of this adapter.
