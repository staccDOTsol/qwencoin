# Astra takeover: BTC hub + FUN exchange
Status: **local implementation and test receipts, not a production rollout**.

This is a separate working tree based on [Qwencoin v8 at 33f3f426](https://huggingface.co/staccs/qwencoin/tree/33f3f426b4424e0b308ac7f605c5c143f91e4487). The supplied v8 status reported the visual shell, AMM/OTC/HTLC and FUN flows live; it reported no completed new exchange code. The current additions are isolated: they do not alter the live domain, consensus or wallet state. No synthetic data is supplied to v8 by default.

## Run locally

Python 3.12 is the tested runtime. Install dependencies in a new virtual environment using the module manifests. To run only the offline matching / FUN / risk core, no provider account or deposit is required.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r api/requirements.txt -r oracle/requirements.txt
python -m unittest discover -v
PYTHONPATH=. python integration/check_stack.py
python -m fun demo
python -m derivatives --demo
```

The integrated test uses throwaway SQLite databases and explicit test-key attestations. It verifies both legs of a gold-per-gram BTC route, registers an oracle-verified FUN asset, exercises the capped OTC mint/sale, matches synthetic perp positions, quotes an ask through signed REST commands and takes a partial fill, exposes commitments and status in read projections, then replays both ledgers. See `receipts/`. The published Pyth protocol fixture is a separate test of binary compatibility, not a claim that the example gold observation was made by Pyth.

### Web / headless maker

```sh
git init .inputs/v8
git -C .inputs/v8 remote add hf https://huggingface.co/staccs/qwencoin
git -C .inputs/v8 fetch --depth=1 hf 33f3f426b4424e0b308ac7f605c5c143f91e4487
GIT_LFS_SKIP_SMUDGE=1 git -C .inputs/v8 checkout --detach FETCH_HEAD
python integration/patch_v8.py .inputs/v8
python integration/check_web.py
python integration/check_live_gateway.py
```

The patch refuses other source revisions. `QWEN_EXCHANGE_LOCAL_PORT` opts the existing v8 shell into the read-only Exchange route and its public spot and derivatives books. It never proxies signed commands, credentials, balances, private feeds or arbitrary URLs. Prices and amounts stay exact as decimal strings in the browser projection. Existing private order entry is through the loopback trader API / CLI. See `api/README.md`; the only preloaded demo requires an explicit `api init-regtest` invocation. The gateway refuses non-loopback binding and does not connect to a bank, wallet, pod, mainnet node or production API.

## What this enables, and what is still open

- **Verified BTC reference:** each price is a pinned, bounded path of authenticated signed observations, with units, confidence envelope, age, skew and deterministic fallback checks. Off-chain relayers fetch; validation consumes the same committed bytes and uses signed times. More relayers improve delivery, not independence. Probable source compromise degrades availability or trust even when all bytes verify. Independent-provider aggregation, production feed/signer enrollment, trusted version activation, native chain enforcement and operator bonding require a separate implementation/activation. A local proof anchor is not a native consensus rule.
- **FUN asset factory:** manifest rules distinguish redemption, collateral, elastic treasury and unbacked index; composites reuse approved price legs. An oracle-linked asset is not automatically redeemable. Elastic expansion can fund later contraction only up to realized reserve; failing the proof, inventory, cap, cooldown or execution check leaves policy inert. The local engine registers manifests and can plan a native anchor; it does not spin up a new independent production fork or take physical custody.
- **Markets and settlement:** deterministic spot matching, public/private sequence, persistence and account reservations live in `clob/` and `api/`. The v8-compatible settlement gate is isolated in `settlement/`. Existing v8 AMM and negotiated OTC remain separate trading venues. Treasury simulation implements IOC-style eligible venue execution against local balances; this package does not spend deployed pools or OTC quotes, custody user assets, or enable netting across unapproved chains. Pending proceeds are not spendable.
- **Perps and dated contracts:** the local isolated ledger distinguishes index/mark/last, positions, risk-reducing orders, funding, liquidation, expiry and shortfalls. Do not combine spot inventory with derivative margin by assumption. Perps on a launched coin's spot price and futures on its external target use different indices. A third product can trade the basis. The loopback API supports signed derivative orders and isolated positions; v8 previews only public books and prices, not full trader UI parity.
- **Creative follow-through:** prioritize a proof explorer first, so an asset's quote, each leg, commitments and controller actions can be independently replayed; its users are issuers, LPs and reviewers. Then demo a BTC-quoted commodity basket with explicit product eligibility and a gold-tracker/external-gold basis contract with separately visible marks. Depeg protection comes after that; require observable funding, defined payout and an inventory-backed counterparty. A new reference is not proof of liquidity or backing.
- **Deployment gates:** independently authenticated production roots and a new cross-fork consensus release; independent provider availability; custody and user exit model; confirmation and incident policy; funded AMM/OTC adapters; integrated derivative client/market API; responsive browser run against final app. No activation in this handoff.

See `VERIFICATION.md` for the exact boundary of each result. Where a local or public artifact was unavailable, its status is unverified rather than inferred from the v8 deployment report.
