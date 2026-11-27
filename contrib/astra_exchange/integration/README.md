# v8 integration boundary

`patch_v8.py` applies only to the exact Hugging Face v8 web blob. `v8.patch` is the generated equivalent for code review. No other upstream file changed. Feature gate: `QWEN_EXCHANGE_LOCAL_PORT` must be a valid decimal loopback service port; even when enabled, no private credential, order write, wallet or settlement action is forwarded. 
   
- `check_stack.py`: full local test through Pyth-format signatures, BTC triangulation, verified FUN launch, explicit simulated OTC inventory/treasury, isolated perp matching and signed spot API; never loads production state.
- `check_web.py`: regression for old routes gate, read-only proxy, public book, no auth forwarding, invalid symbol containment using isolated HTTP fixtures.
- `check_live_gateway.py`: v8 handler over TCP to the actual API process and normal headless maker, including an encoded-slash market and exact price/quantity serialization.
- `check_browser.py`: same actual API fixture in Playwright and a supplied Chromium binary (`ASTRA_CHROMIUM` optional); tests 1440×900 and 390×844, reload, CSP and the absence of horizontal overflow and script exceptions on the new page. Not a live-site browser test.
   
Ports and all fixture DBs are temporary. Web tests substitute standard SHA-256 solely to avoid the long one-time model-backed CSP digest of the baseline shell. They still assert that actual Chromium accepts the production-style CSP and runs the combined inline script. Native hash implementation and live routes were not changed or retested against real chain state. The ordinary node can continue to use its original digest.

## Empty private staging process

Use this only on a verified authorized host, side by side with v8, not in place of the funded node:

```sh
python integration/stage_preview.py --v8 .inputs/v8 --port 48271 --gateway-port 48272
python integration/check_stage_preview.py
```

Choose free ports. Both sockets are loopback; the second is never an ingress target. Route only GET/HEAD for `/graph/exchange` and `/graph/exchange.json` to the first socket through the existing approved ingress. Keep all other routes on the current origin. The preview starts no Graph workers, wallets, miners, perpetual engines, trading keys, funded state or chain enforcement. It has an empty local read-only reference book. Verify the two routes and empty spot/perp responses, verify writes receive 405, verify the original home/Markets/status still work, then mark the release as read-only preview. Roll back by removing only those two path routes and stopping the preview process; no ledger migration is involved.
