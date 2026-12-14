# AI Chat edge and desktop proxy

This directory contains the Cloudflare Worker for aichat.fyi and the standalone Node desktop proxy. The signed Python gateway lives in `tools/hosted_gateway` in this repository. The Worker runs its own opt-in community pool. The RunPod gateway handles the original fleet. Both use the signed worker protocol. Neither deployment here starts a chain node.

From this directory, build the assets, run the offline suites and check the bundle.

```sh
npm ci --prefix hosted_gateway/edge_worker --ignore-scripts
python3 hosted_gateway/edge_worker/build_bundle.py
node --test hosted_gateway/tests/*.test.mjs
cd hosted_gateway/edge_worker
wrangler deploy --dry-run
```

The production Worker uses the private `ChatBilling` entrypoint on the holosol-xyz Worker. Deploy that entrypoint first. The only key operations are checking an existing balance and consuming two credits after a usable reply or the first usable stream delta. A later stream interruption can still leave a charge. The checkout balance also works on Holosol RPC. Third-party providers bill separately.

Hosted trial and proof-of-work requests have a 512-token limit. Prepaid or settled x402 text requests accept a budget up to 4096. Default chat budget is 512. The Worker continues length-truncated text on the same model up to eight segments. Tool output and early stops end continuation. A partial response can occur if a later segment fails. Model endpoints return live rows by default and include registered offline weights at /v1/catalog.

Run `node hosted_gateway/proxy.mjs --print-env openrouter` for the base URL swap. Use `--fallback none` to disable provider forwarding. Auto prefers local weights before the public pool. Audio, image generation and embedding requests require a compatible local backend or explicit provider credentials.

## Routing and enrollment

Free browser Auto uses Cloudflare Workers AI for short text conversations with up to eight messages and a 4 KiB request budget. It shows the responding provider. Select a hosted model to use that model throughout. An API caller can request the same streaming route with `model="aichat/auto"`, `fast=true`, a fresh free proof and no other credentials. The site reserves up to 1,200 estimated neurons per UTC day through one SQLite Durable Object, independent of other account usage. It keeps reservations after failures. Check the current pricing before changing the model or budget. Capacity errors return the browser to regular hosted inference before streaming.

GET `/v1/workers/enroll` reports available places. Check a running OpenAI-compatible local server with the current Python client before accepting any customer traffic. Supply an exact listed model ID matching your local weights.

```sh
qwencoin share --community --upstream http://127.0.0.1:8080 --models staccs/Qwen3-4B-Instruct-2507-Qwencoin --max-concurrent 1 --gateway 'wss://aichat.fyi/v1/workers/connect?check=1' --json
```

The check uses a signed upgrade and registration plus two random tasks per model. Check-only sessions never enter the serving catalog. To accept opted-in customer requests, omit the gateway flag and URL. The client connects outbound and manages its own signing identity. No earnings or payout is promised. Only advertise models you actually serve. Use an isolated inference server without tools or file access.

GET `/v1/models?community=1` shows additional verified capacity. Send JSON `community: true` with each chat request to allow independent providers to see the text. The browser keeps separate histories. The community edge accepts text only, up to 32 messages and 24 KiB. Each inference job uses at most 512 tokens. A paid continuation can use a different worker with the same model. Periodic checks measure responses, without certifying GPU type or the weights in memory. Aggregate counts are at `/v1/workers/telemetry`. The community pool has no payout ledger.

The gateway upload job on GitHub requires a configured Hugging Face repository token. A successful mirror upload alone cannot confirm a running recovery pod updated. Verify source revision, client and gateway capabilities against the running service separately.
