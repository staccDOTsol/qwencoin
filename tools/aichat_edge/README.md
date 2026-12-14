# AI Chat edge and desktop proxy

This directory contains the Cloudflare Worker for aichat.fyi and the standalone Node desktop proxy. The signed Python gateway lives in `tools/hosted_gateway` in this repository. Deploying the Worker does not change that gateway, turn on community access or start a blockchain node.

From this directory, build the assets, run the offline suites and check the bundle.

```sh
python3 hosted_gateway/edge_worker/build_bundle.py
node --test hosted_gateway/tests/*.test.mjs
cd hosted_gateway/edge_worker
wrangler deploy --dry-run
```

The production Worker uses the private `ChatBilling` entrypoint on the holosol-xyz Worker. Deploy that entrypoint first. The only key operations are checking an existing balance and consuming two credits after a usable reply or the first usable stream delta. A later stream interruption can still leave a charge. The checkout balance also works on Holosol RPC. Third-party providers bill separately.

Hosted trial and proof-of-work requests have a 512-token limit. Prepaid or settled x402 text requests accept a budget up to 4096. Default chat budget is 512. The Worker continues length-truncated text on the same model up to eight segments. Tool output and early stops end continuation. A partial response can occur if a later segment fails. Model endpoints return live rows by default and include registered offline weights at /v1/catalog.

Run `node hosted_gateway/proxy.mjs --print-env openrouter` for the base URL swap. Use `--fallback none` to disable provider forwarding. Auto prefers local weights before the public pool. Audio, image generation and embedding requests require a compatible local backend or explicit provider credentials.
