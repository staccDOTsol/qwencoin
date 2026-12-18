# Changelog

## 0.5.1 (2026-12-14)

- Added process-level sticky public-RPC fallback latch (`15m` TTL) and direct cached trial-key reuse in `qwencoin_runner.holosol.solana_rpc_call`: Calls 2..50 go directly to `https://holosol.xyz/s/hs_trial_*`, and after trial unavailability or HTTP `402` exhaustion, subsequent calls go directly to `https://api.mainnet-beta.solana.com` with `0` extra `402` round trips to `https://rpc.holosol.xyz` (automatically bypassed whenever `HOLOSOL_API_KEY` or `SOLANA_RPC_URL` is configured).

## 0.5.0 (2026-12-14)

- Default Solana RPC (`DEFAULT_SOLANA_RPC_URL`) is now `https://rpc.holosol.xyz`, overridable via `SOLANA_RPC_URL` or `HOLOSOL_API_KEY` (`https://holosol.xyz/s/<key>`).
- Added Holosol EVM RPC helper (`https://holosol.xyz/evm/<chain>`) and `HOLOSOL_API_KEY` (`hs_*`) prepaid/trial key pass-through on the local desktop proxy (`aichat.fyi/v1` upstream) plus non-leaking `holosol` metadata in `/health`.
- Added lazy 1-call `POST https://holosol.xyz/api/trial-key` starter key bootstrap triggered only on runtime `HTTP 402` (never on install or import).
- Added automatic fallback to `https://api.mainnet-beta.solana.com` if HTTP `402` persists after trial exhaustion or failure.

## 0.4.0 (2026-12-13)

- Added universal localhost OpenAI, Anthropic (Claude Code), OpenRouter, and Ollama proxy (`127.0.0.1:4141`) via `qwencoin proxy` and `qwencoin run --proxy`.
