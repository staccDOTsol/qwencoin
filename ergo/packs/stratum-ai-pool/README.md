# Qwencoin QWork/1 Stratum-v1 Pool Coordinator & Weight-Resident Share Validator

Pure Python (`stdlib` + `numpy`, **zero `hashlib`**) Stratum-v1 JSON-RPC TCP pool coordinator bridging any QWork/1 miner (ROCm, CUDA, WebGPU, CPU, or Ergo safetensors miner) to `qwencoind` (`getblocktemplate` + `submitblock`).

## Key Capabilities

- **Stratum-v1 JSON-RPC TCP Server** (`qwencoin_stratum_bridge.py`):
  - Implements `mining.subscribe`, `mining.authorize`, `mining.set_difficulty`, `mining.notify`, `mining.submit`, `mining.configure` (BIP 320 `version-rolling`), and `mining.extranonce.subscribe`.
  - Bridges live `qwencoind` nodes via HTTP JSON-RPC (`getblocktemplate {"rules":["segwit"]}` + `submitblock`) with Basic Auth or `.cookie` authentication, plus an `--offline-demo` mode for standalone miner testing.
- **BIP 54 / BIP 34 / BIP 141 Compliant Coinbase Construction**:
  - `nLockTime = height - 1` (prevents `bad-cb-locktime` consensus cleanup rejections).
  - `nSequence = 0xFFFFFFFE` (`CTxIn::MAX_SEQUENCE_NONFINAL`, prevents `bad-cb-sequence`).
  - Minimal BIP 34 block height push (`OP_1`..`OP_16` for heights `1..16`, minimal signed `CScriptNum` for `>= 17`).
  - Guard against BIP 54's 64-byte stripped transaction ban.
  - Automatic BIP 141 SegWit `default_witness_commitment` output and coinbase witness stack (`00` * 32) on full block assembly (`submitblock`).
  - Built-in Bech32 / Bech32m (`bc1q...`, `bc1p...`), Base58Check, and raw hex `scriptPubKey` payout support.
- **Weight-Resident Share Validation (Zero `hashlib`)**:
  - Evaluates submitted 80-byte headers strictly through `model-qwencoin-circuits.safetensors` (`ErgoQwencoinWeights.qwork_eval_header80` + weight-resident SHA-256 stages for merkle roots, arbitrary-length coinbase TXIDs, and block hashes).
  - Calibrated to Qwencoin's consensus `powLimit` (`0x2000ffff` = `0x00ffff00...`, ~256 expected QWork passes at difficulty `1.0`).
  - Tracks per-worker accepted/rejected shares, rejection reasons (`low-difficulty-share`, `duplicate-share`, `stale-job`), blocks found/accepted, and rolling estimated QWork hash rate (H/s).

## Quick Start

### 1. Run the Offline Integration Test Suite

```bash
python test_stratum_pool.py
```

Set `QWENCOIN_CIRCUITS_SHARD=/path/to/model-qwencoin-circuits.safetensors` if running from a standalone checkout (auto-discovered relative to the repository by default).

### 2. Run Against a Live `qwencoind` Node

```bash
python qwencoin_stratum_bridge.py \
  --host 0.0.0.0 \
  --port 3333 \
  --rpc-url http://127.0.0.1:8732 \
  --rpc-cookie /path/to/qwencoin/.cookie \
  --payout-address bc1q... \
  --difficulty 1.0
```

Environment variables supported (never hardcode credentials in files):
- `QWENCOIN_CIRCUITS_SHARD` — path to `model-qwencoin-circuits.safetensors`
- `QWENCOIN_RUNTIME_DIR` — optional directory containing `qwencoin_ergo_runtime.py`
- `QWENCOIN_RPC_URL`, `QWENCOIN_RPC_USER`, `QWENCOIN_RPC_PASS`, `QWENCOIN_RPC_COOKIE`
- `QWENCOIN_PAYOUT_ADDRESS`

### 3. Standalone Offline Miner Harness Mode

```bash
python qwencoin_stratum_bridge.py --offline-demo --host 127.0.0.1 --port 3333 --difficulty 0.0625
```

## Files

- `qwencoin_stratum_bridge.py` — Stratum-v1 TCP server, BIP 54 coinbase builder, GBT/RPC bridge, and weight-resident QWork/1 share validator.
- `test_stratum_pool.py` — Offline end-to-end verification suite (AST zero-`hashlib` audit, weight-resident SHA-256 parity 0..256 B, BIP 54/34/141 serialization, genesis & golden QWork vectors, and live loopback Stratum-v1 TCP session on an ephemeral port).
- `README.md` — Usage and architecture guide.
