# Amazon Ergo x Qwencoin — Production Multi-Node & Cloud Deployment Pack

Clean, validated, zero-placeholder-leak production deployment configurations covering all **4 Amazon Ergo x Qwencoin variants** across Docker Compose, Kubernetes, vLLM, and SGLang — paired with a co-located `qwencoind` mainnet node (seed `157.157.221.30:21561`) and the weight-resident `ergo_qwencoin_bridge` (`<ctrl3>..<ctrl4>` tool runtime executing SHA-256 and QWork/1 strictly from `model-qwencoin-circuits.safetensors`).

## Architecture Overview

```text
  Client (OpenAI API / Agent)
              │
              ▼ :8088
  ┌───────────────────────────┐    in-weights F32/I32/I16 (zero hashlib)
  │   ergo_qwencoin_bridge    ├──────────────────────────────────────────┐
  │ (<ctrl3>..<ctrl4> router) │                                          ▼
  └──────┬─────────────┬──────┘                      model-qwencoin-circuits.safetensors
         │             │                             (505.08 MiB, SHA 140d1f59...a4da)
         │ :30000      │ :8732 (loopback/cookie)                         │ byte-exact qwork.bin
         │ (or :8000)  ▼                                                 ▼ (SHA 8f53884f...2c03)
         ▼        ┌─────────────┐   P2P :8733
  ┌────────────┐  │  qwencoind  ├──────────────► Qwencoin Mainnet Seed (157.157.221.30:21561)
  │ SGLang /   │  └─────────────┘
  │ vLLM Ergo  │  staccs/Ergo-{mxfp8,mxfp4,bf16}-Qwencoin + staccs/Ergo-dspark-Qwencoin
  └────────────┘
```

**Strict-Loader Dual-Index Safety:** Every `staccs/Ergo-*-Qwencoin` repository preserves upstream `model.safetensors.index.json` strictly for the untouched Amazon Ergo base shards (`1,275` MXFP8/MXFP4 tensors, `1,149` BF16 tensors, or `62` DSpark tensors). Stock Ergo-enabled vLLM and SGLang load zero unexpected circuit keys, while `ergo_qwencoin_bridge` loads `model-qwencoin-circuits.safetensors` (`252` unquantized `F32`/`I32`/`I16`/`U64`/`U8` tensors: `164 sha256.*` + `72 qwork.v1.*` + `16 qwencoin.aichat_fyi.*`) directly for 100% bit-exact cryptographic consensus.

## All 4 Variants & Honest Hardware Sizing Matrix

| Variant | Precision | Weights (+ DSpark) | Deployment File | Profiles | Usable HBM | KV Headroom | Topology |
|---|---|---:|---|---|---:|---:|---|
| `staccs/Ergo-mxfp8-Qwencoin` (**Flagship**) | MXFP8 | 1.17 TB (`1,093.1 GiB`) | `compose/docker-compose.ergo-mxfp8-flagship.yml` | `8x-b200` / `8x-b200-vllm` | `1,341 GiB` | `~248 GiB` | Single-node `TP=8, EP=8` |
| `staccs/Ergo-mxfp8-Qwencoin` (**Flagship**) | MXFP8 | 1.17 TB (`1,093.1 GiB`) | `compose/docker-compose.ergo-mxfp8-flagship.yml` | `8x-mi325x` | `1,907 GiB` | `~814 GiB` | Single-node `TP=8, EP=8` (1M ctx) |
| `staccs/Ergo-mxfp8-Qwencoin` (**Flagship**) | MXFP8 | 1.17 TB (`1,093.1 GiB`) | `compose/docker-compose.ergo-mxfp8-flagship.yml` | `16x-h100` | `1,192 GiB` | `~99 GiB` | 2-node RDMA `TP=16` (ctx `131K`) |
| `staccs/Ergo-Qwencoin` | MXFP4 | 626 GB (`589.1 GiB`) | `compose/docker-compose.ergo-mxfp4.yml` | `8x-h200` | `1,051 GiB` | `~461 GiB` | Single-node `TP=8, EP=8` |
| `staccs/Ergo-Qwencoin` | MXFP4 | 626 GB (`589.1 GiB`) | `compose/docker-compose.ergo-mxfp4.yml` | `8x-b200` / `8x-b200-vllm` | `1,341 GiB` | `~752 GiB` | Single-node `TP=8, EP=8` (1M ctx) |
| `staccs/Ergo-bf16-Qwencoin` | BF16 | 2.22 TB (`2,069.6 GiB`) | `compose/docker-compose.ergo-bf16.yml` | `16x-b200` / `16x-mi325x` | `2,682` / `3,815 GiB` | `~613` / `1,745 GiB` | 2-node RDMA `TP=16, EP=16` |
| `staccs/Ergo-dspark-Qwencoin` | BF16 Draft | 6.48 GB (`6.52 GiB`) | `compose/docker-compose.ergo-dspark-edge.yml` | `cuda-edge` / `rocm-apu` / `cpu-edge` | `16-128 GB` | Local circuits + node | Single GPU / AMD APU / CPU |

> **Honest Hardware Notes:**
> - **16x H100 80 GB (`1,192 GiB` usable)** runs `staccs/Ergo-mxfp8-Qwencoin` tightly (~`99 GiB` left for KV cache), so default context is capped at `131,072` tokens (pass `--no-dspark` if extra batch headroom is needed). Hopper `sm_90` dequantizes MXFP8/MXFP4 in software kernels; native hardware MXFP8/MXFP4 Tensor Cores start on NVIDIA Blackwell (`sm_100` B200).
> - **AMD MI325X (CDNA3, 256 GB HBM3e)** provides ~`814 GiB` KV headroom for MXFP8 at full 1M context and requires an Ergo-enabled ROCm SGLang/vLLM build with CDNA3 OCP MXFP8 dequant/AITER kernels.
> - **BF16 (`2,063.6 GiB`)** does not fit on any single 8-GPU B200 (`1,341 GiB`) or 8-GPU MI325X (`1,907 GiB`) host; it requires a 2-node RDMA cluster (`16x-b200` or `16x-mi325x`).
> - **`Ergo-dspark` (`DSparkDraftModel`)** is a 5-layer speculative draft model conditioned on 1.1T Ergo hidden states (`target_layer_ids: [1, 16, 31, 46, 61]`), not a standalone chat LLM. The edge stack verifies DSpark + circuits locally, runs a full `qwencoind` mainnet node, and exposes `ergo_qwencoin_bridge` for local in-weight SHA-256/QWork execution + optional remote Ergo cluster proxying (`ERGO_UPSTREAM_URL`).

## Canonical Port Registry

| Port | Service | Exposure |
|---:|---|---|
| `8088` | `ergo_qwencoin_bridge` | OpenAI + Ergo `<ctrl3>..<ctrl4>` client ingress |
| `30000` | SGLang Ergo server | Internal / cluster inference endpoint |
| `8000` | vLLM Ergo server | Internal / cluster inference endpoint |
| `8733` | `qwencoind` P2P | Mainnet P2P (dials `157.157.221.30:21561`) |
| `8732` | `qwencoind` JSON-RPC | Loopback-only (`127.0.0.1` on host & K8s Pod) |
| `29500` | Distributed init (`--dist-init-addr`) | Multi-node SGLang RDMA rendezvous |
| `6379` | Ray GCS | Multi-node vLLM Ray head |

## Quickstart Commands

### 1. Docker Compose (Flagship MXFP8, MXFP4, BF16, or Edge)

```bash
cp .env.example .env

# Flagship 1.17 TB MXFP8 + DSpark + qwencoind + bridge (8x NVIDIA B200)
docker compose -f compose/docker-compose.ergo-mxfp8-flagship.yml --profile 8x-b200 up -d

# Flagship 1.17 TB MXFP8 on 8x AMD Instinct MI325X (ROCm, full 1M context)
docker compose -f compose/docker-compose.ergo-mxfp8-flagship.yml --profile 8x-mi325x up -d

# Compact 626 GB MXFP4 on 8x NVIDIA H200
docker compose -f compose/docker-compose.ergo-mxfp4.yml --profile 8x-h200 up -d

# Single-GPU / AMD APU Edge Stack (6.48 GB DSpark + circuits + qwencoind)
docker compose -f compose/docker-compose.ergo-dspark-edge.yml --profile rocm-apu up -d
```

### 2. Kubernetes StatefulSet (8x B200 & 8x MI325X + Qwencoin Sidecar)

```bash
kubectl apply -f k8s/ergo-mxfp8-qwencoin-statefulset.yaml

# Optional (models are ungated; only needed for elevated HF Hub rate limits):
# kubectl -n ergo-qwencoin create secret generic ergo-hf-credentials --from-literal=token="$HF_TOKEN"

# On AMD Instinct MI325X clusters, switch active StatefulSet:
# kubectl -n ergo-qwencoin scale sts/ergo-mxfp8-qwencoin-b200 --replicas=0
# kubectl -n ergo-qwencoin scale sts/ergo-mxfp8-qwencoin-mi325x --replicas=1
```

### 3. Bare-Metal / Slurm Launchers (vLLM & SGLang)

Upstream build-tag requirement: Amazon Ergo (`ErgoForCausalLM` + OCP MXFP8/MXFP4 + `DSparkDraftModel`) requires an Ergo-enabled build of SGLang ([SGLang Ergo Cookbook](https://docs.sglang.io/cookbook/autoregressive/Amazon/Ergo)) or vLLM ([vLLM Ergo Recipe](https://recipes.vllm.ai/Amazon-FMR/Ergo)). Test any profile safely with `--dry-run`:

```bash
bash scripts/launch_sglang_ergo_mxfp8.sh --profile 8x-b200 --dry-run
bash scripts/launch_vllm_ergo_mxfp8.sh --profile 8x-mi325x --dry-run
```

## Pack Validation

Run the self-contained validator (pure Python stdlib, accelerated by PyYAML when installed):

```bash
python3 validate_deploy_pack.py
python3 validate_deploy_pack.py --json
```

## License & Attribution

- **Amazon Ergo Weights:** Distributed under the **Amazon Ergo Open-Weights License** (verbatim `LICENSE.md`, SHA-256 `8d5d4e7df1df6709a71c014875ea1b773ca4f896ac485f1c82ea2a26f7354fb9`, including Exhibit A Acceptable Use Policy and Section 3 US$20M Model-as-a-Service commercial agreement threshold).
- **Qwencoin Circuits, Node & Deployment Pack:** Apache-2.0 (`staccDOTsol/qwencoin`).
