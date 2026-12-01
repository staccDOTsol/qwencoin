# Qwencoin Weight-Residency Attestation & Anti-Cheat Proof Kit

Zero-dependency (Python stdlib + `numpy`) cryptographic challenge-response protocol that proves a `model-qwencoin-circuits.safetensors` weight shard (standalone or inside a Hugging Face model repository) and its runtime execute **SHA-256** and **QWork/1** genuinely inside model weights — with zero `hashlib`, `Crypto`, `cryptography`, `ssl`, FFI, network, or external subprocess shortcuts.

## Files

- `qwencoin_attest.py` — Full attestor, RFC-6962 tensor-tree Merkle builder, static AST + namespace anti-cheat auditor, challenge-response runner, and independent `--verify-cert` verifier.
- `sample-attestation-cert.json` — Live canonical deterministic `qwencoin.attestation.v1` certificate generated against `model-qwencoin-circuits.safetensors` and `qwencoin_ergo_runtime.py`.
- `test_attest.py` — Automated verification suite (18 adversarial AST bypasses, 252/252 Merkle inclusion proofs, HF repo index resolution, byte-exact determinism, and 10 certificate forgery rejections).

## What the Protocol Proves

1. **Static AST & Runtime Namespace Anti-Cheat Audit**
   Parses the runtime Python module AST and inspects its loaded global namespace to prove zero imports, references, or dynamic calls to `hashlib`, `Crypto`, `Cryptodome`, `cryptography`, `ssl`, `subprocess`, `os`, `ctypes`, `cffi`, `importlib`, `builtins`, network modules, `eval`/`exec`/`compile`/`__import__`, or external CLI hash binaries (`sha256sum`, `openssl`, etc.).
2. **Independent RFC-6962 Tensor-Tree Merkle Root (236 Core / 252 Unified Tensors)**
   Streams the `.safetensors` file directly (never trusting the audited runtime to parse or hash the shard), verifies contiguous spans, 64-byte alignment of all 72 `qwork.v1.*` matrices, lossless `qwork.bin` round-trip SHA-256 (`8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03`), and builds a domain-separated RFC-6962 Merkle tree over all shard tensors (`164 sha256.*` + `72 qwork.v1.*` + optional `16 qwencoin.aichat_fyi.*` baked tables) sorted in UTF-8 lexicographical order:
   - Leaf hash: `SHA-256(0x00 || canonical_json({dtype, name, nbytes, sha256, shape}))`
   - Internal node hash: `SHA-256(0x01 || left || right)` with RFC-6962 largest power-of-2 split `k < n`
3. **Unpredictable Seed-Derived Challenge-Response**
   Derives fresh test inputs from a 256-bit challenge seed via domain-separated SHA-256 counter KDF (`sha256-counter-kdf-v1`) so responses cannot be precomputed and `--verify-cert` can re-derive every input to prevent cherry-picking:
   - **Regime 1 (1-block, `<=55 B`)**: `0 B`, `1 B`, seed-derived `12..53 B`, `55 B`
   - **Regime 2 (2-block, `56..119 B`)**: `56 B`, `63 B`, `64 B`, seed-derived `65..118 B`, `119 B`
   - **Regime 3 (3-block, `120 B`)**: 3 fresh `120 B` inputs
   - **121-Byte Circuit Envelope Guard**: proves `ValueError` rejection on a fresh `121 B` input
   - **QWork/1 Parity**: 3/3 canonical golden vectors (`genesis`, `receipt_a1b2c3d4`, `receipt_deadbeef`) + fresh seed-derived 80-byte block header
4. **5/5 Independent Stage Ablation Proofs**
   Independently ablates `pad`, `schedule`, `round`, `feed` (probed across all 3 SHA-256 block regimes) and `qwork` (probed on `genesis` + the fresh 80-byte header, verified against the exact zero-MLP mathematical oracle `SHA-256(SHA-256(SHA-256(header[:76] || 0x00000000)))`), proving every single stage computes in weights.
5. **Canonical Deterministic Certificate & `--verify-cert`**
   Same `(shard, runtime, seed_hex)` always produces a byte-for-byte identical `ATTESTATION-CERTIFICATE.json` and `certificate_sha256` with zero local host paths.

## Canonical Merkle Receipts (`model-qwencoin-circuits.safetensors`)

| Field | Value |
| --- | --- |
| Unified Shard SHA-256 (`529,619,912` B, 252 tensors) | `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da` |
| Unified Merkle Root (252 tensors: 164 `sha256.*` + 72 `qwork.v1.*` + 16 `qwencoin.aichat_fyi.*`) | `4b433e9db6e751a33eed218469f543909a7f3e67600c14f0783d86cc87de7e57` |
| `sha256.*` Subtree Root (164 tensors, invariant) | `a082aa712fc4fbd3064135c298c6cee237650b8f3b9be47764b329500caa3194` |
| `qwork.v1.*` Subtree Root (72 tensors, invariant) | `e8b29e8eb311368e219669c29b91fe4b5e0ea97c0c6e8fec69f7db6a5e9c2e8d` |
| Lossless `qwork.bin` Round-Trip SHA-256 | `8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03` |
| Sample Cert ID (`sample-attestation-cert.json`) | `60c183d6d2ffda4e` |
| Core v1 Shard SHA-256 (`529,493,852` B, 236 tensors) | `8d6cf33fe88387bf9a999e7808e31f21e74245c14b8a6ae7e5572867dc255ca4` (Merkle root `825e5f4ffa9fef1829736a906f1a5c195b71f01909e19996e8647fe4cf554879`) |

## Usage

```bash
# 1. Run live attestation against a safetensors shard or Hugging Face repo directory
python qwencoin_attest.py path/to/model-qwencoin-circuits.safetensors \
  --runtime path/to/qwencoin_ergo_runtime.py \
  --out ATTESTATION-CERTIFICATE.json

# Or pass an explicit unpredictable public challenge seed (e.g. a live block hash)
python qwencoin_attest.py path/to/hf-ergo-qwencoin-repo/ \
  --seed <64-hex-or-utf8-seed> \
  --out ATTESTATION-CERTIFICATE.json \
  --badge-out ATTESTATION-BADGE.md

# 2. Independently verify any certificate OFFLINE (pure Python stdlib, ~10 ms)
python qwencoin_attest.py --verify-cert sample-attestation-cert.json

# 3. Full ONLINE verification (re-hashes shard Merkle tree + re-audits runtime + re-executes QWork)
python qwencoin_attest.py --verify-cert sample-attestation-cert.json \
  --shard path/to/model-qwencoin-circuits.safetensors \
  --runtime path/to/qwencoin_ergo_runtime.py \
  --prove-tensor sha256.iv

# 4. Run the full self-test suite
python test_attest.py
```
