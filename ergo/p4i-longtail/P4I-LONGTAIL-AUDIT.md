# P4I-Longtail Adversarial Verification Audit Report

- **Generated (UTC):** `2026-12-02T02:10:53.266537+00:00`
- **Overall Verdict:** `PASS` (30/30 packs verified)
- **Total Release Files:** `94` (`4,283,034` bytes)
- **252-Tensor Circuits Shard:** `artifacts/model-qwencoin-circuits.safetensors` — `529,619,912` bytes, `252` tensors, SHA-256 `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da` (UNTOUCHED)
- **Verified Manifest SHA-256:** `6425f48df4f9e84cdde9fe0cea75f548630aabf28110262d5797764a09a34247`

## Audit Gates Enforced

1. `python -B test_*.py` live execution (`rc == 0`) + zero `__pycache__`/`.pyc` clutter before and after tests.
2. Weight-resident crypto purity on all 12 crypto packs: AST `0` `hashlib`/crypto imports, 9-module poisoned `sys.modules[m]=None` (`hashlib`, `_hashlib`, `_sha256`, `_sha512`, `_sha3`, `_blake2`, `_md5`, `_sha1`, `hmac`) subprocess PASS, unpoisoned `loaded_crypto_modules=[]`.
3. Exact-integer zero-float AST on all 5 economic/accounting packs (`0` float literals, `0` `float()` calls).
4. UI/HTML/JS security on all 3 UI packs (plus any HTML/JS/CSS/SVG assets across all packs): `0` `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`eval`/`new Function`, `0` inline `on*` handlers, `0` external CDNs, `node --check` PASS.
5. Zero secrets, zero hardcoded workstation paths or private repo names (including inside regexes), zero OPSEC leaks, and `ethos-merge/candor-hygiene-gate/candor_hygiene_gate.py --fail-on warn` = `PASS (0 BLOCKER / 0 WARN)` across all 30 packs.
6. Unified 252-tensor shard immutability verified (`140d1f59...a4da`).

## Per-Pack Verification Matrix (30 Packs / 5 Tracks)

| # | Track | Pack | Verdict | Checks | Crypto-9Mod | Zero-Float | UI/No-CDN | Candor | Files | Bytes |
|---:|---|---|---|---:|:---:|:---:|:---:|:---:|---:|---:|
| 1 | `consensus` | `p4i-commit-reveal` | **PASS** | 12/12 | PASS | N/A | N/A | PASS (0/0) | 3 | 148,094 |
| 2 | `consensus` | `p4i-vrf-committee` | **PASS** | 12/12 | PASS | N/A | N/A | PASS (0/0) | 3 | 113,210 |
| 3 | `consensus` | `p4i-logprob-margin` | **PASS** | 8/8 | N/A | PASS | N/A | PASS (0/0) | 3 | 109,040 |
| 4 | `consensus` | `p4i-bisection-court` | **PASS** | 12/12 | PASS | N/A | N/A | PASS (0/0) | 3 | 153,011 |
| 5 | `consensus` | `p4i-cartel-slashing` | **PASS** | 8/8 | N/A | PASS | N/A | PASS (0/0) | 3 | 107,055 |
| 6 | `consensus` | `p4i-pinned-replay` | **PASS** | 12/12 | PASS | N/A | N/A | PASS (0/0) | 3 | 130,103 |
| 7 | `messaging` | `p4i-envelope-codec` | **PASS** | 12/12 | PASS | N/A | N/A | PASS (0/0) | 3 | 178,917 |
| 8 | `messaging` | `p4i-graph-indexer` | **PASS** | 7/7 | N/A | N/A | N/A | PASS (0/0) | 3 | 210,823 |
| 9 | `messaging` | `p4i-gossip-fastlane` | **PASS** | 12/12 | PASS | N/A | N/A | PASS (0/0) | 3 | 154,416 |
| 10 | `messaging` | `p4i-htlc-covenant` | **PASS** | 13/13 | PASS | PASS | N/A | PASS (0/0) | 3 | 144,327 |
| 11 | `messaging` | `p4i-context-cas` | **PASS** | 12/12 | PASS | N/A | N/A | PASS (0/0) | 3 | 122,978 |
| 12 | `messaging` | `p4i-nat-poller-sdk` | **PASS** | 7/7 | N/A | N/A | N/A | PASS (0/0) | 3 | 135,726 |
| 13 | `uiux` | `p4i-bip322-wallet` | **PASS** | 14/14 | PASS | N/A | PASS | PASS (0/0) | 4 | 128,288 |
| 14 | `uiux` | `p4i-receipt-card` | **PASS** | 8/8 | N/A | N/A | PASS | PASS (0/0) | 3 | 137,500 |
| 15 | `uiux` | `p4i-aichat-theme` | **PASS** | 8/8 | N/A | N/A | PASS | PASS (0/0) | 4 | 179,501 |
| 16 | `uiux` | `p4i-x402-checkout` | **PASS** | 12/12 | PASS | N/A | N/A | PASS (0/0) | 3 | 181,218 |
| 17 | `uiux` | `p4i-space-mirror` | **PASS** | 7/7 | N/A | N/A | N/A | PASS (0/0) | 3 | 92,965 |
| 18 | `uiux` | `p4i-openzoo-mcp` | **PASS** | 7/7 | N/A | N/A | N/A | PASS (0/0) | 3 | 163,224 |
| 19 | `farm` | `p4i-vram-planner` | **PASS** | 7/7 | N/A | N/A | N/A | PASS (0/0) | 3 | 149,538 |
| 20 | `farm` | `p4i-farm-router` | **PASS** | 7/7 | N/A | N/A | N/A | PASS (0/0) | 3 | 116,263 |
| 21 | `farm` | `p4i-thermal-guard` | **PASS** | 7/7 | N/A | N/A | N/A | PASS (0/0) | 3 | 146,852 |
| 22 | `farm` | `p4i-kv-determinism` | **PASS** | 7/7 | N/A | N/A | N/A | PASS (0/0) | 3 | 132,640 |
| 23 | `farm` | `p4i-farm-economics` | **PASS** | 8/8 | N/A | PASS | N/A | PASS (0/0) | 3 | 106,226 |
| 24 | `farm` | `p4i-birth-fleet` | **PASS** | 12/12 | PASS | N/A | N/A | PASS (0/0) | 3 | 118,179 |
| 25 | `security` | `p4i-sybil-fuzzer` | **PASS** | 7/7 | N/A | N/A | N/A | PASS (0/0) | 3 | 149,641 |
| 26 | `security` | `p4i-proof-explorer` | **PASS** | 12/12 | PASS | N/A | N/A | PASS (0/0) | 3 | 173,263 |
| 27 | `security` | `p4i-lean-invariants` | **PASS** | 8/8 | N/A | PASS | N/A | PASS (0/0) | 4 | 124,911 |
| 28 | `security` | `p4i-telemetry-obs` | **PASS** | 7/7 | N/A | N/A | N/A | PASS (0/0) | 3 | 102,808 |
| 29 | `security` | `p4i-model-registry` | **PASS** | 7/7 | N/A | N/A | N/A | PASS (0/0) | 4 | 235,914 |
| 30 | `security` | `p4i-e2e-chaos` | **PASS** | 7/7 | N/A | N/A | N/A | PASS (0/0) | 3 | 136,403 |

## Release File SHA-256 Receipts

### `consensus/p4i-commit-reveal` (PASS)
- `p4i-longtail/consensus/p4i-commit-reveal/commit_reveal_engine.py` (`96,770` B) — `5aff3296090008a3d2a7a4c566ac0d3c6c38d80088a72f7395532635ab54a290`
- `p4i-longtail/consensus/p4i-commit-reveal/README.md` (`6,257` B) — `4c3f3a50fcb6dc57ec207c7f0bfcae56422319c9ba7c97c67e28768305386654`
- `p4i-longtail/consensus/p4i-commit-reveal/test_commit_reveal.py` (`45,067` B) — `e6e037ceaaabbed2ac3fa1926c3b811f2208406ea4b059a2c729385101ca4b13`

### `consensus/p4i-vrf-committee` (PASS)
- `p4i-longtail/consensus/p4i-vrf-committee/README.md` (`5,537` B) — `256d8fb31a85bee6d1acd8cfeaf80412a41a87ffd6d944f9dcbd74d91c9bbfa3`
- `p4i-longtail/consensus/p4i-vrf-committee/test_vrf_committee.py` (`35,941` B) — `143722a7210226486f4ef08bedf18d4d42cec411b870aad55cf0e9ae286061a3`
- `p4i-longtail/consensus/p4i-vrf-committee/vrf_committee.py` (`71,732` B) — `d7998a8eaeb0674b4faea70c7dd53cc7b06ba3b8b034df999730970ad095c83c`

### `consensus/p4i-logprob-margin` (PASS)
- `p4i-longtail/consensus/p4i-logprob-margin/logprob_margin.py` (`74,003` B) — `061f20b232fc3c0a6e3e5d56e19b2611c7c8d9ef90af860c0848ebef160e2ee5`
- `p4i-longtail/consensus/p4i-logprob-margin/README.md` (`5,147` B) — `cddb39c308ffd817931abd2e8f5805bf1f28b977c697b70731c85d040879450d`
- `p4i-longtail/consensus/p4i-logprob-margin/test_logprob_margin.py` (`29,890` B) — `3b3b4a100445780aef23b81cd9694d76802d3b0508b3a8ca1453317a757da528`

### `consensus/p4i-bisection-court` (PASS)
- `p4i-longtail/consensus/p4i-bisection-court/bisection_court.py` (`107,710` B) — `db683b88418f55f3e2f426cf0d82675c42d72fe24889bb221835bf61ffeac3cb`
- `p4i-longtail/consensus/p4i-bisection-court/README.md` (`4,419` B) — `48a3c54d23ffef2ebb9d4c6ddebdb065de9d5c818c4c91ba980c5bca524fb4a7`
- `p4i-longtail/consensus/p4i-bisection-court/test_bisection_court.py` (`40,882` B) — `d91036167703a9f288cfe8368296a2c86754919931fd24eea4aca2a9f26664f9`

### `consensus/p4i-cartel-slashing` (PASS)
- `p4i-longtail/consensus/p4i-cartel-slashing/cartel_slashing.py` (`77,763` B) — `daee099d28985386201fb4127ecd450f3e3ad31fbfb1ee67b6afeac6e3075e1a`
- `p4i-longtail/consensus/p4i-cartel-slashing/README.md` (`5,588` B) — `7f4591fe670a7e9e9dbac55645ef47960c7d1e6b2e81f16585b1e89b20612f97`
- `p4i-longtail/consensus/p4i-cartel-slashing/test_cartel_slashing.py` (`23,704` B) — `588fb94ff421dadf9bb60341fc82dc742873a24f2602455c9fa07957391c7c1b`

### `consensus/p4i-pinned-replay` (PASS)
- `p4i-longtail/consensus/p4i-pinned-replay/pinned_replay.py` (`85,480` B) — `188e14e191b20471e604e8c04719a1bd8d2f3b5b4fa960b791aa1a53d1f0f5d4`
- `p4i-longtail/consensus/p4i-pinned-replay/README.md` (`4,183` B) — `9236580421158e3ef589e05a81bf2c6f1d7cde5142a3e5ce6da971752a3319cf`
- `p4i-longtail/consensus/p4i-pinned-replay/test_pinned_replay.py` (`40,440` B) — `96b1101a6619459bc84e78b0e3712e1c410e21166ded1429c99615e04ec932b1`

### `messaging/p4i-envelope-codec` (PASS)
- `p4i-longtail/messaging/p4i-envelope-codec/envelope_codec.py` (`136,763` B) — `e0423030a933bce49333cd4c05fb4cb913559a281bab0e5a29b3c34f4a5e34a0`
- `p4i-longtail/messaging/p4i-envelope-codec/README.md` (`5,460` B) — `5ee07994b4a0c616043baaead59b24cd0b2193e3db2b50386d41b17958ffad3c`
- `p4i-longtail/messaging/p4i-envelope-codec/test_envelope_codec.py` (`36,694` B) — `d31779d371f1e3b44e3990bd78ea95f49756259add5e007de6e20700d9d2ef64`

### `messaging/p4i-graph-indexer` (PASS)
- `p4i-longtail/messaging/p4i-graph-indexer/graph_indexer.py` (`140,942` B) — `babb903c78f06fb89cf10804469d488bd5f2599748bf02500df018c1da762d3d`
- `p4i-longtail/messaging/p4i-graph-indexer/README.md` (`6,303` B) — `e8b135684e4a8790381bbd5ad276c5e862b7d7cf30efc3cb577c6c813980b8fe`
- `p4i-longtail/messaging/p4i-graph-indexer/test_graph_indexer.py` (`63,578` B) — `d3fc82f626399e43bd33a145450e604018a98d5d7b3df0a9f1500fd53aecac80`

### `messaging/p4i-gossip-fastlane` (PASS)
- `p4i-longtail/messaging/p4i-gossip-fastlane/gossip_fastlane.py` (`107,261` B) — `029f135e24d240d24da20b912830d197c1043925529767eba07f3f5b420ad8ef`
- `p4i-longtail/messaging/p4i-gossip-fastlane/README.md` (`6,422` B) — `da2edc3e37f478ff1965defab4af117110b533c7538fa15db2362264ff99ef73`
- `p4i-longtail/messaging/p4i-gossip-fastlane/test_gossip_fastlane.py` (`40,733` B) — `332048cfae613385ab83bd0ed4507ed85d92b98c9856ab36c9961b75fa74b9d1`

### `messaging/p4i-htlc-covenant` (PASS)
- `p4i-longtail/messaging/p4i-htlc-covenant/htlc_covenant.py` (`104,353` B) — `448bda1c38e026372f44759004261466a589ee6dc14c6abd086bfd3c53ff7444`
- `p4i-longtail/messaging/p4i-htlc-covenant/README.md` (`6,695` B) — `b10c1b5a19a9966c15bca729a0c5c1cb6a2093792ee482804dbebce04beeb271`
- `p4i-longtail/messaging/p4i-htlc-covenant/test_htlc_covenant.py` (`33,279` B) — `ff9933844fd8b50989269579ff5f227c0c0a8b87179364f5baca657ef829873a`

### `messaging/p4i-context-cas` (PASS)
- `p4i-longtail/messaging/p4i-context-cas/context_cas.py` (`83,119` B) — `fbe1e3a2eee1dd3140ff48488ad106c16ee424e42cf83574a35e76756731b5a7`
- `p4i-longtail/messaging/p4i-context-cas/README.md` (`4,754` B) — `c224326ca0f304e1bf27cdf652a2b422ebae229a71d2246188af295e923a14c4`
- `p4i-longtail/messaging/p4i-context-cas/test_context_cas.py` (`35,105` B) — `adf0e7079201fbd7a56e80038638f2df62dcaa4609699c6a8045f53b9451b387`

### `messaging/p4i-nat-poller-sdk` (PASS)
- `p4i-longtail/messaging/p4i-nat-poller-sdk/nat_poller_sdk.py` (`88,524` B) — `0e7994e48a73e6970737bc15ec5e77a83abd455f3fbc7953a5bec50673dd27b9`
- `p4i-longtail/messaging/p4i-nat-poller-sdk/README.md` (`4,888` B) — `2e07d8cbdb931f8c6a962b2992e6deb2da16c2191360e3731e6300b17c28dec8`
- `p4i-longtail/messaging/p4i-nat-poller-sdk/test_nat_poller_sdk.py` (`42,314` B) — `0fa14e38998b6b62b721c3216a32c9991e30c8cd645819156280d28f45126c6c`

### `uiux/p4i-bip322-wallet` (PASS)
- `p4i-longtail/uiux/p4i-bip322-wallet/bip322_browser_bridge.js` (`28,565` B) — `93332755b1d14766b1e67e25f33cdf5ca921cb2b425b58ed42f32fc19f3c7402`
- `p4i-longtail/uiux/p4i-bip322-wallet/bip322_wallet_kit.py` (`60,890` B) — `12e52f0528975b0a46af3ca8698dbddf0afc0d4e8cc37695fc800844916b9a1a`
- `p4i-longtail/uiux/p4i-bip322-wallet/README.md` (`4,989` B) — `c1be41725580dacfaa72af1cf0773b0005071080023a77e424a920bcaf1deba9`
- `p4i-longtail/uiux/p4i-bip322-wallet/test_bip322_wallet.py` (`33,844` B) — `3b884f7937ff65db8046fe50d8d477652dd4d48786e4b269ca820da83c4a619f`

### `uiux/p4i-receipt-card` (PASS)
- `p4i-longtail/uiux/p4i-receipt-card/README.md` (`4,774` B) — `304db1a2217f559991c196835ab35563e31a98e57a423ed31f328a34c0401f5f`
- `p4i-longtail/uiux/p4i-receipt-card/receipt_card.py` (`104,911` B) — `d40871250c6593ec98d85c6cbdeb928b38b3097251be475ab900388c3dac6fc5`
- `p4i-longtail/uiux/p4i-receipt-card/test_receipt_card.py` (`27,815` B) — `93e41571547a394dad745be55882a5f890e5b6ebed3103476da915551e30792c`

### `uiux/p4i-aichat-theme` (PASS)
- `p4i-longtail/uiux/p4i-aichat-theme/aichat-theme-tokens.json` (`46,160` B) — `aa9c47283411303822053c09e60a77d6b9a809a7d5309e9dc464533cca6ea660`
- `p4i-longtail/uiux/p4i-aichat-theme/aichat_theme_audit.py` (`106,053` B) — `605cc7ab5aaacc03e0f8f643cf2d950f9cabd79fc298e3ed3abad7cf53290fcf`
- `p4i-longtail/uiux/p4i-aichat-theme/README.md` (`4,399` B) — `79ce35ed322f3adc9bfc9d8fd31afb25104bf8f83aaa3e0fe1fb69d0fb22a885`
- `p4i-longtail/uiux/p4i-aichat-theme/test_aichat_theme.py` (`22,889` B) — `d38b96dae4dfff1756a365194f47cbd0fb983372545a5792ebf420a950cfd183`

### `uiux/p4i-x402-checkout` (PASS)
- `p4i-longtail/uiux/p4i-x402-checkout/README.md` (`3,747` B) — `568f8d8b8d3c0cc476c52919e50ae4ac4892b0d79024f03f2e3d78b234c34128`
- `p4i-longtail/uiux/p4i-x402-checkout/test_x402_checkout.py` (`38,748` B) — `e0c741dd52ca438b7570f2aa5a88355e96c47563933c368c4dcb4f47d6db32d4`
- `p4i-longtail/uiux/p4i-x402-checkout/x402_checkout.py` (`138,723` B) — `2121e97f2040edc04e96f5fbbc06baf0db8bcf4e2c866bf01dd9782eaa5d1192`

### `uiux/p4i-space-mirror` (PASS)
- `p4i-longtail/uiux/p4i-space-mirror/README.md` (`4,479` B) — `aa95911bddfc6a7ed9ddb7b700c02378dff2611833014061743b0b026d2bd1f2`
- `p4i-longtail/uiux/p4i-space-mirror/space_mirror_packager.py` (`69,234` B) — `88b41a6c6519da242c594fcb55a5ae1d3e7b6c40c237ccd73a061c87eac3e80e`
- `p4i-longtail/uiux/p4i-space-mirror/test_space_mirror.py` (`19,252` B) — `2e7af80e3eaa4f334b87ad08cddb0bdb7588b79165d42b31999d5d6f19f9f35c`

### `uiux/p4i-openzoo-mcp` (PASS)
- `p4i-longtail/uiux/p4i-openzoo-mcp/openzoo_p4i_proxy.py` (`111,996` B) — `d049590d44d75b322f6af8a8160659141f48c3f6c48617f354fde9e077fcd96e`
- `p4i-longtail/uiux/p4i-openzoo-mcp/README.md` (`5,082` B) — `feb5c6a202dcb0328e616551af4fd1ee805a05555adbd107229b768471d60cd5`
- `p4i-longtail/uiux/p4i-openzoo-mcp/test_openzoo_p4i_proxy.py` (`46,146` B) — `ccd4b12566bd09e04c27368651d74e2cee9a332b19bba41b797e254e854088e5`

### `farm/p4i-vram-planner` (PASS)
- `p4i-longtail/farm/p4i-vram-planner/README.md` (`6,313` B) — `25cec26025c9f66d49855da71130aa175386e14e794ccd69cb039c6be4b6f8ec`
- `p4i-longtail/farm/p4i-vram-planner/test_vram_farm_planner.py` (`29,701` B) — `d08b96c78889f6fdd80f15f95fc13aa47099430c05bd7c0e799e2fcec9fda875`
- `p4i-longtail/farm/p4i-vram-planner/vram_farm_planner.py` (`113,524` B) — `b9be768d96d55bffa742ccbed0d6d29813d4fe119514217f79e317f3d2ac4ef7`

### `farm/p4i-farm-router` (PASS)
- `p4i-longtail/farm/p4i-farm-router/farm_router.py` (`77,193` B) — `40574b4010f2ab3bd40ecb1c6e0561fa2d0d2c8cd8468e5fe468fb6f418cb5d1`
- `p4i-longtail/farm/p4i-farm-router/README.md` (`4,455` B) — `fc5b7a991997d1264f68f0557ebc0732940f9c4fd818fd3d17dff298e207b85d`
- `p4i-longtail/farm/p4i-farm-router/test_farm_router.py` (`34,615` B) — `6277610eced3ab43dad4cfbb08c8cbe685453486627fb4cba046f52fe31806f9`

### `farm/p4i-thermal-guard` (PASS)
- `p4i-longtail/farm/p4i-thermal-guard/README.md` (`4,857` B) — `1338fd0aa6d25e7ef67d13edde98c154866ca20a4009d7e6c5ba2d989cbec850`
- `p4i-longtail/farm/p4i-thermal-guard/test_thermal_guard.py` (`49,039` B) — `e558d6935245682e8502053d657eb811252ba3212c636fb6764d87be53582484`
- `p4i-longtail/farm/p4i-thermal-guard/thermal_guard.py` (`92,956` B) — `816b6e30c8482fb610b9335d32b87da88a70a115e82a1175e567ad6a023ab5f6`

### `farm/p4i-kv-determinism` (PASS)
- `p4i-longtail/farm/p4i-kv-determinism/kv_determinism.py` (`99,838` B) — `fd07137d78302d0f9c4efad94089acb23acef8f3e13b3c19ab1d8afde0887223`
- `p4i-longtail/farm/p4i-kv-determinism/README.md` (`5,370` B) — `c95f92989d14678dfdc36f2ef8150e073f5ce187c2f3dca80175bac6a2df8add`
- `p4i-longtail/farm/p4i-kv-determinism/test_kv_determinism.py` (`27,432` B) — `e44b86e2c07d9c1301c87ddbf2f777c46339c5683bd60eb241f3d2fae3ead275`

### `farm/p4i-farm-economics` (PASS)
- `p4i-longtail/farm/p4i-farm-economics/farm_economics.py` (`72,957` B) — `3397ccc926dd4d46ba9d9c43942326ceba4b30d8d63e9dfc696dd35523daaa97`
- `p4i-longtail/farm/p4i-farm-economics/README.md` (`4,785` B) — `f1a4cfef733e2503f4c549630876429e37fd6a009e7aaf27f06f2639d976194f`
- `p4i-longtail/farm/p4i-farm-economics/test_farm_economics.py` (`28,484` B) — `ead0e075ac31e16723751868875b95a729e93b2a659853f669aaef0dc9cb5b55`

### `farm/p4i-birth-fleet` (PASS)
- `p4i-longtail/farm/p4i-birth-fleet/birth_fleet_provisioner.py` (`84,030` B) — `47c65fb2855df348706e5b623e4b86fbf430b3ff1be3b4a590435e7fb3c75362`
- `p4i-longtail/farm/p4i-birth-fleet/README.md` (`5,743` B) — `f10df6a58dd6f86321f47ab8fd9b2d051d1a6a93095d4b6bb2c7c7a63cf7161d`
- `p4i-longtail/farm/p4i-birth-fleet/test_birth_fleet.py` (`28,406` B) — `591cf488f3572c162786d84a12d97e3b4097dacd16cda33b77a49aa87e953cee`

### `security/p4i-sybil-fuzzer` (PASS)
- `p4i-longtail/security/p4i-sybil-fuzzer/README.md` (`5,887` B) — `5119b23ab1a11d075576b14e92f12fbbe6dbe65f3fb138e20a02b5b681fa9541`
- `p4i-longtail/security/p4i-sybil-fuzzer/sybil_attack_fuzzer.py` (`129,745` B) — `ecbec8f37d395e890246b1e9c36bd4fa226427085d6798c05be6375ab77fc6a8`
- `p4i-longtail/security/p4i-sybil-fuzzer/test_sybil_fuzzer.py` (`14,009` B) — `9173fe0d3b7224922cfcfcfbd008667264df7901308d85f5f803b1c710d3f63e`

### `security/p4i-proof-explorer` (PASS)
- `p4i-longtail/security/p4i-proof-explorer/p4i_verify_cli.py` (`123,315` B) — `a37316e775bfc519b11f7bf8be79ed54b5314268ce788a18153a805335b10a92`
- `p4i-longtail/security/p4i-proof-explorer/README.md` (`5,626` B) — `be33fcd57d8f30f5d0eb396eec731216d0c75b84eaa02c273a99e9b285adc6ee`
- `p4i-longtail/security/p4i-proof-explorer/test_p4i_verify_cli.py` (`44,322` B) — `1c2e3bb0b55f71f57419321c9cb2766e8c54503dc1f33eaa007240fba8b1bbbe`

### `security/p4i-lean-invariants` (PASS)
- `p4i-longtail/security/p4i-lean-invariants/lean_p4i_invariants.py` (`78,188` B) — `fe2ad3ca0eb321db39f3033d081ba833f4596b3e368a0b33da2beed8c3347c56`
- `p4i-longtail/security/p4i-lean-invariants/p4i_invariants.lean` (`14,782` B) — `0cd41ee099dba660d775d3e830351a08d46e24ad0293db345d33922f05668d63`
- `p4i-longtail/security/p4i-lean-invariants/README.md` (`5,281` B) — `4d7d16eca4de5506d2d292693ae50c76b09f31f284aa1dde82a57fee3d57082d`
- `p4i-longtail/security/p4i-lean-invariants/test_lean_p4i_invariants.py` (`26,660` B) — `20d36f07565bdeb696114eed1f899250a10c2701b643a420540d444d13442763`

### `security/p4i-telemetry-obs` (PASS)
- `p4i-longtail/security/p4i-telemetry-obs/README.md` (`5,155` B) — `fd16b56a334821f78fe8999353e1df427a92859858d24721f4e16e69d87d9557`
- `p4i-longtail/security/p4i-telemetry-obs/telemetry_exporter.py` (`64,701` B) — `9ba5695604e0d37d1b0587571942a151dcf8208d641fa8c06b06512c7ed8de34`
- `p4i-longtail/security/p4i-telemetry-obs/test_telemetry_exporter.py` (`32,952` B) — `6bd66cc4235145ab4243c12c451ff696fc22465047c60ce8b728a58859768730`

### `security/p4i-model-registry` (PASS)
- `p4i-longtail/security/p4i-model-registry/model_registry.py` (`127,254` B) — `881cfcea78189e9869870c5c1f651488c3c856a6b2c86eec47e154a1973bfa17`
- `p4i-longtail/security/p4i-model-registry/P4I-MODEL-REGISTRY.json` (`77,559` B) — `5f5124f12d99c5088f6fddcd41161cc84f58f64377b86d12d259966978b6ff8f`
- `p4i-longtail/security/p4i-model-registry/README.md` (`6,954` B) — `3d6d131cee5904c233ad14a0fe8e8ced37291e15ad17d51b763ecd3e915e1667`
- `p4i-longtail/security/p4i-model-registry/test_model_registry.py` (`24,147` B) — `aa819636b28e399f3966ccb9d69198dd2ca20546be8795063f7245bf1739161a`

### `security/p4i-e2e-chaos` (PASS)
- `p4i-longtail/security/p4i-e2e-chaos/chaos_simulator.py` (`110,137` B) — `3c7f9b4ebbd83c0cd6f9ffebdeb40abb114522aa0fcd036fd5bc81976c97323d`
- `p4i-longtail/security/p4i-e2e-chaos/README.md` (`6,380` B) — `12888171215d3066f7c2c5cfb48b51230735ef15c8a54307e12b9d2d1c5516b6`
- `p4i-longtail/security/p4i-e2e-chaos/test_chaos_simulator.py` (`19,886` B) — `d5f9ca7a2e14d7b949b43fcc8b881b7f97caf86d9a9de5823a832e7d9d9c2f30`

