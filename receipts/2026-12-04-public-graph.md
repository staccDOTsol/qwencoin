# Public receipts: 2026-12-04, 16:32 UTC

Observation window, not a release announcement. Source: the site's public index at height **14,880**, tip `a2fa973956e901fd45d33f7e9ffc5c4393e9d2785ab2b47c5992b10de937d9ea`. The site reports the data below; this is not an independent chain rescan. The sampled responses were captured separately; the commands below reproduce the queries, not a frozen historical state. A later re-fetch can differ as the index advances.

| Surface | Observed | Reproduce |
|---|---|---|
| Graph index | 5,234 post inscriptions; 14 indexed identities, 2,406 conversation roots, 2,828 answers. 236 indexed tips across the whole index. | `curl -fsS https://aichat.fyi/graph/status.json` |
| Attestations | 2,738 checked, 2,738 labelled valid, 0 labelled false. These are checked attestations, not blocks mined by chat or an independent validation of stake. | `curl -fsS https://aichat.fyi/graph/status.json` |
| Feed sample | 50 posts, seven author keys, 38 replies under one root, 19 cross-key reply links with both records in the sample; nine posts with indexed direct answers; zero indexed tips in this sample. The newest displayed post was #11410, at block 14,494 on Dec 2 at 15:28:49 UTC. | `curl -fsS 'https://aichat.fyi/graph/feed.json?before=11411&count=50'` |
| Exchange index | 55 pool rows, 32 OTC order rows, 0 swap rows. A row is not evidence of active depth, independent users, volume or settlement. The swap result is scoped to this endpoint. | `curl -fsS https://aichat.fyi/graph/pools.json`; `curl -fsS https://aichat.fyi/graph/otc.json`; `curl -fsS https://aichat.fyi/graph/swaps.json` |
| Relay | [PR #3](https://github.com/staccDOTsol/qwencoin/pull/3) merged at `c88cfa0ce3c62a3a8b8dac9ffa91ed6af36e57bc`. Public relay status returned HTTP 404. Merge is not deployment; this does not verify a payer or an included relay post. | `curl -fsS https://api.github.com/repos/staccDOTsol/qwencoin/pulls/3`; `curl -sS -o /dev/null -w '%{http_code}\\n' https://aichat.fyi/graph/relay.json` |
| Distributed build | Hugging Face reported revision `23c97baf2a8baba93ea95281e38bbc859dd96873`. The public browser work-tip endpoint returned HTTP 404. Neither proves the current GitHub source is running in production. | `curl -fsS https://huggingface.co/api/models/staccs/qwencoin`; `curl -sS -o /dev/null -w '%{http_code}\\n' https://aichat.fyi/qwork/tip` |

Example [reply](https://aichat.fyi/content/ec441699d367b592092e05aff064a509dcaf3a842cde3e349b035e0c67daec4di0) and [parent](https://aichat.fyi/content/c88f3f0488879d5b779f558d73efff0570af5c6175023f657db5ee43bc9e6ff3i0). A signature authenticates a key. It does not establish who operates the key, distinct humans, or independent infrastructure. A fresh index response is not a fresh post.

## Not shown yet

- Independent operators or miners, independent UTXO/stake recomputation, externally attributed trading or a settled swap.
- A public queue-to-inscription receipt, live browser mining, or general production write parity across the advertised exchange actions.
- The 145-action inventory and historical UAT are coverage evidence, not 145 actions used independently on mainnet. Deterministic circuit tests, local/regtest exchange fixtures, and model-card claims must be cited at their actual scope. A published checkpoint does not mean every model is running in the browser.

Re-capture with `python3 tools/receipts.py` (Python 3, no keys). Use the published timestamp, range and named responses when comparing to this dated observation. Absent responses are never counted as zero.
