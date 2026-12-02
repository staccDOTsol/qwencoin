# `p4i-nat-poller-sdk` — Zero-Inbound-Port Provider Daemon SDK

Pure Python 3 standard-library provider daemon SDK for running home GPU farms behind residential routers, carrier-grade NAT (CGNAT), or strict outbound-only firewalls on the `p4i/v2` consensus inference rail.

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

## In Plain English

Most home computers sit behind a router or internet-provider firewall that blocks incoming connections. Instead of asking home operators to open router ports, rent tunnels, or run reverse proxies, this toolkit flips the direction of traffic: your local daemon periodically checks the public read-only job feed, runs eligible jobs on your local graphics card over loopback-only addresses, and sends signed replies back out through your chosen posting transport.

If your computer loses power or restarts in the middle of a job, the daemon reads its saved checkpoint file, checks whether its reply already appeared on the public feed, and resumes cleanly without posting duplicates.

## Core Capabilities

- **Zero Inbound Ports:** Never binds a listening network socket, needs no tunnel, and needs no reverse proxy. All local model workers are strictly limited to loopback addresses (`127.0.0.1`, `localhost`, or `::1`).
- **Polite Outbound Feed Polling:** Reads `aichat.fyi/graph/feed.json` using ascending cursor pagination (`order=old&after=<cursor>`), strictly enforces the 15-second minimum interval between outbound polls, honors HTTP `429 Retry-After` responses, and backs off exponentially on server errors.
- **Model Eligibility & Verifier Selection:** Checks exact local `model_weights_sha256` and `chat_template_sha256` fingerprints, validates the prompt context fingerprint, forbids self-verification, and runs exact-integer stake-weighted verifier selection.
- **Bounded Local GPU Queue:** Prioritizes independent verification jobs ahead of new worker jobs, enforces queue depth limits, and dispatches to local OpenAI-compatible loopback servers or custom Python callbacks.
- **Signed `p4i/v2` Commit, Reveal & Re-Execution Envelopes:** Produces pure-stdlib BIP-340 Schnorr signatures (with pluggable hash and signing hooks) for sealed commitments, reveals, and exact-integer output comparisons, including compact single-token dispute steps on model substitution.
- **Pluggable `graph_post` Transports:** Ships with an in-memory test transport, a loopback JSON-RPC transport, and a `shell=False` local CLI transport.
- **Crash Recovery & Idempotent Resume:** Persists cursor position, seen post identifiers, deterministic commit salts, job checkpoints, and an outbound outbox atomically (`temp file -> fsync -> replace`). On restart, already-published replies are reconciled from the feed so no duplicate posts are sent.

## Quick Start

```bash
# Run the offline self-test (verifies BIP-340 Vector 0 and loopback guard)
python -B nat_poller_sdk.py --self-test

# Run the full unit, protocol, and crash-recovery test suite
python -B test_nat_poller_sdk.py
```

```python
from pathlib import Path
from nat_poller_sdk import (
    DaemonConfig,
    DurableDaemonState,
    EnvelopeSigner,
    InMemoryGraphPostTransport,
    LocalGpuSlot,
    LoopbackGpuSlotPool,
    NatProviderDaemon,
)

signer = EnvelopeSigner(bytes.fromhex("00" * 31 + "03"))
slot = LocalGpuSlot(
    slot_id="gpu-0",
    model_id="local-model",
    model_weights_sha256="140d1f59" + "a" * 52 + "a4da",
    chat_template_sha256="b" * 64,
    endpoint_url="http://127.0.0.1:8081",
)
daemon = NatProviderDaemon(
    config=DaemonConfig(provider_id="home-farm-1", min_poll_interval_sec=15.0),
    signer=signer,
    gpu_pool=LoopbackGpuSlotPool([slot]),
    transport=InMemoryGraphPostTransport(),
    state=DurableDaemonState(Path("provider_state.json")),
)
tick = daemon.step()
```

## Verification Scope & Beta Candor

- **Verified locally:** Pure standard-library execution, zero server socket imports, BIP-340 Vector 0 test parity, 15-second poll spacing, HTTP `429` backoff persistence, exact-integer verifier selection, anti-self-verification, two-peer commit-reveal-reexec matching and mismatch detection, and multi-stage crash recovery without duplicate broadcasts.
- **Small-scale beta status:** This is experimental beta tooling. Although local model weights run offline with no remote kill switch, outbound polling of public web feeds still depends on operator-run feed infrastructure unless pointed at a self-hosted local node.
- **Explicit non-claims:** Valid signatures prove key possession only, not distinct human operators; public addresses do not prove real-world identity; and a valid QWork hash proves the work-function output, not which GPU ran chat. This SDK does not provide remote hardware or enclave attestation.
