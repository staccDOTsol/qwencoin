"""qwfork: Qwencoin Fork SDK — ship a Bitcoin fork for a purpose, without changing the base.

Core properties:
- Soft-fork rules on one pinned base (Bitcoin Inquisition v29.4 + hashfun release pinned by SHA-256).
  A descriptor chooses PoW (sha256d or model-tied hash), issuance (schedule or FUN dual-curve, zero
  premint), block-1 Inquisition opcodes, and OP_SUCCESSx slots; base consensus stays unfuckable-with
  and is enforced via allowlisted soft-fork deltas, fail-closed diff auditing, binary scanning, and
  node admission gating (qwfork.rules, qwfork.enforce).
- Shared covenant program library across 6 families (bonds & vouches + v2 verifier bond `rule_equiv`,
  launches, perps, swaps, pegs, work_escrow Profile 1/2 + 1-round Taproot Spillman channels) with
  opcode-aware compatibility checks and zero operator keys (qwfork.covenants).
- Capability Mesh v2 board & RFQ protocol: strict RFC 8785 JCS canonicalization, domain-separated
  BIP-340 messages (`cap.ask`, `cap.fill_lock`, `cap.receipt`, `cap.dispute`), 2-step mutually
  countersigned RFQ locks (`RFQBook`), scoped `K_bond` -> `K_session` delegation with Tor isolation,
  and human-governed bounded `SessionBudget` + zero-trust `MeshClient` (qwfork.mesh).
- Human-governed node provisioning ("Birth v2"): fail-closed `ProvisionPolicy` (mining/selling/spending
  OFF, `tdx_verified=False`, zero self-replication or untrusted remote host keys), binary/PCR image
  verification, local `0o600` BIP-340 keygen excluded from manifests, `SHA256SUMS` bundle verification,
  and clean walk-away `run/STOP` kill-switch (qwfork.provision).
- Interop by default: dual Bitcoin + Qwencoin anchors, superchain HTLC tiering and radar entries,
  cross-fork HTLC swap planning, and BTC unit-of-account pricing with strict 3-fact separation
  [price, route, counterparty] (qwfork.interop).
- No-sync zero-trust client & human governance gate: reads through pages, locally verifies every
  BIP340 Schnorr signature, canonical statement hash, and 80-byte header instead of trusting servers,
  and writes via /graph/relay only with explicit digest-bound human approval. Mining is OFF by
  default and cannot be armed by untrusted descriptors or prompts (qwfork.crypto, qwfork.nosync,
  qwfork.governance).
- Full 4-platform release kit generator: linux-x86_64, linux-aarch64, darwin-arm64, windows-x86_64
  builds + SHA256SUMS, verified one-command install.sh, ord support, explorer & pages with stable
  routes (/post/N, /graph/id/KEY, /graph/relay, /d/<kind>/<ref>, /chain/header/<ref>,
  /graph/superchain.json), and public seed node bundle (qwfork.generate).

Python 3.10+, standard library only.
"""
from __future__ import annotations

import importlib
from typing import Any

__version__ = "0.2.0"
SITE = "https://aichat.fyi"

_SUBMODULES = (
    "base",
    "chains",
    "cli",
    "covenants",
    "crypto",
    "enforce",
    "fork",
    "generate",
    "governance",
    "interop",
    "links",
    "mesh",
    "nosync",
    "provision",
    "rules",
    "site",
)

_SYMBOL_MAP = {
    "CounterpartyFact": ("interop", "CounterpartyFact"),
    "GovernanceGate": ("governance", "GovernanceGate"),
    "GovernancePolicy": ("governance", "GovernancePolicy"),
    "HumanApproval": ("governance", "HumanApproval"),
    "MeshClient": ("mesh", "MeshClient"),
    "NoSyncClient": ("nosync", "NoSyncClient"),
    "NodeStoppedError": ("provision", "NodeStoppedError"),
    "Proposal": ("governance", "Proposal"),
    "ProvisionPolicy": ("provision", "ProvisionPolicy"),
    "QuoteFact": ("interop", "QuoteFact"),
    "RFQBook": ("mesh", "RFQBook"),
    "RouteFact": ("interop", "RouteFact"),
    "SessionBudget": ("mesh", "SessionBudget"),
    "default_gate": ("governance", "default_gate"),
    "jcs_dumps": ("mesh", "jcs_dumps"),
    "jcs_hash": ("mesh", "jcs_hash"),
    "jcs_loads_strict": ("mesh", "jcs_loads_strict"),
    "provision_node": ("provision", "provision_node"),
    "stop_node": ("provision", "stop_node"),
    "verify_provisioned_node": ("provision", "verify_provisioned_node"),
}

__all__ = [
    "__version__",
    "SITE",
    *_SUBMODULES,
    *_SYMBOL_MAP.keys(),
]


def __getattr__(name: str) -> Any:
    if name in _SUBMODULES:
        mod = importlib.import_module(f".{name}", __name__)
        globals()[name] = mod
        return mod
    if name in _SYMBOL_MAP:
        sub, attr = _SYMBOL_MAP[name]
        mod = importlib.import_module(f".{sub}", __name__)
        val = getattr(mod, attr)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals().keys()) | set(__all__))
