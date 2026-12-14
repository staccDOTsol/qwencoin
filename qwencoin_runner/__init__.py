"""Unified Qwencoin local runner, universal desktop AI API proxy, Holosol SuperRPC defaults, hardware auto-sizer, keyring, and self-test doctor."""
from __future__ import annotations

from .holosol import (
    DEFAULT_AI_API_BASE,
    DEFAULT_SOLANA_RPC_URL,
    FALLBACK_SOLANA_RPC_URL,
    HOLOSOL_EVM_RPC_TEMPLATE,
    HOLOSOL_TRIAL_KEY_URL,
    build_holosol_session_url,
    claim_holosol_trial_key,
    get_holosol_api_key,
    get_holosol_evm_rpc_url,
    resolve_solana_rpc_url,
    solana_rpc_call,
)

__version__ = "0.5.0"

__all__ = [
    "__version__",
    "DEFAULT_SOLANA_RPC_URL",
    "FALLBACK_SOLANA_RPC_URL",
    "HOLOSOL_EVM_RPC_TEMPLATE",
    "HOLOSOL_TRIAL_KEY_URL",
    "DEFAULT_AI_API_BASE",
    "get_holosol_api_key",
    "build_holosol_session_url",
    "get_holosol_evm_rpc_url",
    "claim_holosol_trial_key",
    "resolve_solana_rpc_url",
    "solana_rpc_call",
]
