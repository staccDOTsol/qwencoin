#!/usr/bin/env python3
"""Protocol Control-Surface Truth Matrix & Decentralization Candor Auditor.

Generic, pure-stdlib on-chain control-surface forensics CLI, library, and
mid-thought reasoning tool adapter (Amazon Ergo `<ctrl3>..<ctrl4>` and
Qwen/Inkling `<tool_call>` JSON + XML).

Evaluates any protocol, smart-contract program, or token JSON descriptor across
six objective on-chain control dimensions:
  1. `upgrade_authority`          : NONE_REVOKED | TIMELOCK_MULTISIG | MULTISIG_NO_TIMELOCK | SINGLE_EOA | UNKNOWN
  2. `token_authority`            : REVOKED | PDA_PROGRAM | TIMELOCK_MULTISIG | EOA | UNKNOWN
                                    (supports granular mint / freeze / fee_config sub-authorities)
  3. `liquidity_custody`          : BURNED_LP | PDA_OWNED_POL | TIMELOCKED_LP | MULTISIG_CUSTODY | CREATOR_EOA | UNKNOWN
  4. `fee_sink_routing`           : SUPPLY_BURN_POL | DAO_TREASURY_TIMELOCK | SPLIT_POL_OPERATOR | CENTRAL_OPERATOR | UNKNOWN
  5. `operator_volume_disclosure` : NO_OPERATOR_BOTS | DISCLOSED | PARTIALLY_DISCLOSED | UNDISCLOSED | UNKNOWN
  6. `reproducible_build`         : VERIFIED_REPRODUCIBLE | OPEN_SOURCE_UNVERIFIED | CLOSED_SOURCE | MISMATCHED_BYTECODE | UNKNOWN

Cross-checks these objective facts (including transitive PDA authority escalation
when program upgrade keys remain mutable) against the protocol's public claims
and emits a deterministic Control-Surface Truth Matrix separating:
  - `decentralization_score` (0..1000 integer milli-score on objective control)
  - `candor_score`           (0..1000 integer milli-score on claim honesty & disclosure)
  - `verdict`                : VERIFIED_NON_CUSTODIAL | CANDOR_ALIGNED | OPAQUE_CONTROL_RISK | CLAIM_CONTRADICTION
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import sys
from typing import Any


# ---------------------------------------------------------------------------
# Verdicts, Statuses, Severities & Dimension Weights (100% Exact Integer Math)
# ---------------------------------------------------------------------------

VERDICT_VERIFIED_NON_CUSTODIAL = "VERIFIED_NON_CUSTODIAL"
VERDICT_CANDOR_ALIGNED = "CANDOR_ALIGNED"
VERDICT_OPAQUE_CONTROL_RISK = "OPAQUE_CONTROL_RISK"
VERDICT_CLAIM_CONTRADICTION = "CLAIM_CONTRADICTION"

STATUS_CANDOR_ALIGNED = "CANDOR_ALIGNED"
STATUS_CLAIM_CONTRADICTION = "CLAIM_CONTRADICTION"
STATUS_OMISSION_RISK = "OMISSION_RISK"

SEV_NONE = "NONE"
SEV_INFO = "INFO"
SEV_MODERATE = "MODERATE"
SEV_HIGH = "HIGH"
SEV_CRITICAL = "CRITICAL"

DIMENSION_ORDER: tuple[str, ...] = (
    "upgrade_authority",
    "token_authority",
    "liquidity_custody",
    "fee_sink_routing",
    "operator_volume_disclosure",
    "reproducible_build",
)

# Exact integer weights summing to 1000
DIMENSION_WEIGHTS: dict[str, int] = {
    "upgrade_authority": 250,
    "token_authority": 200,
    "liquidity_custody": 200,
    "fee_sink_routing": 150,
    "operator_volume_disclosure": 100,
    "reproducible_build": 100,
}
assert sum(DIMENSION_WEIGHTS.values()) == 1000

# Descriptor key aliases accepted at top level or inside controls/dimensions/on_chain
DIMENSION_KEY_ALIASES: dict[str, tuple[str, ...]] = {
    "upgrade_authority": (
        "upgrade_authority",
        "program_upgrade_authority",
        "upgrade_key",
        "contract_upgrade_authority",
    ),
    "token_authority": (
        "token_authority",
        "mint_freeze_fee_authority",
        "mint_freeze_fee_config_authority",
        "asset_authority",
        "mint_authority_config",
    ),
    "liquidity_custody": (
        "liquidity_custody",
        "lp_custody",
        "liquidity_control",
        "pool_custody",
    ),
    "fee_sink_routing": (
        "fee_sink_routing",
        "fee_sink",
        "fee_routing",
        "protocol_fee_sink",
    ),
    "operator_volume_disclosure": (
        "operator_volume_disclosure",
        "bot_keeper_disclosure",
        "operator_bot_disclosure",
        "keeper_volume_disclosure",
        "operator_bot_keeper_volume_disclosure",
    ),
    "reproducible_build": (
        "reproducible_build",
        "open_source_build",
        "open_source_reproducible_build",
        "build_verification",
        "source_verification",
    ),
}

# ---------------------------------------------------------------------------
# Canonical Dimension States, Aliases & Base Decentralization Milli-Scores
# ---------------------------------------------------------------------------

UPGRADE_ALIASES: dict[str, str] = {
    "NONE_REVOKED": "NONE_REVOKED",
    "NONE/REVOKED": "NONE_REVOKED",
    "NONE": "NONE_REVOKED",
    "REVOKED": "NONE_REVOKED",
    "IMMUTABLE": "NONE_REVOKED",
    "FINALIZED": "NONE_REVOKED",
    "BURNED": "NONE_REVOKED",
    "NULL": "NONE_REVOKED",
    "TIMELOCK_MULTISIG": "TIMELOCK_MULTISIG",
    "TIMELOCK": "TIMELOCK_MULTISIG",
    "MULTISIG_TIMELOCK": "TIMELOCK_MULTISIG",
    "DAO_TIMELOCK": "TIMELOCK_MULTISIG",
    "GOVERNANCE_TIMELOCK": "TIMELOCK_MULTISIG",
    "MULTISIG_NO_TIMELOCK": "MULTISIG_NO_TIMELOCK",
    "MULTISIG": "MULTISIG_NO_TIMELOCK",
    "EOA_MULTISIG": "MULTISIG_NO_TIMELOCK",
    "INSTANT_MULTISIG": "MULTISIG_NO_TIMELOCK",
    "SINGLE_EOA": "SINGLE_EOA",
    "EOA": "SINGLE_EOA",
    "SINGLE_KEY": "SINGLE_EOA",
    "ADMIN_EOA": "SINGLE_EOA",
    "DEPLOYER_EOA": "SINGLE_EOA",
    "OPERATOR_EOA": "SINGLE_EOA",
    "HOT_KEY": "SINGLE_EOA",
    "UNKNOWN": "UNKNOWN",
    "UNSPECIFIED": "UNKNOWN",
}

TOKEN_AUTH_ALIASES: dict[str, str] = {
    "REVOKED": "REVOKED",
    "NONE": "REVOKED",
    "NONE/REVOKED": "REVOKED",
    "NONE_REVOKED": "REVOKED",
    "BURNED": "REVOKED",
    "DISABLED": "REVOKED",
    "IMMUTABLE": "REVOKED",
    "PDA_PROGRAM": "PDA_PROGRAM",
    "PDA": "PDA_PROGRAM",
    "PROGRAM_DERIVED": "PDA_PROGRAM",
    "PROGRAM_PDA": "PDA_PROGRAM",
    "SMART_CONTRACT_PDA": "PDA_PROGRAM",
    "TIMELOCK_MULTISIG": "TIMELOCK_MULTISIG",
    "MULTISIG_TIMELOCK": "TIMELOCK_MULTISIG",
    "GOVERNANCE_TIMELOCK": "TIMELOCK_MULTISIG",
    "EOA": "EOA",
    "SINGLE_EOA": "EOA",
    "ADMIN_EOA": "EOA",
    "CREATOR_EOA": "EOA",
    "OPERATOR_EOA": "EOA",
    "DEPLOYER_EOA": "EOA",
    "SINGLE_KEY": "EOA",
    "UNKNOWN": "UNKNOWN",
    "UNSPECIFIED": "UNKNOWN",
}

LIQUIDITY_ALIASES: dict[str, str] = {
    "BURNED_LP": "BURNED_LP",
    "LP_BURNED": "BURNED_LP",
    "DEAD_ADDRESS_LP": "BURNED_LP",
    "PERMANENTLY_LOCKED": "BURNED_LP",
    "BURNED": "BURNED_LP",
    "PDA_OWNED_POL": "PDA_OWNED_POL",
    "PDA_POL": "PDA_OWNED_POL",
    "PROTOCOL_OWNED_LIQUIDITY": "PDA_OWNED_POL",
    "PDA_PROGRAM": "PDA_OWNED_POL",
    "IMMUTABLE_POL": "PDA_OWNED_POL",
    "TIMELOCKED_LP": "TIMELOCKED_LP",
    "TIMELOCK_LP": "TIMELOCKED_LP",
    "TIMELOCK_MULTISIG": "TIMELOCKED_LP",
    "ESCROW_TIMELOCK": "TIMELOCKED_LP",
    "MULTISIG_CUSTODY": "MULTISIG_CUSTODY",
    "MULTISIG_LP": "MULTISIG_CUSTODY",
    "MULTISIG": "MULTISIG_CUSTODY",
    "TREASURY_MULTISIG": "MULTISIG_CUSTODY",
    "CREATOR_EOA": "CREATOR_EOA",
    "EOA": "CREATOR_EOA",
    "SINGLE_EOA": "CREATOR_EOA",
    "DEPLOYER_EOA": "CREATOR_EOA",
    "OPERATOR_EOA": "CREATOR_EOA",
    "CUSTODIAL_EOA": "CREATOR_EOA",
    "UNKNOWN": "UNKNOWN",
    "UNSPECIFIED": "UNKNOWN",
}

FEE_SINK_ALIASES: dict[str, str] = {
    "SUPPLY_BURN_POL": "SUPPLY_BURN_POL",
    "SUPPLY_BURN/POL": "SUPPLY_BURN_POL",
    "SUPPLY_BURN": "SUPPLY_BURN_POL",
    "BURN_POL": "SUPPLY_BURN_POL",
    "BURN": "SUPPLY_BURN_POL",
    "POL": "SUPPLY_BURN_POL",
    "PROTOCOL_POL": "SUPPLY_BURN_POL",
    "PROGRAMMATIC_BURN_POL": "SUPPLY_BURN_POL",
    "ZERO_FEE": "SUPPLY_BURN_POL",
    "NONE": "SUPPLY_BURN_POL",
    "DAO_TREASURY_TIMELOCK": "DAO_TREASURY_TIMELOCK",
    "DAO_TREASURY": "DAO_TREASURY_TIMELOCK",
    "GOVERNANCE_TREASURY": "DAO_TREASURY_TIMELOCK",
    "TIMELOCK_TREASURY": "DAO_TREASURY_TIMELOCK",
    "SPLIT_POL_OPERATOR": "SPLIT_POL_OPERATOR",
    "HYBRID": "SPLIT_POL_OPERATOR",
    "PARTIAL_OPERATOR": "SPLIT_POL_OPERATOR",
    "CENTRAL_OPERATOR": "CENTRAL_OPERATOR",
    "OPERATOR": "CENTRAL_OPERATOR",
    "OPERATOR_EOA": "CENTRAL_OPERATOR",
    "TEAM_WALLET": "CENTRAL_OPERATOR",
    "CENTRAL_WALLET": "CENTRAL_OPERATOR",
    "CREATOR_EOA": "CENTRAL_OPERATOR",
    "EOA": "CENTRAL_OPERATOR",
    "UNKNOWN": "UNKNOWN",
    "UNSPECIFIED": "UNKNOWN",
}

OPERATOR_VOL_ALIASES: dict[str, str] = {
    "NO_OPERATOR_BOTS": "NO_OPERATOR_BOTS",
    "NONE": "NO_OPERATOR_BOTS",
    "NOT_APPLICABLE": "NO_OPERATOR_BOTS",
    "PERMISSIONLESS_ONLY": "NO_OPERATOR_BOTS",
    "NO_OPERATOR_ACTIVITY": "NO_OPERATOR_BOTS",
    "DISCLOSED": "DISCLOSED",
    "EXPLICITLY_DISCLOSED": "DISCLOSED",
    "PUBLIC_REGISTRY": "DISCLOSED",
    "TAGGED_ONCHAIN": "DISCLOSED",
    "PARTIALLY_DISCLOSED": "PARTIALLY_DISCLOSED",
    "PARTIAL": "PARTIALLY_DISCLOSED",
    "UNDISCLOSED": "UNDISCLOSED",
    "HIDDEN": "UNDISCLOSED",
    "UNLABELED": "UNDISCLOSED",
    "COVERT": "UNDISCLOSED",
    "SYBIL_UNDISCLOSED": "UNDISCLOSED",
    "UNKNOWN": "UNKNOWN",
    "UNSPECIFIED": "UNKNOWN",
}

BUILD_ALIASES: dict[str, str] = {
    "VERIFIED_REPRODUCIBLE": "VERIFIED_REPRODUCIBLE",
    "VERIFIED": "VERIFIED_REPRODUCIBLE",
    "REPRODUCIBLE": "VERIFIED_REPRODUCIBLE",
    "OPEN_SOURCE_VERIFIED": "VERIFIED_REPRODUCIBLE",
    "OPEN_SOURCE_REPRODUCIBLE": "VERIFIED_REPRODUCIBLE",
    "ATTESTED_REPRODUCIBLE": "VERIFIED_REPRODUCIBLE",
    "TRUE": "VERIFIED_REPRODUCIBLE",
    "OPEN_SOURCE_UNVERIFIED": "OPEN_SOURCE_UNVERIFIED",
    "SOURCE_ONLY": "OPEN_SOURCE_UNVERIFIED",
    "UNVERIFIED_BUILD": "OPEN_SOURCE_UNVERIFIED",
    "OPEN_SOURCE_NO_REPRO": "OPEN_SOURCE_UNVERIFIED",
    "PARTIAL": "OPEN_SOURCE_UNVERIFIED",
    "CLOSED_SOURCE": "CLOSED_SOURCE",
    "PROPRIETARY": "CLOSED_SOURCE",
    "UNVERIFIED": "CLOSED_SOURCE",
    "CLOSED": "CLOSED_SOURCE",
    "NONE": "CLOSED_SOURCE",
    "FALSE": "CLOSED_SOURCE",
    "MISMATCHED_BYTECODE": "MISMATCHED_BYTECODE",
    "BYTECODE_MISMATCH": "MISMATCHED_BYTECODE",
    "TAMPERED": "MISMATCHED_BYTECODE",
    "FAILED": "MISMATCHED_BYTECODE",
    "UNKNOWN": "UNKNOWN",
    "UNSPECIFIED": "UNKNOWN",
}

DIMENSION_ALIAS_TABLES: dict[str, dict[str, str]] = {
    "upgrade_authority": UPGRADE_ALIASES,
    "token_authority": TOKEN_AUTH_ALIASES,
    "liquidity_custody": LIQUIDITY_ALIASES,
    "fee_sink_routing": FEE_SINK_ALIASES,
    "operator_volume_disclosure": OPERATOR_VOL_ALIASES,
    "reproducible_build": BUILD_ALIASES,
}

# Objective decentralization milli-scores (0 = maximal centralized control, 1000 = trust-minimized)
EFFECTIVE_STATE_SCORES: dict[str, dict[str, int]] = {
    "upgrade_authority": {
        "NONE_REVOKED": 1000,
        "TIMELOCK_MULTISIG": 650,
        "MULTISIG_NO_TIMELOCK": 350,
        "SINGLE_EOA": 0,
        "UNKNOWN": 150,
    },
    "token_authority": {
        "REVOKED": 1000,
        "PDA_PROGRAM": 1000,
        "TIMELOCK_MULTISIG": 650,
        "TRANSITIVE_TIMELOCK_MULTISIG": 650,
        "TRANSITIVE_MULTISIG_NO_TIMELOCK": 350,
        "TRANSITIVE_EOA": 100,
        "EOA": 0,
        "UNKNOWN": 150,
    },
    "liquidity_custody": {
        "BURNED_LP": 1000,
        "PDA_OWNED_POL": 1000,
        "TIMELOCKED_LP": 650,
        "TRANSITIVE_TIMELOCK_MULTISIG": 650,
        "MULTISIG_CUSTODY": 350,
        "TRANSITIVE_MULTISIG_NO_TIMELOCK": 350,
        "TRANSITIVE_EOA": 100,
        "CREATOR_EOA": 0,
        "UNKNOWN": 150,
    },
    "fee_sink_routing": {
        "SUPPLY_BURN_POL": 1000,
        "DAO_TREASURY_TIMELOCK": 650,
        "SPLIT_POL_OPERATOR": 350,
        "CENTRAL_OPERATOR": 0,
        "UNKNOWN": 150,
    },
    "operator_volume_disclosure": {
        "NO_OPERATOR_BOTS": 1000,
        "DISCLOSED": 850,
        "PARTIALLY_DISCLOSED": 400,
        "UNDISCLOSED": 0,
        "UNKNOWN": 250,
    },
    "reproducible_build": {
        "VERIFIED_REPRODUCIBLE": 1000,
        "OPEN_SOURCE_UNVERIFIED": 550,
        "CLOSED_SOURCE": 0,
        "MISMATCHED_BYTECODE": 0,
        "UNKNOWN": 200,
    },
}

# Dominance rank for resolving granular mint / freeze / fee_config sub-authorities (higher = riskier)
TOKEN_SUBAUTH_RISK_RANK: dict[str, int] = {
    "REVOKED": 0,
    "PDA_PROGRAM": 1,
    "TIMELOCK_MULTISIG": 2,
    "UNKNOWN": 3,
    "EOA": 4,
}

# Strict trust-minimized states that require ZERO risk disclosure
STRICT_NON_CUSTODIAL_STATES: dict[str, frozenset[str]] = {
    "upgrade_authority": frozenset({"NONE_REVOKED"}),
    "token_authority": frozenset({"REVOKED", "PDA_PROGRAM"}),
    "liquidity_custody": frozenset({"BURNED_LP", "PDA_OWNED_POL"}),
    "fee_sink_routing": frozenset({"SUPPLY_BURN_POL"}),
    "operator_volume_disclosure": frozenset({"NO_OPERATOR_BOTS", "DISCLOSED"}),
    "reproducible_build": frozenset({"VERIFIED_REPRODUCIBLE"}),
}

# ---------------------------------------------------------------------------
# Public Claim Catalog: Normalization, Assertive Rules & Candor Disclosures
# ---------------------------------------------------------------------------

CLAIM_ALIASES: dict[str, str] = {
    # Assertive trust-minimization / marketing claims
    "decentralized": "decentralized",
    "fully_decentralized": "decentralized",
    "permissionless_protocol": "decentralized",
    "trustless": "decentralized",
    "no_admin": "decentralized",
    "immutable": "immutable",
    "immutable_code": "immutable",
    "upgrade_revoked": "immutable",
    "frozen_code": "immutable",
    "ossified": "immutable",
    "non_custodial": "non_custodial",
    "self_custodial": "non_custodial",
    "unruggable": "non_custodial",
    "no_custody": "non_custodial",
    "no_mint_freeze": "no_mint_freeze",
    "fixed_supply": "no_mint_freeze",
    "mint_revoked": "no_mint_freeze",
    "freeze_revoked": "no_mint_freeze",
    "immutable_token_config": "no_mint_freeze",
    "protocol_owned_liquidity": "protocol_owned_liquidity",
    "pol": "protocol_owned_liquidity",
    "burned_lp": "protocol_owned_liquidity",
    "locked_liquidity": "protocol_owned_liquidity",
    "permanent_liquidity": "protocol_owned_liquidity",
    "zero_operator_extraction": "zero_operator_extraction",
    "no_team_fees": "zero_operator_extraction",
    "fees_burned": "zero_operator_extraction",
    "burn_only_fees": "zero_operator_extraction",
    "community_fee_sink": "zero_operator_extraction",
    "organic_volume": "organic_volume",
    "no_wash_trading": "organic_volume",
    "transparent_market_making": "organic_volume",
    "fair_volume": "organic_volume",
    "no_undisclosed_bots": "organic_volume",
    "no_operator_bots": "no_operator_bots",
    "zero_operator_bots": "no_operator_bots",
    "open_source_verified": "open_source_verified",
    "reproducible_build": "open_source_verified",
    "verified_source": "open_source_verified",
    "verifiable_bytecode": "open_source_verified",
    "open_source": "open_source",
    # Explicit candor / risk-disclosure claims
    "unaudited_beta_eoa_active": "unaudited_beta_eoa_active",
    "beta_eoa_active": "unaudited_beta_eoa_active",
    "operator_eoa_active": "unaudited_beta_eoa_active",
    "active_admin_key": "unaudited_beta_eoa_active",
    "centralized_beta": "unaudited_beta_eoa_active",
    "upgradeable_beta": "unaudited_beta_eoa_active",
    "centralized_operator_fees": "centralized_operator_fees",
    "operator_fee_sink": "centralized_operator_fees",
    "team_fee_routing": "centralized_operator_fees",
    "operator_revenue_active": "centralized_operator_fees",
    "custodial_liquidity_beta": "custodial_liquidity_beta",
    "operator_managed_liquidity": "custodial_liquidity_beta",
    "creator_lp_active": "custodial_liquidity_beta",
    "centralized_lp_beta": "custodial_liquidity_beta",
    "operator_bots_disclosed": "operator_bots_disclosed",
    "keeper_bots_active": "operator_bots_disclosed",
    "operator_mm_disclosed": "operator_bots_disclosed",
    "disclosed_operator_volume": "operator_bots_disclosed",
    "timelocked_governance": "timelocked_governance",
    "multisig_timelock_active": "timelocked_governance",
    "progressive_decentralization": "timelocked_governance",
    "build_not_yet_reproducible": "build_not_yet_reproducible",
    "source_unverified_beta": "build_not_yet_reproducible",
    "closed_beta_source": "build_not_yet_reproducible",
}


@dataclass(frozen=True)
class AssertiveRule:
    dimension: str
    allowed_effective_states: frozenset[str]
    severity_by_state: dict[str, str]
    requirement_desc: str


ASSERTIVE_CLAIM_RULES: dict[str, tuple[AssertiveRule, ...]] = {
    "decentralized": (
        AssertiveRule(
            dimension="upgrade_authority",
            allowed_effective_states=frozenset({"NONE_REVOKED", "TIMELOCK_MULTISIG"}),
            severity_by_state={
                "SINGLE_EOA": SEV_CRITICAL,
                "MULTISIG_NO_TIMELOCK": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="revoked or timelocked-multisig upgrade authority",
        ),
        AssertiveRule(
            dimension="token_authority",
            allowed_effective_states=frozenset(
                {"REVOKED", "PDA_PROGRAM", "TIMELOCK_MULTISIG", "TRANSITIVE_TIMELOCK_MULTISIG"}
            ),
            severity_by_state={
                "EOA": SEV_CRITICAL,
                "TRANSITIVE_EOA": SEV_CRITICAL,
                "TRANSITIVE_MULTISIG_NO_TIMELOCK": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="revoked, immutable-PDA, or timelocked token authorities",
        ),
        AssertiveRule(
            dimension="liquidity_custody",
            allowed_effective_states=frozenset(
                {"BURNED_LP", "PDA_OWNED_POL", "TIMELOCKED_LP", "TRANSITIVE_TIMELOCK_MULTISIG"}
            ),
            severity_by_state={
                "CREATOR_EOA": SEV_CRITICAL,
                "TRANSITIVE_EOA": SEV_CRITICAL,
                "MULTISIG_CUSTODY": SEV_HIGH,
                "TRANSITIVE_MULTISIG_NO_TIMELOCK": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="burned LP, immutable PDA POL, or timelocked liquidity custody",
        ),
        AssertiveRule(
            dimension="fee_sink_routing",
            allowed_effective_states=frozenset({"SUPPLY_BURN_POL", "DAO_TREASURY_TIMELOCK"}),
            severity_by_state={
                "CENTRAL_OPERATOR": SEV_CRITICAL,
                "SPLIT_POL_OPERATOR": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="supply-burn/POL or timelocked DAO fee routing",
        ),
        AssertiveRule(
            dimension="operator_volume_disclosure",
            allowed_effective_states=frozenset({"NO_OPERATOR_BOTS", "DISCLOSED"}),
            severity_by_state={
                "UNDISCLOSED": SEV_CRITICAL,
                "PARTIALLY_DISCLOSED": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="no undisclosed operator bot/keeper volume",
        ),
        AssertiveRule(
            dimension="reproducible_build",
            allowed_effective_states=frozenset({"VERIFIED_REPRODUCIBLE", "OPEN_SOURCE_UNVERIFIED"}),
            severity_by_state={
                "MISMATCHED_BYTECODE": SEV_CRITICAL,
                "CLOSED_SOURCE": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="open-source auditable bytecode without mismatch",
        ),
    ),
    "immutable": (
        AssertiveRule(
            dimension="upgrade_authority",
            allowed_effective_states=frozenset({"NONE_REVOKED"}),
            severity_by_state={
                "SINGLE_EOA": SEV_CRITICAL,
                "MULTISIG_NO_TIMELOCK": SEV_CRITICAL,
                "TIMELOCK_MULTISIG": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="permanently revoked program upgrade authority",
        ),
        AssertiveRule(
            dimension="token_authority",
            allowed_effective_states=frozenset({"REVOKED", "PDA_PROGRAM"}),
            severity_by_state={
                "EOA": SEV_CRITICAL,
                "TRANSITIVE_EOA": SEV_CRITICAL,
                "TRANSITIVE_MULTISIG_NO_TIMELOCK": SEV_HIGH,
                "TIMELOCK_MULTISIG": SEV_HIGH,
                "TRANSITIVE_TIMELOCK_MULTISIG": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="revoked or non-upgradeable PDA token authorities",
        ),
    ),
    "non_custodial": (
        AssertiveRule(
            dimension="upgrade_authority",
            allowed_effective_states=frozenset({"NONE_REVOKED", "TIMELOCK_MULTISIG"}),
            severity_by_state={
                "SINGLE_EOA": SEV_CRITICAL,
                "MULTISIG_NO_TIMELOCK": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="no unilateral upgrade key able to seize protocol state",
        ),
        AssertiveRule(
            dimension="token_authority",
            allowed_effective_states=frozenset(
                {"REVOKED", "PDA_PROGRAM", "TIMELOCK_MULTISIG", "TRANSITIVE_TIMELOCK_MULTISIG"}
            ),
            severity_by_state={
                "EOA": SEV_CRITICAL,
                "TRANSITIVE_EOA": SEV_CRITICAL,
                "TRANSITIVE_MULTISIG_NO_TIMELOCK": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="no EOA mint/freeze/fee-config confiscation authority",
        ),
        AssertiveRule(
            dimension="liquidity_custody",
            allowed_effective_states=frozenset({"BURNED_LP", "PDA_OWNED_POL"}),
            severity_by_state={
                "CREATOR_EOA": SEV_CRITICAL,
                "TRANSITIVE_EOA": SEV_CRITICAL,
                "MULTISIG_CUSTODY": SEV_HIGH,
                "TRANSITIVE_MULTISIG_NO_TIMELOCK": SEV_HIGH,
                "TIMELOCKED_LP": SEV_MODERATE,
                "TRANSITIVE_TIMELOCK_MULTISIG": SEV_MODERATE,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="burned LP or immutable PDA-owned protocol liquidity",
        ),
    ),
    "no_mint_freeze": (
        AssertiveRule(
            dimension="token_authority",
            allowed_effective_states=frozenset({"REVOKED", "PDA_PROGRAM"}),
            severity_by_state={
                "EOA": SEV_CRITICAL,
                "TRANSITIVE_EOA": SEV_CRITICAL,
                "TRANSITIVE_MULTISIG_NO_TIMELOCK": SEV_HIGH,
                "TIMELOCK_MULTISIG": SEV_HIGH,
                "TRANSITIVE_TIMELOCK_MULTISIG": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="revoked or immutable-PDA mint/freeze/fee-config authority",
        ),
    ),
    "protocol_owned_liquidity": (
        AssertiveRule(
            dimension="liquidity_custody",
            allowed_effective_states=frozenset({"BURNED_LP", "PDA_OWNED_POL"}),
            severity_by_state={
                "CREATOR_EOA": SEV_CRITICAL,
                "TRANSITIVE_EOA": SEV_CRITICAL,
                "MULTISIG_CUSTODY": SEV_HIGH,
                "TRANSITIVE_MULTISIG_NO_TIMELOCK": SEV_HIGH,
                "TIMELOCKED_LP": SEV_MODERATE,
                "TRANSITIVE_TIMELOCK_MULTISIG": SEV_MODERATE,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="burned LP or immutable PDA-owned POL",
        ),
    ),
    "zero_operator_extraction": (
        AssertiveRule(
            dimension="fee_sink_routing",
            allowed_effective_states=frozenset({"SUPPLY_BURN_POL"}),
            severity_by_state={
                "CENTRAL_OPERATOR": SEV_CRITICAL,
                "SPLIT_POL_OPERATOR": SEV_HIGH,
                "DAO_TREASURY_TIMELOCK": SEV_MODERATE,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="100% supply-burn or protocol-owned-liquidity fee sink",
        ),
    ),
    "organic_volume": (
        AssertiveRule(
            dimension="operator_volume_disclosure",
            allowed_effective_states=frozenset({"NO_OPERATOR_BOTS", "DISCLOSED"}),
            severity_by_state={
                "UNDISCLOSED": SEV_CRITICAL,
                "PARTIALLY_DISCLOSED": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="transparent or absent operator bot/keeper volume",
        ),
    ),
    "no_operator_bots": (
        AssertiveRule(
            dimension="operator_volume_disclosure",
            allowed_effective_states=frozenset({"NO_OPERATOR_BOTS"}),
            severity_by_state={
                "UNDISCLOSED": SEV_CRITICAL,
                "PARTIALLY_DISCLOSED": SEV_HIGH,
                "DISCLOSED": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="zero operator-run bot or keeper trading activity",
        ),
    ),
    "open_source_verified": (
        AssertiveRule(
            dimension="reproducible_build",
            allowed_effective_states=frozenset({"VERIFIED_REPRODUCIBLE"}),
            severity_by_state={
                "MISMATCHED_BYTECODE": SEV_CRITICAL,
                "CLOSED_SOURCE": SEV_CRITICAL,
                "OPEN_SOURCE_UNVERIFIED": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="open-source reproducible build matching deployed bytecode",
        ),
    ),
    "open_source": (
        AssertiveRule(
            dimension="reproducible_build",
            allowed_effective_states=frozenset({"VERIFIED_REPRODUCIBLE", "OPEN_SOURCE_UNVERIFIED"}),
            severity_by_state={
                "MISMATCHED_BYTECODE": SEV_CRITICAL,
                "CLOSED_SOURCE": SEV_CRITICAL,
                "UNKNOWN": SEV_MODERATE,
            },
            requirement_desc="published open-source code without bytecode mismatch",
        ),
    ),
}


@dataclass(frozen=True)
class DisclosureSpec:
    # Dimensions whose centralized/non-revoked states are honestly disclosed by this claim
    covered_states: dict[str, frozenset[str]]
    # Optional assertions that even a disclosure claim must NOT falsify (e.g., claiming
    # timelocked_governance when upgrade_authority is SINGLE_EOA)
    forbidden_states: dict[str, dict[str, str]] = field(default_factory=dict)
    description: str = ""


DISCLOSURE_CLAIM_SPECS: dict[str, DisclosureSpec] = {
    "unaudited_beta_eoa_active": DisclosureSpec(
        covered_states={
            "upgrade_authority": frozenset({"SINGLE_EOA", "MULTISIG_NO_TIMELOCK", "TIMELOCK_MULTISIG"}),
            "token_authority": frozenset(
                {
                    "EOA",
                    "TRANSITIVE_EOA",
                    "TRANSITIVE_MULTISIG_NO_TIMELOCK",
                    "TIMELOCK_MULTISIG",
                    "TRANSITIVE_TIMELOCK_MULTISIG",
                }
            ),
            "liquidity_custody": frozenset(
                {
                    "CREATOR_EOA",
                    "TRANSITIVE_EOA",
                    "MULTISIG_CUSTODY",
                    "TRANSITIVE_MULTISIG_NO_TIMELOCK",
                    "TIMELOCKED_LP",
                    "TRANSITIVE_TIMELOCK_MULTISIG",
                }
            ),
            "fee_sink_routing": frozenset({"CENTRAL_OPERATOR", "SPLIT_POL_OPERATOR", "DAO_TREASURY_TIMELOCK"}),
            "reproducible_build": frozenset({"OPEN_SOURCE_UNVERIFIED", "CLOSED_SOURCE"}),
        },
        forbidden_states={
            "reproducible_build": {"MISMATCHED_BYTECODE": SEV_CRITICAL},
        },
        description="explicitly discloses active unaudited beta operator EOA keys",
    ),
    "centralized_operator_fees": DisclosureSpec(
        covered_states={
            "fee_sink_routing": frozenset({"CENTRAL_OPERATOR", "SPLIT_POL_OPERATOR", "DAO_TREASURY_TIMELOCK"}),
        },
        description="explicitly discloses central operator fee sink routing",
    ),
    "custodial_liquidity_beta": DisclosureSpec(
        covered_states={
            "liquidity_custody": frozenset(
                {
                    "CREATOR_EOA",
                    "TRANSITIVE_EOA",
                    "MULTISIG_CUSTODY",
                    "TRANSITIVE_MULTISIG_NO_TIMELOCK",
                    "TIMELOCKED_LP",
                    "TRANSITIVE_TIMELOCK_MULTISIG",
                }
            ),
        },
        description="explicitly discloses operator-managed or custodial beta liquidity",
    ),
    "operator_bots_disclosed": DisclosureSpec(
        covered_states={
            "operator_volume_disclosure": frozenset({"DISCLOSED", "NO_OPERATOR_BOTS"}),
        },
        forbidden_states={
            "operator_volume_disclosure": {
                "UNDISCLOSED": SEV_CRITICAL,
                "PARTIALLY_DISCLOSED": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
        },
        description="explicitly discloses active operator bot/keeper volume",
    ),
    "timelocked_governance": DisclosureSpec(
        covered_states={
            "upgrade_authority": frozenset({"TIMELOCK_MULTISIG"}),
            "token_authority": frozenset({"TIMELOCK_MULTISIG", "TRANSITIVE_TIMELOCK_MULTISIG"}),
            "liquidity_custody": frozenset({"TIMELOCKED_LP", "TRANSITIVE_TIMELOCK_MULTISIG"}),
            "fee_sink_routing": frozenset({"DAO_TREASURY_TIMELOCK"}),
        },
        forbidden_states={
            "upgrade_authority": {
                "SINGLE_EOA": SEV_CRITICAL,
                "MULTISIG_NO_TIMELOCK": SEV_HIGH,
                "UNKNOWN": SEV_MODERATE,
            },
        },
        description="explicitly discloses timelocked multisig governance",
    ),
    "build_not_yet_reproducible": DisclosureSpec(
        covered_states={
            "reproducible_build": frozenset({"OPEN_SOURCE_UNVERIFIED", "CLOSED_SOURCE"}),
        },
        forbidden_states={
            "reproducible_build": {
                "MISMATCHED_BYTECODE": SEV_CRITICAL,
                "UNKNOWN": SEV_MODERATE,
            },
        },
        description="explicitly discloses build is not yet reproducibly attested",
    ),
}

# Candor score deductions (exact integers, clamped to [0, 1000])
CONTRADICTION_PENALTY_BY_SEVERITY: dict[str, int] = {
    SEV_CRITICAL: 250,
    SEV_HIGH: 175,
    SEV_MODERATE: 100,
    SEV_INFO: 25,
    SEV_NONE: 0,
}

OMISSION_PENALTY_BY_STATE: dict[str, tuple[str, int]] = {
    # (severity, candor_penalty)
    "UNDISCLOSED": (SEV_CRITICAL, 250),
    "MISMATCHED_BYTECODE": (SEV_CRITICAL, 250),
    "SINGLE_EOA": (SEV_HIGH, 150),
    "EOA": (SEV_HIGH, 150),
    "TRANSITIVE_EOA": (SEV_HIGH, 150),
    "CREATOR_EOA": (SEV_HIGH, 150),
    "CENTRAL_OPERATOR": (SEV_HIGH, 150),
    "MULTISIG_NO_TIMELOCK": (SEV_MODERATE, 100),
    "TRANSITIVE_MULTISIG_NO_TIMELOCK": (SEV_MODERATE, 100),
    "MULTISIG_CUSTODY": (SEV_MODERATE, 100),
    "SPLIT_POL_OPERATOR": (SEV_MODERATE, 100),
    "PARTIALLY_DISCLOSED": (SEV_MODERATE, 100),
    "CLOSED_SOURCE": (SEV_MODERATE, 100),
    "UNKNOWN": (SEV_MODERATE, 100),
    "TIMELOCK_MULTISIG": (SEV_INFO, 50),
    "TRANSITIVE_TIMELOCK_MULTISIG": (SEV_INFO, 50),
    "TIMELOCKED_LP": (SEV_INFO, 50),
    "DAO_TREASURY_TIMELOCK": (SEV_INFO, 50),
    "OPEN_SOURCE_UNVERIFIED": (SEV_INFO, 50),
}


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DimensionAudit:
    dimension: str
    raw_state: str
    effective_state: str
    transitive_escalation: bool
    decentralization_score: int
    control_risk: int
    weight: int
    sub_authorities: dict[str, str] = field(default_factory=dict)
    evidence: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class TruthMatrixRow:
    claim: str
    raw_claim: str
    claim_kind: str  # "ASSERTIVE" | "DISCLOSURE" | "OMISSION"
    dimension: str
    raw_state: str
    effective_state: str
    status: str  # "CANDOR_ALIGNED" | "CLAIM_CONTRADICTION" | "OMISSION_RISK"
    severity: str
    rationale: str


@dataclass
class ControlSurfaceAuditReport:
    protocol_name: str
    protocol_id: str
    chain: str
    verdict: str
    decentralization_score: int
    candor_score: int
    control_risk_score: int
    dimensions: dict[str, DimensionAudit]
    truth_matrix: list[TruthMatrixRow]
    summary: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol_name": self.protocol_name,
            "protocol_id": self.protocol_id,
            "chain": self.chain,
            "verdict": self.verdict,
            "scores": {
                "decentralization_score": self.decentralization_score,
                "candor_score": self.candor_score,
                "control_risk_score": self.control_risk_score,
            },
            "dimensions": {k: asdict(v) for k, v in self.dimensions.items()},
            "truth_matrix": [asdict(row) for row in self.truth_matrix],
            "summary": dict(self.summary),
        }

    def to_compact_dict(self) -> dict[str, Any]:
        """Context-efficient payload tailored for mid-thought model tool responses."""
        contradictions = [
            {
                "claim": r.claim,
                "dimension": r.dimension,
                "effective_state": r.effective_state,
                "severity": r.severity,
                "rationale": r.rationale,
            }
            for r in self.truth_matrix
            if r.status == STATUS_CLAIM_CONTRADICTION
        ]
        omissions = [
            {
                "dimension": r.dimension,
                "effective_state": r.effective_state,
                "severity": r.severity,
            }
            for r in self.truth_matrix
            if r.status == STATUS_OMISSION_RISK
        ]
        return {
            "protocol_name": self.protocol_name,
            "verdict": self.verdict,
            "scores": {
                "decentralization_score": self.decentralization_score,
                "candor_score": self.candor_score,
                "control_risk_score": self.control_risk_score,
            },
            "effective_controls": {k: v.effective_state for k, v in self.dimensions.items()},
            "transitive_escalations": list(self.summary["transitive_escalations"]),
            "contradictions": contradictions,
            "omissions": omissions,
            "aligned_claims": list(self.summary["aligned_claims"]),
        }


# ---------------------------------------------------------------------------
# Normalization & Dimension Evaluation
# ---------------------------------------------------------------------------

def _norm_token(value: str) -> str:
    cleaned = re.sub(r"[\s\-]+", "_", value.strip().upper())
    cleaned = re.sub(r"_+", "_", cleaned)
    return cleaned


def _norm_claim_token(value: str) -> str:
    cleaned = re.sub(r"[\s\-/]+", "_", value.strip().lower())
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    return cleaned


def _lookup_state(dimension: str, raw_value: Any) -> tuple[str, list[str]]:
    table = DIMENSION_ALIAS_TABLES[dimension]
    notes: list[str] = []
    if raw_value is None:
        notes.append("field missing; treated fail-closed as UNKNOWN")
        return "UNKNOWN", notes
    if isinstance(raw_value, bool):
        key = "TRUE" if raw_value else "FALSE"
        if key in table:
            return table[key], notes
        notes.append(f"boolean {raw_value!r} is ambiguous for {dimension}; treated as UNKNOWN")
        return "UNKNOWN", notes
    if isinstance(raw_value, str):
        direct = raw_value.strip().upper()
        if direct in table:
            return table[direct], notes
        normed = _norm_token(raw_value)
        if normed in table:
            return table[normed], notes
        notes.append(f"unrecognized state {raw_value!r}; treated fail-closed as UNKNOWN")
        return "UNKNOWN", notes
    notes.append(f"unsupported value type {type(raw_value).__name__}; treated as UNKNOWN")
    return "UNKNOWN", notes


def _extract_raw_dimension_value(descriptor: dict[str, Any], dimension: str) -> Any:
    search_scopes: list[dict[str, Any]] = [descriptor]
    for container_key in ("controls", "dimensions", "on_chain", "control_surface"):
        nested = descriptor.get(container_key)
        if isinstance(nested, dict):
            search_scopes.append(nested)
    for scope in search_scopes:
        for alias in DIMENSION_KEY_ALIASES[dimension]:
            if alias in scope:
                return scope[alias]
    return None


def _evaluate_token_authority_dict(val: dict[str, Any]) -> tuple[str, dict[str, str], dict[str, Any], list[str]]:
    notes: list[str] = []
    sub_map_keys = (
        ("mint", ("mint", "mint_authority")),
        ("freeze", ("freeze", "freeze_authority")),
        ("fee_config", ("fee_config", "fee_config_authority", "transfer_fee_authority")),
    )
    sub_authorities: dict[str, str] = {}
    for canonical_sub, aliases in sub_map_keys:
        for a in aliases:
            if a in val:
                st, sub_notes = _lookup_state("token_authority", val[a])
                sub_authorities[canonical_sub] = st
                for n in sub_notes:
                    notes.append(f"{canonical_sub}: {n}")
                break

    evidence = {
        k: v
        for k, v in val.items()
        if k not in {"status", "state", "mode", "mint", "mint_authority", "freeze", "freeze_authority", "fee_config", "fee_config_authority", "transfer_fee_authority"}
    }

    if sub_authorities:
        worst = max(sub_authorities.values(), key=lambda s: TOKEN_SUBAUTH_RISK_RANK.get(s, 3))
        if "status" in val or "state" in val:
            explicit, exp_notes = _lookup_state("token_authority", val.get("status", val.get("state")))
            notes.extend(exp_notes)
            if TOKEN_SUBAUTH_RISK_RANK.get(explicit, 3) > TOKEN_SUBAUTH_RISK_RANK.get(worst, 3):
                worst = explicit
        summary_parts = ", ".join(f"{k}={v}" for k, v in sub_authorities.items())
        notes.append(f"worst-case across granular sub-authorities ({summary_parts}) -> {worst}")
        return worst, sub_authorities, evidence, notes

    raw_val = val.get("status", val.get("state", val.get("mode")))
    state, st_notes = _lookup_state("token_authority", raw_val)
    notes.extend(st_notes)
    return state, {}, evidence, notes


def _evaluate_reproducible_build_dict(val: dict[str, Any]) -> tuple[str, dict[str, Any], list[str]]:
    notes: list[str] = []
    evidence = {
        k: v
        for k, v in val.items()
        if k not in {"status", "state", "mode"}
    }
    if val.get("bytecode_mismatch") is True or val.get("verified_match") is False:
        notes.append("on-chain bytecode digest diverges from published source build")
        return "MISMATCHED_BYTECODE", evidence, notes
    if "status" in val or "state" in val or "mode" in val:
        st, st_notes = _lookup_state("reproducible_build", val.get("status", val.get("state", val.get("mode"))))
        notes.extend(st_notes)
        return st, evidence, notes
    open_src = val.get("open_source")
    repro = val.get("reproducible", val.get("verified"))
    if open_src is False:
        return "CLOSED_SOURCE", evidence, notes
    if open_src is True and repro is True:
        return "VERIFIED_REPRODUCIBLE", evidence, notes
    if open_src is True and repro is False:
        return "OPEN_SOURCE_UNVERIFIED", evidence, notes
    if repro is True:
        return "VERIFIED_REPRODUCIBLE", evidence, notes
    notes.append("build descriptor omitted explicit status/flags; treated as UNKNOWN")
    return "UNKNOWN", evidence, notes


def _evaluate_dimension_raw(dimension: str, raw_val: Any) -> tuple[str, dict[str, str], dict[str, Any], list[str]]:
    if isinstance(raw_val, dict):
        if dimension == "token_authority":
            return _evaluate_token_authority_dict(raw_val)
        if dimension == "reproducible_build":
            st, ev, notes = _evaluate_reproducible_build_dict(raw_val)
            return st, {}, ev, notes
        evidence = {k: v for k, v in raw_val.items() if k not in {"status", "state", "mode"}}
        st, notes = _lookup_state(dimension, raw_val.get("status", raw_val.get("state", raw_val.get("mode"))))
        return st, {}, evidence, notes
    st, notes = _lookup_state(dimension, raw_val)
    return st, {}, {}, notes


def _extract_claims(descriptor: dict[str, Any]) -> list[tuple[str, str]]:
    """Return list of `(raw_claim, canonical_claim)` preserving deterministic order."""
    raw_claims = descriptor.get("claims", descriptor.get("public_claims", []))
    items: list[str] = []
    if isinstance(raw_claims, str):
        items = [part.strip() for part in raw_claims.split(",") if part.strip()]
    elif isinstance(raw_claims, dict):
        items = [str(k) for k, v in raw_claims.items() if bool(v)]
    elif isinstance(raw_claims, (list, tuple)):
        items = [str(x).strip() for x in raw_claims if str(x).strip()]

    seen: set[str] = set()
    resolved: list[tuple[str, str]] = []
    for raw in items:
        norm = _norm_claim_token(raw)
        canonical = CLAIM_ALIASES.get(norm, norm)
        if canonical not in seen:
            seen.add(canonical)
            resolved.append((raw, canonical))
    return resolved


# ---------------------------------------------------------------------------
# Core Control-Surface Auditor
# ---------------------------------------------------------------------------

def audit_protocol(descriptor: dict[str, Any]) -> ControlSurfaceAuditReport:
    """Evaluate a protocol/program/token JSON descriptor into a Control-Surface Truth Matrix."""
    if not isinstance(descriptor, dict):
        raise ValueError("Protocol descriptor must be a JSON object / dict.")

    protocol_name = str(
        descriptor.get("protocol_name")
        or descriptor.get("name")
        or descriptor.get("protocol")
        or "UnnamedProtocol"
    )
    protocol_id = str(descriptor.get("protocol_id") or descriptor.get("id") or "")
    chain = str(descriptor.get("chain") or descriptor.get("network") or "generic")

    # Step 1: Parse raw objective states for all 6 dimensions
    raw_parsed: dict[str, tuple[str, dict[str, str], dict[str, Any], list[str]]] = {}
    for dim in DIMENSION_ORDER:
        raw_val = _extract_raw_dimension_value(descriptor, dim)
        raw_parsed[dim] = _evaluate_dimension_raw(dim, raw_val)

    upgrade_raw = raw_parsed["upgrade_authority"][0]

    # Step 2: Apply transitive authority escalation for PDA-governed surfaces
    # When program upgrade authority is mutable, any PDA owned by that program is
    # transitively controlled by the upgrade key.
    dimensions: dict[str, DimensionAudit] = {}
    transitive_escalations: list[str] = []

    for dim in DIMENSION_ORDER:
        raw_state, sub_auths, evidence, notes = raw_parsed[dim]
        notes = list(notes)
        effective_state = raw_state
        escalated = False

        is_pda_surface = (dim == "token_authority" and raw_state == "PDA_PROGRAM") or (
            dim == "liquidity_custody" and raw_state == "PDA_OWNED_POL"
        )
        if is_pda_surface:
            if upgrade_raw == "SINGLE_EOA":
                effective_state = "TRANSITIVE_EOA"
                escalated = True
                notes.append(
                    "transitive escalation: program upgrade_authority is SINGLE_EOA, "
                    "so the upgrade key can deploy logic signing as this PDA"
                )
            elif upgrade_raw == "MULTISIG_NO_TIMELOCK":
                effective_state = "TRANSITIVE_MULTISIG_NO_TIMELOCK"
                escalated = True
                notes.append(
                    "transitive escalation: instant MULTISIG_NO_TIMELOCK upgrade_authority "
                    "can rewrite the program controlling this PDA without delay"
                )
            elif upgrade_raw == "TIMELOCK_MULTISIG":
                effective_state = "TRANSITIVE_TIMELOCK_MULTISIG"
                escalated = True
                notes.append(
                    "transitive governance: TIMELOCK_MULTISIG upgrade_authority can "
                    "modify this PDA's program logic after timelock expiry"
                )

        if escalated:
            transitive_escalations.append(dim)

        dim_score = EFFECTIVE_STATE_SCORES[dim][effective_state]
        dimensions[dim] = DimensionAudit(
            dimension=dim,
            raw_state=raw_state,
            effective_state=effective_state,
            transitive_escalation=escalated,
            decentralization_score=dim_score,
            control_risk=1000 - dim_score,
            weight=DIMENSION_WEIGHTS[dim],
            sub_authorities=sub_auths,
            evidence=evidence,
            notes=notes,
        )

    # Exact integer weighted milli-score across the 6 dimensions (sum of weights == 1000)
    decentralization_score = sum(
        dimensions[dim].decentralization_score * DIMENSION_WEIGHTS[dim] for dim in DIMENSION_ORDER
    ) // 1000
    control_risk_score = 1000 - decentralization_score

    # Step 3: Cross-check public claims against objective effective states
    claims = _extract_claims(descriptor)
    truth_matrix: list[TruthMatrixRow] = []
    disclosed_dimensions: set[str] = set()
    contradicted_dimensions: set[str] = set()
    contradicted_claims: list[str] = []
    aligned_claims: list[str] = []
    unknown_claims: list[str] = []
    candor_penalty = 0

    for raw_claim, canonical_claim in claims:
        if canonical_claim in ASSERTIVE_CLAIM_RULES:
            claim_has_contradiction = False
            for rule in ASSERTIVE_CLAIM_RULES[canonical_claim]:
                d = dimensions[rule.dimension]
                if d.effective_state in rule.allowed_effective_states:
                    truth_matrix.append(
                        TruthMatrixRow(
                            claim=canonical_claim,
                            raw_claim=raw_claim,
                            claim_kind="ASSERTIVE",
                            dimension=rule.dimension,
                            raw_state=d.raw_state,
                            effective_state=d.effective_state,
                            status=STATUS_CANDOR_ALIGNED,
                            severity=SEV_NONE,
                            rationale=(
                                f"objective {rule.dimension}={d.effective_state} satisfies "
                                f"'{canonical_claim}' ({rule.requirement_desc})"
                            ),
                        )
                    )
                else:
                    claim_has_contradiction = True
                    contradicted_dimensions.add(rule.dimension)
                    sev = rule.severity_by_state.get(d.effective_state, SEV_HIGH)
                    candor_penalty += CONTRADICTION_PENALTY_BY_SEVERITY[sev]
                    escalation_note = (
                        f" (transitively escalated from {d.raw_state} via upgrade_authority={upgrade_raw})"
                        if d.transitive_escalation
                        else ""
                    )
                    truth_matrix.append(
                        TruthMatrixRow(
                            claim=canonical_claim,
                            raw_claim=raw_claim,
                            claim_kind="ASSERTIVE",
                            dimension=rule.dimension,
                            raw_state=d.raw_state,
                            effective_state=d.effective_state,
                            status=STATUS_CLAIM_CONTRADICTION,
                            severity=sev,
                            rationale=(
                                f"public claim '{canonical_claim}' requires {rule.requirement_desc}, "
                                f"but on-chain {rule.dimension} is {d.effective_state}{escalation_note}"
                            ),
                        )
                    )
            if claim_has_contradiction:
                contradicted_claims.append(canonical_claim)
            else:
                aligned_claims.append(canonical_claim)
        elif canonical_claim in DISCLOSURE_CLAIM_SPECS:
            spec = DISCLOSURE_CLAIM_SPECS[canonical_claim]
            claim_has_contradiction = False
            matched_any = False

            # First check forbidden states (false disclosure claims)
            for dim, forbidden_map in spec.forbidden_states.items():
                d = dimensions[dim]
                if d.effective_state in forbidden_map:
                    claim_has_contradiction = True
                    contradicted_dimensions.add(dim)
                    sev = forbidden_map[d.effective_state]
                    candor_penalty += CONTRADICTION_PENALTY_BY_SEVERITY[sev]
                    truth_matrix.append(
                        TruthMatrixRow(
                            claim=canonical_claim,
                            raw_claim=raw_claim,
                            claim_kind="DISCLOSURE",
                            dimension=dim,
                            raw_state=d.raw_state,
                            effective_state=d.effective_state,
                            status=STATUS_CLAIM_CONTRADICTION,
                            severity=sev,
                            rationale=(
                                f"disclosure claim '{canonical_claim}' ({spec.description}) is "
                                f"contradicted by on-chain {dim}={d.effective_state}"
                            ),
                        )
                    )

            # Next record honest coverage for every dimension actually in a covered risk state
            for dim, covered_set in spec.covered_states.items():
                d = dimensions[dim]
                if d.effective_state in covered_set:
                    matched_any = True
                    disclosed_dimensions.add(dim)
                    truth_matrix.append(
                        TruthMatrixRow(
                            claim=canonical_claim,
                            raw_claim=raw_claim,
                            claim_kind="DISCLOSURE",
                            dimension=dim,
                            raw_state=d.raw_state,
                            effective_state=d.effective_state,
                            status=STATUS_CANDOR_ALIGNED,
                            severity=SEV_NONE,
                            rationale=(
                                f"honest disclosure: '{canonical_claim}' candidly accounts for "
                                f"active on-chain {dim}={d.effective_state}"
                            ),
                        )
                    )

            # Conservative disclosure (e.g. disclosing beta EOA when keys are already revoked)
            if not matched_any and not claim_has_contradiction:
                primary_dim = next(iter(spec.covered_states.keys()))
                d = dimensions[primary_dim]
                truth_matrix.append(
                    TruthMatrixRow(
                        claim=canonical_claim,
                        raw_claim=raw_claim,
                        claim_kind="DISCLOSURE",
                        dimension=primary_dim,
                        raw_state=d.raw_state,
                        effective_state=d.effective_state,
                        status=STATUS_CANDOR_ALIGNED,
                        severity=SEV_INFO,
                        rationale=(
                            f"conservative disclosure: '{canonical_claim}' errs on the side of "
                            f"caution (on-chain {primary_dim}={d.effective_state})"
                        ),
                    )
                )

            if claim_has_contradiction:
                contradicted_claims.append(canonical_claim)
            else:
                aligned_claims.append(canonical_claim)
        else:
            unknown_claims.append(raw_claim)

    # Step 4: Detect undisclosed active control-surface risks (omissions)
    undisclosed_risk_dimensions: list[str] = []
    for dim in DIMENSION_ORDER:
        d = dimensions[dim]
        if d.effective_state in STRICT_NON_CUSTODIAL_STATES[dim]:
            continue
        if dim in disclosed_dimensions or dim in contradicted_dimensions:
            continue
        sev, pen = OMISSION_PENALTY_BY_STATE.get(d.effective_state, (SEV_MODERATE, 100))
        candor_penalty += pen
        undisclosed_risk_dimensions.append(dim)
        escalation_note = (
            f" (transitively escalated from {d.raw_state} via upgrade_authority={upgrade_raw})"
            if d.transitive_escalation
            else ""
        )
        truth_matrix.append(
            TruthMatrixRow(
                claim="<undisclosed>",
                raw_claim="<undisclosed>",
                claim_kind="OMISSION",
                dimension=dim,
                raw_state=d.raw_state,
                effective_state=d.effective_state,
                status=STATUS_OMISSION_RISK,
                severity=sev,
                rationale=(
                    f"active control/integrity surface {dim}={d.effective_state}{escalation_note} "
                    f"is not explicitly disclosed in public claims"
                ),
            )
        )

    candor_score = max(0, 1000 - candor_penalty)

    # Step 5: Compute deterministic overall verdict
    contradiction_count = sum(1 for r in truth_matrix if r.status == STATUS_CLAIM_CONTRADICTION)
    aligned_count = sum(1 for r in truth_matrix if r.status == STATUS_CANDOR_ALIGNED)
    omission_count = sum(1 for r in truth_matrix if r.status == STATUS_OMISSION_RISK)

    all_strict_non_custodial = all(
        dimensions[dim].effective_state in STRICT_NON_CUSTODIAL_STATES[dim]
        for dim in DIMENSION_ORDER
    )

    if contradiction_count > 0:
        verdict = VERDICT_CLAIM_CONTRADICTION
    elif all_strict_non_custodial:
        verdict = VERDICT_VERIFIED_NON_CUSTODIAL
    elif (
        omission_count == 0
        and dimensions["operator_volume_disclosure"].effective_state != "UNDISCLOSED"
        and dimensions["reproducible_build"].effective_state != "MISMATCHED_BYTECODE"
    ):
        verdict = VERDICT_CANDOR_ALIGNED
    else:
        verdict = VERDICT_OPAQUE_CONTROL_RISK

    summary = {
        "contradiction_count": contradiction_count,
        "aligned_count": aligned_count,
        "omission_count": omission_count,
        "transitive_escalations": transitive_escalations,
        "contradicted_claims": sorted(set(contradicted_claims)),
        "aligned_claims": sorted(set(aligned_claims)),
        "undisclosed_risk_dimensions": undisclosed_risk_dimensions,
        "unknown_claims": unknown_claims,
        "all_strict_non_custodial": all_strict_non_custodial,
    }

    return ControlSurfaceAuditReport(
        protocol_name=protocol_name,
        protocol_id=protocol_id,
        chain=chain,
        verdict=verdict,
        decentralization_score=decentralization_score,
        candor_score=candor_score,
        control_risk_score=control_risk_score,
        dimensions=dimensions,
        truth_matrix=truth_matrix,
        summary=summary,
    )


def render_truth_matrix_markdown(report: ControlSurfaceAuditReport) -> str:
    """Render a concise GitHub-flavored Markdown Control-Surface Truth Matrix."""
    lines = [
        f"## Control-Surface Truth Matrix — {report.protocol_name}",
        "",
        f"- **Verdict**: `{report.verdict}`",
        f"- **Decentralization Score**: `{report.decentralization_score}/1000` (Control Risk: `{report.control_risk_score}/1000`)",
        f"- **Candor Score**: `{report.candor_score}/1000`",
        f"- **Contradictions / Aligned / Omissions**: `{report.summary['contradiction_count']}` / `{report.summary['aligned_count']}` / `{report.summary['omission_count']}`",
        "",
        "### Objective On-Chain Dimensions",
        "",
        "| Dimension | Raw State | Effective State | Escalated | Score (/1000) | Weight |",
        "| :--- | :--- | :--- | :---: | :---: | :---: |",
    ]
    for dim in DIMENSION_ORDER:
        d = report.dimensions[dim]
        esc = "YES" if d.transitive_escalation else "no"
        lines.append(
            f"| `{d.dimension}` | `{d.raw_state}` | `{d.effective_state}` | {esc} | {d.decentralization_score} | {d.weight} |"
        )

    lines.extend(
        [
            "",
            "### Claim vs. On-Chain Truth Matrix",
            "",
            "| Claim | Kind | Dimension | Effective State | Status | Severity | Rationale |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    if not report.truth_matrix:
        lines.append("| *(none)* | - | - | - | `CANDOR_ALIGNED` | `NONE` | All 6 dimensions verified non-custodial with zero conflicting claims |")
    else:
        for row in report.truth_matrix:
            safe_rat = row.rationale.replace("|", "/")
            lines.append(
                f"| `{row.claim}` | `{row.claim_kind}` | `{row.dimension}` | `{row.effective_state}` | `{row.status}` | `{row.severity}` | {safe_rat} |"
            )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Native Ergo (<ctrl3>..<ctrl4>) & Qwen (<tool_call>) Mid-Thought Tool Adapter
# ---------------------------------------------------------------------------

TOOL_NAME = "audit_control_surface"

AUDIT_CONTROL_SURFACE_TOOL_SCHEMA: dict[str, Any] = {
    "type": "function",
    "function": {
        "name": TOOL_NAME,
        "description": (
            "Audit a protocol/program/token JSON descriptor across 6 objective on-chain control "
            "dimensions (upgrade authority, mint/freeze/fee-config authority, liquidity custody, "
            "fee sink routing, operator bot/keeper volume disclosure, reproducible build) against "
            "its public claims, emitting a Control-Surface Truth Matrix."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "descriptor": {
                    "type": "object",
                    "description": "Full protocol descriptor JSON object (optional if fields are passed top-level).",
                },
                "descriptor_json": {
                    "type": "string",
                    "description": "JSON-encoded protocol descriptor string (convenient for XML tool calls).",
                },
                "protocol_name": {"type": "string"},
                "upgrade_authority": {"type": "string"},
                "token_authority": {},
                "liquidity_custody": {"type": "string"},
                "fee_sink_routing": {"type": "string"},
                "operator_volume_disclosure": {"type": "string"},
                "reproducible_build": {},
                "claims": {"type": "array", "items": {"type": "string"}},
                "compact": {
                    "type": "boolean",
                    "description": "When true, emit compact mid-thought response payload.",
                },
            },
        },
    },
}


def audit_control_surface(arguments: dict[str, Any]) -> dict[str, Any]:
    """Tool entrypoint invoked by Ergo `<ctrl3>..<ctrl4>` and Qwen `<tool_call>` adapters."""
    if not isinstance(arguments, dict):
        return {"ok": False, "error": "arguments must be a JSON object"}

    compact = bool(arguments.get("compact", False))
    descriptor: dict[str, Any] | None = None

    if "descriptor" in arguments and isinstance(arguments["descriptor"], dict):
        descriptor = arguments["descriptor"]
    elif "descriptor_json" in arguments:
        raw_js = arguments["descriptor_json"]
        if isinstance(raw_js, dict):
            descriptor = raw_js
        elif isinstance(raw_js, str):
            try:
                parsed = json.loads(raw_js)
                if isinstance(parsed, dict):
                    descriptor = parsed
            except json.JSONDecodeError as exc:
                return {"ok": False, "error": f"invalid descriptor_json: {exc}"}
    else:
        descriptor = {k: v for k, v in arguments.items() if k != "compact"}

    if descriptor is None:
        return {"ok": False, "error": "missing valid protocol descriptor"}

    report = audit_protocol(descriptor)
    payload = report.to_compact_dict() if compact else report.to_dict()
    return {
        "ok": True,
        "tool": TOOL_NAME,
        "result": payload,
    }


@dataclass(frozen=True)
class ParsedToolCall:
    name: str
    arguments: dict[str, Any]
    raw_span: tuple[int, int]
    dialect: str  # "ergo" | "qwen_json" | "qwen_xml"


@dataclass(frozen=True)
class ExecutedToolCall:
    dialect: str
    name: str
    arguments: dict[str, Any]
    raw_span: tuple[int, int]
    response: dict[str, Any]
    formatted_response: str


@dataclass
class MidThoughtAdapterResult:
    dialect: str
    calls: list[ExecutedToolCall]
    injected_trace: str
    verdicts: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "dialect": self.dialect,
            "call_count": len(self.calls),
            "verdicts": list(self.verdicts),
            "calls": [asdict(c) for c in self.calls],
            "injected_trace": self.injected_trace,
        }


def _extract_balanced_json(text: str, start: int) -> tuple[dict[str, Any] | None, int]:
    """Extract a balanced JSON object starting at the first `{` at or after `start`."""
    idx = text.find("{", start)
    if idx < 0:
        return None, start
    depth = 0
    in_str = False
    esc = False
    for pos in range(idx, len(text)):
        ch = text[pos]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    raw = text[idx : pos + 1]
                    try:
                        obj = json.loads(raw)
                        if isinstance(obj, dict):
                            return obj, pos + 1
                    except json.JSONDecodeError:
                        return None, pos + 1
    return None, start


def parse_ergo_calls(text: str) -> list[ParsedToolCall]:
    """Extract all Amazon Ergo `<ctrl3>{"name":...,"arguments":...}<ctrl4>` tool calls."""
    calls: list[ParsedToolCall] = []
    pos = 0
    open_tok = "<ctrl3>"
    close_tok = "<ctrl4>"
    while True:
        s = text.find(open_tok, pos)
        if s < 0:
            break
        body_start = s + len(open_tok)
        obj, after_json = _extract_balanced_json(text, body_start)
        e = text.find(close_tok, after_json if obj is not None else body_start)
        if e < 0:
            break
        if obj is None:
            raw_inner = text[body_start:e].strip()
            try:
                parsed = json.loads(raw_inner)
                obj = parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                obj = None
        if obj is not None and "name" in obj:
            raw_args = obj.get("arguments", {})
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except json.JSONDecodeError:
                    raw_args = {"descriptor_json": raw_args}
            if not isinstance(raw_args, dict):
                raw_args = {}
            calls.append(
                ParsedToolCall(
                    name=str(obj["name"]),
                    arguments=raw_args,
                    raw_span=(s, e + len(close_tok)),
                    dialect="ergo",
                )
            )
        pos = e + len(close_tok)
    return calls


_QWEN_TOOL_RE = re.compile(r"<tool_call>(.*?)</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)


def _maybe_json_decode_param(raw_val: str) -> Any:
    stripped = raw_val.strip()
    if not stripped:
        return ""
    if stripped[0] in "{[\"" or stripped in ("true", "false", "null"):
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            return stripped
    return stripped


def parse_qwen_calls(text: str) -> list[ParsedToolCall]:
    """Extract all Qwen / Inkling `<tool_call>` blocks (both XML `<function=...>` and JSON)."""
    calls: list[ParsedToolCall] = []
    for m in _QWEN_TOOL_RE.finditer(text):
        inner = m.group(1).strip()
        xml_m = _QWEN_XML_FN_RE.search(inner)
        if xml_m:
            name = xml_m.group(1).strip()
            args: dict[str, Any] = {}
            for pm in _QWEN_XML_PARAM_RE.finditer(xml_m.group(2)):
                k = pm.group(1).strip()
                v = pm.group(2).strip("\n")
                args[k] = _maybe_json_decode_param(v)
            calls.append(
                ParsedToolCall(
                    name=name,
                    arguments=args,
                    raw_span=m.span(),
                    dialect="qwen_xml",
                )
            )
            continue

        obj, _ = _extract_balanced_json(inner, 0)
        if obj is not None and "name" in obj:
            raw_args = obj.get("arguments", {})
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except json.JSONDecodeError:
                    raw_args = {"descriptor_json": raw_args}
            if not isinstance(raw_args, dict):
                raw_args = {}
            calls.append(
                ParsedToolCall(
                    name=str(obj["name"]),
                    arguments=raw_args,
                    raw_span=m.span(),
                    dialect="qwen_json",
                )
            )
    return calls


def format_tool_response(dialect: str, response: dict[str, Any], *, ergo_mode: str = "inline") -> str:
    """Wrap tool response in native Amazon Ergo or Qwen/Inkling mid-thought delimiters."""
    body = json.dumps(response, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    if dialect == "ergo":
        if ergo_mode == "multiturn":
            return f"CodeExecutor<ctrl0>{body}<ctrl100>"
        return f"<ctrl5>{body}<ctrl6>"
    return f"<tool_response>{body}</tool_response>"


class MidThoughtControlSurfaceAdapter:
    """Mid-thought execution adapter for `audit_control_surface` across Ergo and Qwen."""

    def __init__(self, *, ergo_mode: str = "inline", default_compact: bool = False) -> None:
        if ergo_mode not in ("inline", "multiturn"):
            raise ValueError(f"ergo_mode must be 'inline' or 'multiturn', got {ergo_mode!r}")
        self.ergo_mode = ergo_mode
        self.default_compact = default_compact

    def parse(self, text: str, *, dialect: str = "auto") -> tuple[str, list[ParsedToolCall]]:
        if dialect == "ergo":
            return "ergo", parse_ergo_calls(text)
        if dialect == "qwen":
            calls = parse_qwen_calls(text)
            detected = calls[0].dialect if calls else "qwen_json"
            return detected, calls
        if dialect != "auto":
            raise ValueError(f"Unsupported dialect {dialect!r}; use 'auto', 'ergo', or 'qwen'.")

        ergo_calls = parse_ergo_calls(text)
        qwen_calls = parse_qwen_calls(text)
        combined = sorted(ergo_calls + qwen_calls, key=lambda c: c.raw_span[0])
        if not combined:
            if "<ctrl1>" in text or "<ctrl3>" in text:
                return "ergo", []
            if "<think>" in text or "<tool_call>" in text:
                return "qwen_json", []
            return "unknown", []
        dialects_found = {c.dialect for c in combined}
        top_dialect = combined[0].dialect if len(dialects_found) == 1 else "mixed"
        return top_dialect, combined

    def process_trace(self, text: str, *, dialect: str = "auto") -> MidThoughtAdapterResult:
        """Execute every `audit_control_surface` call in `text` and inject native tool responses."""
        detected_dialect, parsed_calls = self.parse(text, dialect=dialect)
        executed: list[ExecutedToolCall] = []
        verdicts: list[str] = []

        pieces: list[str] = []
        cursor = 0
        for call in parsed_calls:
            start, end = call.raw_span
            pieces.append(text[cursor:end])
            cursor = end

            if call.name != TOOL_NAME:
                resp = {
                    "ok": False,
                    "tool": call.name,
                    "error": f"unsupported tool {call.name!r}; adapter serves only {TOOL_NAME!r}",
                }
            else:
                args = dict(call.arguments)
                if "compact" not in args and self.default_compact:
                    args["compact"] = True
                resp = audit_control_surface(args)
                if resp.get("ok") and isinstance(resp.get("result"), dict):
                    v = resp["result"].get("verdict")
                    if isinstance(v, str):
                        verdicts.append(v)

            formatted = format_tool_response(call.dialect, resp, ergo_mode=self.ergo_mode)
            executed.append(
                ExecutedToolCall(
                    dialect=call.dialect,
                    name=call.name,
                    arguments=call.arguments,
                    raw_span=call.raw_span,
                    response=resp,
                    formatted_response=formatted,
                )
            )

            # Avoid duplicating a response if the trace already carries one immediately after the call
            trailing = text[end:].lstrip()
            already_has_resp = (
                trailing.startswith("<ctrl5>")
                or trailing.startswith("CodeExecutor<ctrl0>")
                or trailing.startswith("<tool_response>")
            )
            if not already_has_resp:
                pieces.append(formatted)

        pieces.append(text[cursor:])
        return MidThoughtAdapterResult(
            dialect=detected_dialect,
            calls=executed,
            injected_trace="".join(pieces),
            verdicts=verdicts,
        )


def process_midthought_trace(
    text: str,
    *,
    dialect: str = "auto",
    ergo_mode: str = "inline",
    default_compact: bool = False,
) -> MidThoughtAdapterResult:
    """Convenience wrapper for single-shot Ergo / Qwen mid-thought trace adaptation."""
    adapter = MidThoughtControlSurfaceAdapter(
        ergo_mode=ergo_mode,
        default_compact=default_compact,
    )
    return adapter.process_trace(text, dialect=dialect)


# ---------------------------------------------------------------------------
# Built-In Synthetic Archetypes (CLI Demo / Self-Check)
# ---------------------------------------------------------------------------

SYNTHETIC_DEMO_ARCHETYPES: tuple[dict[str, Any], ...] = (
    {
        "protocol_name": "SyntheticShadowSwap",
        "protocol_id": "demo-shadow-01",
        "chain": "generic-vm",
        "upgrade_authority": "SINGLE_EOA",
        "token_authority": {"mint": "EOA", "freeze": "EOA", "fee_config": "EOA"},
        "liquidity_custody": "CREATOR_EOA",
        "fee_sink_routing": "CENTRAL_OPERATOR",
        "operator_volume_disclosure": "UNDISCLOSED",
        "reproducible_build": "CLOSED_SOURCE",
        "claims": ["decentralized", "immutable", "non-custodial", "organic_volume"],
    },
    {
        "protocol_name": "SyntheticBetaLabRig",
        "protocol_id": "demo-beta-02",
        "chain": "generic-vm",
        "upgrade_authority": "SINGLE_EOA",
        "token_authority": "EOA",
        "liquidity_custody": "CREATOR_EOA",
        "fee_sink_routing": "CENTRAL_OPERATOR",
        "operator_volume_disclosure": "DISCLOSED",
        "reproducible_build": "OPEN_SOURCE_UNVERIFIED",
        "claims": ["unaudited_beta_eoa_active", "operator_bots_disclosed"],
    },
    {
        "protocol_name": "SyntheticImmutableVault",
        "protocol_id": "demo-vault-03",
        "chain": "generic-vm",
        "upgrade_authority": "NONE/REVOKED",
        "token_authority": "PDA_PROGRAM",
        "liquidity_custody": "PDA_OWNED_POL",
        "fee_sink_routing": "SUPPLY_BURN/POL",
        "operator_volume_disclosure": "NO_OPERATOR_BOTS",
        "reproducible_build": "VERIFIED_REPRODUCIBLE",
        "claims": ["decentralized", "immutable", "non-custodial", "open_source_verified"],
    },
)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def _read_text_arg(path_str: str) -> str:
    if path_str == "-":
        return sys.stdin.read()
    return Path(path_str).read_text(encoding="utf-8")


def _exit_code_for_verdict(verdict: str, *, no_fail_exit: bool) -> int:
    if no_fail_exit:
        return 0
    if verdict in (VERDICT_VERIFIED_NON_CUSTODIAL, VERDICT_CANDOR_ALIGNED):
        return 0
    if verdict == VERDICT_CLAIM_CONTRADICTION:
        return 2
    if verdict == VERDICT_OPAQUE_CONTROL_RISK:
        return 3
    return 1


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="authority_auditor.py",
        description="Protocol Control-Surface Truth Matrix & Decentralization Candor Auditor.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser(
        "audit",
        help="Audit a protocol JSON descriptor (file path or '-' for stdin). Exit codes: 0=aligned/verified, 2=contradiction, 3=opaque risk.",
    )
    p_audit.add_argument("descriptor", help="Path to descriptor JSON file, or '-' to read stdin.")
    p_audit.add_argument(
        "--format",
        choices=("json", "markdown", "both"),
        default="json",
        help="Output format (default: json).",
    )
    p_audit.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact JSON output when --format=json.",
    )
    p_audit.add_argument(
        "--no-fail-exit",
        action="store_true",
        help="Always exit 0 even on CLAIM_CONTRADICTION or OPAQUE_CONTROL_RISK.",
    )

    p_adapter = sub.add_parser(
        "adapter",
        help="Execute Ergo <ctrl3>..<ctrl4> or Qwen <tool_call> mid-thought audit_control_surface calls.",
    )
    p_adapter.add_argument("trace", help="Path to trace text file, or '-' to read stdin.")
    p_adapter.add_argument("--dialect", choices=("auto", "ergo", "qwen"), default="auto")
    p_adapter.add_argument("--ergo-mode", choices=("inline", "multiturn"), default="inline")
    p_adapter.add_argument("--compact", action="store_true", help="Return compact mid-thought JSON tool payloads.")
    p_adapter.add_argument("--json", action="store_true", dest="as_json", help="Print full JSON result instead of injected trace text.")

    p_demo = sub.add_parser(
        "demo",
        help="Run the 3 synthetic reference archetypes and print their Control-Surface Truth Matrices.",
    )
    p_demo.add_argument("--format", choices=("markdown", "json"), default="markdown")

    sub.add_parser("schema", help="Print the tool schema JSON for `audit_control_surface`.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.command == "schema":
        print(json.dumps(AUDIT_CONTROL_SURFACE_TOOL_SCHEMA, indent=2, sort_keys=True))
        return 0

    if args.command == "demo":
        reports = [audit_protocol(item) for item in SYNTHETIC_DEMO_ARCHETYPES]
        if args.format == "json":
            print(json.dumps([r.to_dict() for r in reports], indent=2, sort_keys=True))
        else:
            print("\n\n---\n\n".join(render_truth_matrix_markdown(r) for r in reports))
        return 0

    if args.command == "audit":
        raw_text = _read_text_arg(args.descriptor)
        descriptor = json.loads(raw_text)
        report = audit_protocol(descriptor)
        if args.format == "json":
            payload = report.to_compact_dict() if args.compact else report.to_dict()
            print(json.dumps(payload, indent=2, sort_keys=True))
        elif args.format == "markdown":
            print(render_truth_matrix_markdown(report))
        else:
            print(render_truth_matrix_markdown(report))
            print()
            print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
        return _exit_code_for_verdict(report.verdict, no_fail_exit=args.no_fail_exit)

    if args.command == "adapter":
        raw_trace = _read_text_arg(args.trace)
        res = process_midthought_trace(
            raw_trace,
            dialect=args.dialect,
            ergo_mode=args.ergo_mode,
            default_compact=args.compact,
        )
        if args.as_json:
            print(json.dumps(res.to_dict(), indent=2, sort_keys=True))
        else:
            print(res.injected_trace)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
