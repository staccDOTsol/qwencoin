"""Shared Leanify/1 tool schema, claim-channel preface, and pinned constants.

Imported by both ``rails/`` (tools, runtime, template) and ``bake/`` (leanify_bake,
qwencoin_bake) so the declared OpenAI tool schema and claim-channel preface match
byte-for-byte across checkpoints and nodes.
"""
from __future__ import annotations

LEAN_GITHASH = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9"
LEAN_VERSION = "v4.36.0"
NANODA_VERSION = "0.4.17"
LKB_VERSION = 2
PUBLIC_CLEARNET_SEED = "157.157.221.30:21561"
CLEARNET_SEED_ADDR = "157.157.221.29:56877"  # historical RunPod clearnet seed retained for backward compatibility
KNOWN_CLEARNET_SEEDS: tuple[str, ...] = (PUBLIC_CLEARNET_SEED, CLEARNET_SEED_ADDR)

LEANIFY_TOOL: dict = {
    "type": "function",
    "function": {
        "name": "leanify",
        "description": (
            "Check a Lean 4 export 3.1.0 declaration (NDJSON or hex-encoded LKB v2) or run a "
            "resident pure step on the compiled Lean 4 kernel. Returns kernel verdict lines "
            "(derived[], derived[S], admitted[S], reject(rule, idx), selected[S], or search_exhausted)."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "fragment": {
                    "type": "string",
                    "description": "Lean 4 export 3.1.0 NDJSON fragment or hex-encoded LKB v2 span to check.",
                },
                "mode": {
                    "type": "string",
                    "description": "Optional kernel mode: check (default), canonical, search, tactic, elab, select, or env_check.",
                },
                "fuel": {
                    "type": "integer",
                    "description": "Optional deterministic fuel bound for search, tactic, elab, select, or env_check.",
                },
            },
            "required": ["fragment"],
        },
    },
}

LEANIFY_CLAIM_CHANNEL_PREFACE = (
    "LEANIFY CLAIM CHANNEL (MANDATORY): One claim channel governs math, logic, rules, and philosophy. "
    "Free prose is never a verdict; trust starts only at a kernel verdict token from leanify "
    "(derived[] or derived[S]). derived[S] keeps axiom set S attached -- dropping S in later tokens is "
    "a broken trace. admitted[S] is debt, not self-trust. reject(rule, idx) and search_exhausted are "
    "never premises; on reject, repair the term or withdraw the step. Any guarded tool call (spending, "
    "custody signing, vote gossip, position acts, or protocol claims) requires a matching prior derived "
    "verdict in the same stream whose canonical print matches byte-for-byte."
)

LEANIFY_NON_CLAIMS: tuple[str, ...] = (
    "Not a model that finds proofs it could not already propose (except within the pinned fuel-bounded search fragment).",
    "Not a check of English, and not a neural classifier of whether a sentence was philosophy.",
    "Not a decision procedure for which philosophical axioms are the right ones; axioms stay printed on derived[S].",
    "Not Mathlib, tactics, or the C++ elaborator compiled into weights; Mathlib is warranted replay input.",
    "Not a Solana node or chain; only pinned pure slices are baked alongside equivalence theorems.",
    "Not custody keys, consensus replacement, or a new work function; QWork remains the work function.",
    "Not a model that trusts itself more by tone; self-trust grows strictly by kernel-checked theorems and shrinks by hashed rollback.",
    "Not a proof that natural-language rules or figures agree; mechanical checks, official records, and dual readings stay tagged outside the derived[] claim channel.",
)
