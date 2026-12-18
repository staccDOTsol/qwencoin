#!/usr/bin/env python3
"""Formal Conservation & Slashing Invariant Bridge for `p4i/v2` (`cascades-lean` Style).

Pure Python standard library implementation using 100% exact arbitrary-precision
integer arithmetic — ZERO floating-point literals, ZERO `float()` calls, ZERO `/`
true-division operators, and ZERO `eval()`/`exec()`.

Declaratively encodes, AST-compiles, and runtime-enforces all 6 core `p4i/v2`
protocol invariants (mirroring the companion Lean 4 specification in
`p4i_invariants.lean`):
  1. `P4I.Conservation.exact_escrow_bond_zero_sum`
     Exact escrow + bond + balance + burn zero-sum conservation (`supply_drift == 0`)
     and exact zero-leak slash distribution.
  2. `P4I.Balances.non_negative_account_and_bond_balances`
     Non-negative liquid balances, locked bonds, escrow vault, burn sink, and payouts.
  3. `P4I.Slashing.bond_solvency_bound`
     Per-actor and aggregate bond solvency (`bond_before >= slash_amount`) and exact
     post-slash bond accounting.
  4. `P4I.Identity.distinct_role_identity_set`
     Non-empty, pairwise distinct worker, verifier, and tie-breaker pubkey set (and
     independent challenger separation from worker and tie-breakers).
  5. `P4I.Lifecycle.monotonic_phase_transition`
     Strict monotonic `created -> commit -> reveal -> reexec -> [dispute ->] settle`
     lifecycle progression with strictly increasing `phase_seq` and terminal finality.
  6. `P4I.Settlement.buyer_full_refund_on_proven_fraud`
     100% buyer escrow refund guarantee on proven fraud, zero dishonest worker payout,
     strictly positive slashing, and exact-integer `>= 2/3` tie-breaker supermajority
     (`3 * fraud_votes >= 2 * committee_size`).

Includes:
  - Safe exact-integer AST predicate compiler (`P4IInvariantCompiler`)
  - Live runtime decorator guard (`@enforce_p4i_invariants`)
  - Typed `p4i/v2` job state machine with guarded lifecycle transitions
  - Deterministic 1,000-trial randomized state-machine fuzzer (`P4IStateMachineFuzzer`)
    proving `0` invariant violations across valid lifecycles and `6/6` (100%)
    exact-theorem catches on surgically injected protocol bugs.

Scope & Candor Notice:
  Experimental, unaudited open-source research and verification tooling only.
  Compiled runtime guards verify exact integer conservation and state-machine
  invariants of modeled `p4i/v2` transitions; valid cryptographic signatures prove
  key possession only, not distinct human operators, and public addresses do not
  prove real-world identity. This software is not financial or investment advice.
"""
from __future__ import annotations

import argparse
import ast
import functools
import json
import random
import sys
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Mapping, Sequence, TypeVar

# ---------------------------------------------------------------------------
# Protocol Constants & Lifecycle Phase Ranks (100% Exact Integers)
# ---------------------------------------------------------------------------

BPS_DENOM: int = 10_000
SATOSHIS_PER_COIN: int = 100_000_000

PHASE_CREATED: int = 0
PHASE_COMMIT: int = 1
PHASE_REVEAL: int = 2
PHASE_REEXEC: int = 3
PHASE_DISPUTE: int = 4
PHASE_SETTLE: int = 5

PHASE_NAMES: dict[int, str] = {
    PHASE_CREATED: "CREATED",
    PHASE_COMMIT: "COMMIT",
    PHASE_REVEAL: "REVEAL",
    PHASE_REEXEC: "REEXEC",
    PHASE_DISPUTE: "DISPUTE",
    PHASE_SETTLE: "SETTLE",
}

ALLOWED_PHASE_STEPS: frozenset[tuple[int, int]] = frozenset(
    {
        (PHASE_CREATED, PHASE_COMMIT),
        (PHASE_COMMIT, PHASE_REVEAL),
        (PHASE_REVEAL, PHASE_REEXEC),
        (PHASE_REEXEC, PHASE_DISPUTE),
        (PHASE_REEXEC, PHASE_SETTLE),
        (PHASE_DISPUTE, PHASE_SETTLE),
    }
)

F = TypeVar("F", bound=Callable[..., Any])


# ---------------------------------------------------------------------------
# Exact Integer Validation Helpers (Zero Float, Zero `/`)
# ---------------------------------------------------------------------------

def require_int(value: Any, name: str, *, minimum: int | None = None) -> int:
    """Strictly require an exact Python `int` (rejecting `bool`, `float`, and others)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an exact int, got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def require_nonempty_str(value: Any, name: str) -> str:
    """Strictly require a non-empty stripped string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def _contains_float(value: Any) -> bool:
    """Recursively detect any `float` smuggled inside nested structures."""
    if isinstance(value, float):
        return True
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_contains_float(item) for item in value)
    if isinstance(value, Mapping):
        return any(_contains_float(k) or _contains_float(v) for k, v in value.items())
    return False


def format_exact(value: Any) -> Any:
    """Convert nested exact values into JSON-safe primitives with zero floats."""
    if isinstance(value, bool) or value is None or isinstance(value, (int, str)):
        return value
    if isinstance(value, float):
        raise TypeError("Float values are strictly forbidden in exact witnesses")
    if isinstance(value, (list, tuple)):
        return [format_exact(v) for v in value]
    if isinstance(value, Mapping):
        return {str(k): format_exact(v) for k, v in value.items()}
    raise TypeError(f"Unsupported non-exact witness value type: {type(value).__name__}")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class InvariantCompilationError(ValueError):
    """Raised when a declarative invariant predicate fails static AST validation."""


class P4IInvariantViolation(AssertionError):
    """Raised immediately when a guarded `p4i/v2` transition breaks a compiled invariant."""

    def __init__(
        self,
        theorem_id: str,
        invariant_number: int,
        module: str,
        lean_theorem: str,
        message: str,
        *,
        predicate_expr: str = "",
        witness: Mapping[str, Any] | None = None,
        all_violated_theorem_ids: tuple[str, ...] = (),
    ) -> None:
        self.theorem_id = theorem_id
        self.invariant_number = invariant_number
        self.module = module
        self.lean_theorem = lean_theorem
        self.predicate_expr = predicate_expr
        self.witness: dict[str, Any] = dict(witness) if witness is not None else {}
        self.all_violated_theorem_ids: tuple[str, ...] = (
            all_violated_theorem_ids if all_violated_theorem_ids else (theorem_id,)
        )
        super().__init__(f"[INV-{invariant_number}:{theorem_id}] ({lean_theorem}) {message}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "invariant_number": self.invariant_number,
            "theorem_id": self.theorem_id,
            "module": self.module,
            "lean_theorem": self.lean_theorem,
            "message": str(self),
            "predicate_expr": self.predicate_expr,
            "all_violated_theorem_ids": list(self.all_violated_theorem_ids),
            "witness": format_exact(self.witness),
        }


# ---------------------------------------------------------------------------
# Declarative Invariant IR & Safe Exact-Integer AST Compiler
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class InvariantSpec:
    """Declarative specification bridging one Lean 4 theorem to a runtime guard."""

    invariant_number: int
    theorem_id: str
    module: str
    lean_theorem: str
    lean_signature: str
    predicate_expr: str
    required_vars: tuple[str, ...]
    plain_english: str

    def to_ir_dict(self) -> dict[str, Any]:
        return {
            "invariant_number": self.invariant_number,
            "theorem_id": self.theorem_id,
            "module": self.module,
            "lean_theorem": self.lean_theorem,
            "lean_signature": self.lean_signature,
            "predicate_expr": self.predicate_expr,
            "required_vars": list(self.required_vars),
            "plain_english": self.plain_english,
        }


@dataclass(frozen=True)
class InvariantCheckResult:
    """Result of evaluating one compiled `p4i/v2` invariant on a transition env."""

    invariant_number: int
    theorem_id: str
    module: str
    lean_theorem: str
    passed: bool
    skipped: bool
    witness: dict[str, Any] = field(default_factory=dict)


def _fn_implies(premise: Any, conclusion: Any) -> bool:
    return (not bool(premise)) or bool(conclusion)


def _fn_sum_seq(seq: Sequence[int]) -> int:
    total = 0
    for item in seq:
        total += require_int(item, "seq_item")
    return total


def _fn_all_nonneg(seq: Sequence[int]) -> bool:
    for item in seq:
        if require_int(item, "seq_item") < 0:
            return False
    return True


def _fn_all_nonempty(seq: Sequence[str]) -> bool:
    if len(seq) == 0:
        return False
    for item in seq:
        if not isinstance(item, str) or len(item.strip()) == 0:
            return False
    return True


def _fn_all_distinct(seq: Sequence[str]) -> bool:
    seen: set[str] = set()
    for item in seq:
        if not isinstance(item, str):
            raise TypeError(f"Expected str in identity sequence, got {type(item).__name__}")
        norm = item.strip().lower()
        if norm in seen:
            return False
        seen.add(norm)
    return True


def _fn_in_seq(needle: str, haystack: Sequence[str]) -> bool:
    if not isinstance(needle, str):
        raise TypeError(f"Expected str for needle, got {type(needle).__name__}")
    norm_needle = needle.strip().lower()
    for item in haystack:
        if not isinstance(item, str):
            raise TypeError(f"Expected str in haystack, got {type(item).__name__}")
        if item.strip().lower() == norm_needle:
            return True
    return False


def _fn_abs(value: int) -> int:
    return abs(require_int(value, "abs_arg"))


def _fn_min(*args: int) -> int:
    if not args:
        raise ValueError("min requires at least one argument")
    checked = [require_int(a, "min_arg") for a in args]
    return min(checked)


def _fn_max(*args: int) -> int:
    if not args:
        raise ValueError("max requires at least one argument")
    checked = [require_int(a, "max_arg") for a in args]
    return max(checked)


_SAFE_COMPILER_FUNCTIONS: dict[str, Callable[..., Any]] = {
    "implies": _fn_implies,
    "sum_seq": _fn_sum_seq,
    "all_nonneg": _fn_all_nonneg,
    "all_nonempty": _fn_all_nonempty,
    "all_distinct": _fn_all_distinct,
    "in_seq": _fn_in_seq,
    "abs": _fn_abs,
    "min": _fn_min,
    "max": _fn_max,
}


class _ExactIntExprCompiler:
    """Safe exact-integer AST compiler for declarative invariant predicates.

    Strictly forbids float constants, true division (`/`), power with floats,
    attribute lookups, subscripts, comprehensions, lambdas, or non-whitelisted
    function calls. Never invokes `eval()` or `exec()`.
    """

    @classmethod
    def compile_expr(
        cls,
        expr_str: str,
        allowed_vars: frozenset[str],
    ) -> Callable[[Mapping[str, Any]], Any]:
        try:
            tree = ast.parse(expr_str, mode="eval")
        except SyntaxError as exc:
            raise InvariantCompilationError(f"Invalid invariant predicate syntax: {exc}") from exc
        return cls._compile_node(tree.body, allowed_vars)

    @classmethod
    def _compile_node(
        cls,
        node: ast.AST,
        allowed_vars: frozenset[str],
    ) -> Callable[[Mapping[str, Any]], Any]:
        if isinstance(node, ast.Constant):
            if isinstance(node.value, float):
                raise InvariantCompilationError("Float constants are strictly forbidden in invariant IR")
            if not isinstance(node.value, (int, bool, str)):
                raise InvariantCompilationError(f"Unsupported constant type: {type(node.value).__name__}")
            val = node.value
            return lambda _env, _v=val: _v

        if isinstance(node, ast.Name):
            if node.id not in allowed_vars:
                raise InvariantCompilationError(f"Undeclared variable in invariant predicate: {node.id!r}")
            var_name = node.id
            return lambda env, _k=var_name: env[_k]

        if isinstance(node, ast.UnaryOp):
            operand_fn = cls._compile_node(node.operand, allowed_vars)
            if isinstance(node.op, ast.Not):
                return lambda env, _f=operand_fn: not bool(_f(env))
            if isinstance(node.op, ast.USub):
                return lambda env, _f=operand_fn: -require_int(_f(env), "usub")
            if isinstance(node.op, ast.UAdd):
                return lambda env, _f=operand_fn: +require_int(_f(env), "uadd")
            raise InvariantCompilationError(f"Unsupported unary op: {type(node.op).__name__}")

        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Div):
                raise InvariantCompilationError("True division `/` is forbidden; use exact integer `//`")
            left_fn = cls._compile_node(node.left, allowed_vars)
            right_fn = cls._compile_node(node.right, allowed_vars)
            if isinstance(node.op, ast.Add):
                return lambda env, _l=left_fn, _r=right_fn: (
                    require_int(_l(env), "lhs") + require_int(_r(env), "rhs")
                )
            if isinstance(node.op, ast.Sub):
                return lambda env, _l=left_fn, _r=right_fn: (
                    require_int(_l(env), "lhs") - require_int(_r(env), "rhs")
                )
            if isinstance(node.op, ast.Mult):
                return lambda env, _l=left_fn, _r=right_fn: (
                    require_int(_l(env), "lhs") * require_int(_r(env), "rhs")
                )
            if isinstance(node.op, ast.FloorDiv):
                return lambda env, _l=left_fn, _r=right_fn: (
                    require_int(_l(env), "lhs") // require_int(_r(env), "rhs")
                )
            if isinstance(node.op, ast.Mod):
                return lambda env, _l=left_fn, _r=right_fn: (
                    require_int(_l(env), "lhs") % require_int(_r(env), "rhs")
                )
            raise InvariantCompilationError(f"Unsupported binary op: {type(node.op).__name__}")

        if isinstance(node, ast.BoolOp):
            value_fns = tuple(cls._compile_node(v, allowed_vars) for v in node.values)
            if isinstance(node.op, ast.And):
                def _eval_and(env: Mapping[str, Any], _fs: tuple[Callable[..., Any], ...] = value_fns) -> bool:
                    for fn in _fs:
                        if not bool(fn(env)):
                            return False
                    return True
                return _eval_and
            if isinstance(node.op, ast.Or):
                def _eval_or(env: Mapping[str, Any], _fs: tuple[Callable[..., Any], ...] = value_fns) -> bool:
                    for fn in _fs:
                        if bool(fn(env)):
                            return True
                    return False
                return _eval_or
            raise InvariantCompilationError(f"Unsupported bool op: {type(node.op).__name__}")

        if isinstance(node, ast.Compare):
            left_fn = cls._compile_node(node.left, allowed_vars)
            comp_fns = tuple(cls._compile_node(c, allowed_vars) for c in node.comparators)
            ops = tuple(node.ops)

            def _eval_cmp(
                env: Mapping[str, Any],
                _l: Callable[..., Any] = left_fn,
                _cs: tuple[Callable[..., Any], ...] = comp_fns,
                _ops: tuple[ast.cmpop, ...] = ops,
            ) -> bool:
                lhs = _l(env)
                for op, c_fn in zip(_ops, _cs):
                    rhs = c_fn(env)
                    if isinstance(op, ast.Eq):
                        ok = lhs == rhs
                    elif isinstance(op, ast.NotEq):
                        ok = lhs != rhs
                    elif isinstance(op, ast.Lt):
                        ok = lhs < rhs
                    elif isinstance(op, ast.LtE):
                        ok = lhs <= rhs
                    elif isinstance(op, ast.Gt):
                        ok = lhs > rhs
                    elif isinstance(op, ast.GtE):
                        ok = lhs >= rhs
                    else:
                        raise InvariantCompilationError(f"Unsupported comparison op: {type(op).__name__}")
                    if not ok:
                        return False
                    lhs = rhs
                return True

            return _eval_cmp

        if isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name):
                raise InvariantCompilationError("Only direct whitelisted function calls are allowed")
            fn_name = node.func.id
            if fn_name not in _SAFE_COMPILER_FUNCTIONS:
                raise InvariantCompilationError(f"Function {fn_name!r} is not whitelisted in invariant IR")
            if node.keywords:
                raise InvariantCompilationError("Keyword arguments are not supported in invariant IR")
            target_fn = _SAFE_COMPILER_FUNCTIONS[fn_name]
            arg_fns = tuple(cls._compile_node(a, allowed_vars) for a in node.args)
            return lambda env, _t=target_fn, _af=arg_fns: _t(*(f(env) for f in _af))

        if isinstance(node, ast.IfExp):
            test_fn = cls._compile_node(node.test, allowed_vars)
            body_fn = cls._compile_node(node.body, allowed_vars)
            orelse_fn = cls._compile_node(node.orelse, allowed_vars)
            return lambda env, _t=test_fn, _b=body_fn, _o=orelse_fn: _b(env) if bool(_t(env)) else _o(env)

        raise InvariantCompilationError(f"Forbidden AST construct in invariant IR: {type(node).__name__}")


@dataclass(frozen=True)
class CompiledInvariant:
    """Compiled runtime predicate bound to a `p4i/v2` Lean 4 `InvariantSpec`."""

    spec: InvariantSpec
    evaluator: Callable[[Mapping[str, Any]], Any]

    def can_evaluate(self, env: Mapping[str, Any]) -> bool:
        return all(var in env for var in self.spec.required_vars)

    def check(self, env: Mapping[str, Any], *, strict_missing: bool = False) -> InvariantCheckResult:
        missing = [v for v in self.spec.required_vars if v not in env]
        if missing:
            if strict_missing:
                raise P4IInvariantViolation(
                    theorem_id=self.spec.theorem_id,
                    invariant_number=self.spec.invariant_number,
                    module=self.spec.module,
                    lean_theorem=self.spec.lean_theorem,
                    message=f"Missing required invariant variables: {missing}",
                    predicate_expr=self.spec.predicate_expr,
                    witness={"missing_vars": missing},
                )
            return InvariantCheckResult(
                invariant_number=self.spec.invariant_number,
                theorem_id=self.spec.theorem_id,
                module=self.spec.module,
                lean_theorem=self.spec.lean_theorem,
                passed=True,
                skipped=True,
            )

        for var in self.spec.required_vars:
            val = env[var]
            if _contains_float(val):
                raise P4IInvariantViolation(
                    theorem_id=self.spec.theorem_id,
                    invariant_number=self.spec.invariant_number,
                    module=self.spec.module,
                    lean_theorem=self.spec.lean_theorem,
                    message=f"Float value rejected in exact integer invariant variable {var!r}",
                    predicate_expr=self.spec.predicate_expr,
                    witness={"rejected_var": var, "rejected_type": "float"},
                )

        ok = bool(self.evaluator(env))
        if ok:
            return InvariantCheckResult(
                invariant_number=self.spec.invariant_number,
                theorem_id=self.spec.theorem_id,
                module=self.spec.module,
                lean_theorem=self.spec.lean_theorem,
                passed=True,
                skipped=False,
            )
        witness = {var: env[var] for var in self.spec.required_vars}
        return InvariantCheckResult(
            invariant_number=self.spec.invariant_number,
            theorem_id=self.spec.theorem_id,
            module=self.spec.module,
            lean_theorem=self.spec.lean_theorem,
            passed=False,
            skipped=False,
            witness=witness,
        )


# ---------------------------------------------------------------------------
# Canonical 6 Core `p4i/v2` Invariant Specifications (Mirroring `p4i_invariants.lean`)
# ---------------------------------------------------------------------------

P4I_V2_INVARIANT_SPECS: tuple[InvariantSpec, ...] = (
    # Invariant 1: Exact escrow + bond zero-sum conservation (supply_drift == 0)
    InvariantSpec(
        invariant_number=1,
        theorem_id="P4I.Conservation.exact_escrow_bond_zero_sum",
        module="Conservation",
        lean_theorem="exact_escrow_bond_zero_sum",
        lean_signature=(
            "forall tx : TransitionReceipt, "
            "tx.supplyDrift = 0 /\\ tx.after.burned >= tx.before.burned /\\ "
            "tx.challengerBounty + listSum tx.tiebreakerPayouts + tx.workerVindicationComp + "
            "(tx.after.burned - tx.before.burned) = tx.totalSlash"
        ),
        predicate_expr=(
            "supply_before == sum_seq(balances_before) + escrow_before + sum_seq(bonds_before) + burned_before and "
            "supply_after == sum_seq(balances_after) + escrow_after + sum_seq(bonds_after) + burned_after and "
            "supply_drift == supply_after - supply_before and "
            "supply_drift == 0 and "
            "burned_after >= burned_before and "
            "slash_burn_delta == burned_after - burned_before and "
            "challenger_bounty_sats + sum_seq(tiebreaker_payouts) + worker_vindication_comp_sats + "
            "slash_burn_delta == total_slash_sats"
        ),
        required_vars=(
            "supply_before",
            "supply_after",
            "supply_drift",
            "balances_before",
            "balances_after",
            "escrow_before",
            "escrow_after",
            "bonds_before",
            "bonds_after",
            "burned_before",
            "burned_after",
            "slash_burn_delta",
            "challenger_bounty_sats",
            "tiebreaker_payouts",
            "worker_vindication_comp_sats",
            "total_slash_sats",
        ),
        plain_english=(
            "Total satoshis across liquid accounts, locked escrow, staked bonds, and "
            "burned supply remain conserved identically (supply_drift == 0) on every step."
        ),
    ),
    # Invariant 2: Non-negative account and bond balances
    InvariantSpec(
        invariant_number=2,
        theorem_id="P4I.Balances.non_negative_account_and_bond_balances",
        module="Balances",
        lean_theorem="non_negative_account_and_bond_balances",
        lean_signature=(
            "forall tx : TransitionReceipt, "
            "allNonNeg tx.before.balances /\\ allNonNeg tx.after.balances /\\ "
            "allNonNeg tx.before.bondsList /\\ allNonNeg tx.after.bondsList /\\ "
            "0 <= tx.before.escrow /\\ 0 <= tx.after.escrow /\\ "
            "0 <= tx.before.burned /\\ 0 <= tx.after.burned"
        ),
        predicate_expr=(
            "all_nonneg(balances_before) and all_nonneg(balances_after) and "
            "all_nonneg(bonds_before) and all_nonneg(bonds_after) and "
            "escrow_before >= 0 and escrow_after >= 0 and "
            "burned_before >= 0 and burned_after >= 0 and "
            "buyer_refund_sats >= 0 and challenger_bounty_sats >= 0 and "
            "worker_vindication_comp_sats >= 0 and all_nonneg(tiebreaker_payouts)"
        ),
        required_vars=(
            "balances_before",
            "balances_after",
            "bonds_before",
            "bonds_after",
            "escrow_before",
            "escrow_after",
            "burned_before",
            "burned_after",
            "buyer_refund_sats",
            "challenger_bounty_sats",
            "worker_vindication_comp_sats",
            "tiebreaker_payouts",
        ),
        plain_english=(
            "No liquid account balance, staked bond, escrow pool, burn sink, or "
            "settlement payout may ever become negative."
        ),
    ),
    # Invariant 3: Bond solvency (bond >= slash_amount)
    InvariantSpec(
        invariant_number=3,
        theorem_id="P4I.Slashing.bond_solvency_bound",
        module="Slashing",
        lean_theorem="bond_solvency_bound",
        lean_signature=(
            "forall tx : TransitionReceipt, "
            "0 <= tx.workerSlash /\\ tx.workerSlash <= tx.before.workerBond /\\ "
            "0 <= tx.verifierSlash /\\ tx.verifierSlash <= tx.before.verifierBond /\\ "
            "0 <= tx.challengerSlash /\\ tx.challengerSlash <= tx.before.challengerBond /\\ "
            "tx.totalSlash <= listSum tx.before.bondsList"
        ),
        predicate_expr=(
            "worker_slash_sats >= 0 and verifier_slash_sats >= 0 and challenger_slash_sats >= 0 and "
            "worker_bond_before >= worker_slash_sats and "
            "verifier_bond_before >= verifier_slash_sats and "
            "challenger_bond_before >= challenger_slash_sats and "
            "worker_bond_after == worker_bond_before - worker_slash_sats and "
            "verifier_bond_after == verifier_bond_before - verifier_slash_sats and "
            "implies(phase_after == 5, challenger_bond_after == 0) and "
            "total_slash_sats == worker_slash_sats + verifier_slash_sats + challenger_slash_sats and "
            "sum_seq(bonds_before) >= total_slash_sats"
        ),
        required_vars=(
            "worker_slash_sats",
            "verifier_slash_sats",
            "challenger_slash_sats",
            "worker_bond_before",
            "worker_bond_after",
            "verifier_bond_before",
            "verifier_bond_after",
            "challenger_bond_before",
            "challenger_bond_after",
            "phase_after",
            "total_slash_sats",
            "bonds_before",
        ),
        plain_english=(
            "Every slashing penalty must be backed by the penalized peer's locked bond "
            "(bond >= slash_amount), keeping post-slash bonds exact and solvent."
        ),
    ),
    # Invariant 4: Distinct worker / verifier / tie-breaker identity set
    InvariantSpec(
        invariant_number=4,
        theorem_id="P4I.Identity.distinct_role_identity_set",
        module="Identity",
        lean_theorem="distinct_role_identity_set",
        lean_signature=(
            "forall ids : IdentitySet, "
            "allDistinct ids.corePubkeys /\\ ids.worker != ids.verifier /\\ "
            "ids.worker not_in ids.tiebreakers /\\ ids.verifier not_in ids.tiebreakers"
        ),
        predicate_expr=(
            "all_nonempty(core_role_pubkeys) and "
            "all_distinct(core_role_pubkeys) and "
            "worker_pubkey != verifier_pubkey and "
            "not in_seq(worker_pubkey, tiebreaker_pubkeys) and "
            "not in_seq(verifier_pubkey, tiebreaker_pubkeys) and "
            "all_distinct(tiebreaker_pubkeys) and "
            "implies(has_challenger, "
            "challenger_pubkey != '' and "
            "challenger_pubkey != worker_pubkey and "
            "not in_seq(challenger_pubkey, tiebreaker_pubkeys))"
        ),
        required_vars=(
            "core_role_pubkeys",
            "worker_pubkey",
            "verifier_pubkey",
            "tiebreaker_pubkeys",
            "has_challenger",
            "challenger_pubkey",
        ),
        plain_english=(
            "Worker, primary verifier, and every tie-breaker committee member must hold "
            "pairwise distinct non-empty pubkeys (forbidding self-verification)."
        ),
    ),
    # Invariant 5: Monotonic commit -> reveal -> reexec -> [dispute ->] settle transitions
    InvariantSpec(
        invariant_number=5,
        theorem_id="P4I.Lifecycle.monotonic_phase_transition",
        module="Lifecycle",
        lean_theorem="monotonic_phase_transition",
        lean_signature=(
            "forall p1 p2 : Phase, ValidStep p1 p2 -> "
            "p1.rank < p2.rank /\\ p1 != Phase.settle /\\ seq1 < seq2"
        ),
        predicate_expr=(
            "phase_before >= 0 and phase_before < 5 and "
            "phase_after > phase_before and phase_after <= 5 and "
            "phase_seq_before >= 0 and phase_seq_after > phase_seq_before and "
            "((phase_before == 0 and phase_after == 1) or "
            "(phase_before == 1 and phase_after == 2) or "
            "(phase_before == 2 and phase_after == 3) or "
            "(phase_before == 3 and phase_after == 4) or "
            "(phase_before == 3 and phase_after == 5) or "
            "(phase_before == 4 and phase_after == 5))"
        ),
        required_vars=(
            "phase_before",
            "phase_after",
            "phase_seq_before",
            "phase_seq_after",
        ),
        plain_english=(
            "Job phases must advance strictly monotonically along created -> commit -> "
            "reveal -> reexec -> [dispute ->] settle with terminal finality at settle."
        ),
    ),
    # Invariant 6: 100% buyer refund guarantee on proven fraud
    InvariantSpec(
        invariant_number=6,
        theorem_id="P4I.Settlement.buyer_full_refund_on_proven_fraud",
        module="Settlement",
        lean_theorem="buyer_full_refund_on_proven_fraud",
        lean_signature=(
            "forall tx : TransitionReceipt, "
            "tx.after.phase = Phase.settle -> tx.fraudProven = true -> "
            "tx.buyerRefund = tx.before.initialEscrow /\\ "
            "tx.after.buyerBalance = tx.before.buyerBalance + tx.before.initialEscrow /\\ "
            "tx.workerBountyPaid = 0 /\\ tx.totalSlash > 0 /\\ "
            "(tx.committeeSize > 0 -> 3 * tx.fraudVotes >= 2 * tx.committeeSize)"
        ),
        predicate_expr=(
            "implies(phase_after == 5 and fraud_proven, "
            "escrow_after == 0 and "
            "buyer_refund_sats == initial_escrow_sats and "
            "buyer_balance_after == buyer_balance_before + initial_escrow_sats and "
            "worker_bounty_paid_sats == 0 and "
            "total_slash_sats > 0 and "
            "implies(committee_size > 0, 3 * fraud_votes >= 2 * committee_size))"
        ),
        required_vars=(
            "phase_after",
            "fraud_proven",
            "escrow_after",
            "buyer_refund_sats",
            "initial_escrow_sats",
            "buyer_balance_before",
            "buyer_balance_after",
            "worker_bounty_paid_sats",
            "total_slash_sats",
            "committee_size",
            "fraud_votes",
        ),
        plain_english=(
            "Whenever a job settles with proven fraud, the buyer receives 100% of "
            "initially locked escrow back, the dishonest worker gets zero payout, "
            "strictly positive slashing occurs, and any committee vote meets >= 2/3."
        ),
    ),
)


class P4IInvariantSuite:
    """Collection of compiled `p4i/v2` invariants with runtime enforcement."""

    def __init__(self, compiled: Sequence[CompiledInvariant]) -> None:
        self._compiled: tuple[CompiledInvariant, ...] = tuple(compiled)
        self._by_id: dict[str, CompiledInvariant] = {c.spec.theorem_id: c for c in self._compiled}
        self._by_number: dict[int, CompiledInvariant] = {c.spec.invariant_number: c for c in self._compiled}

    @property
    def invariants(self) -> tuple[CompiledInvariant, ...]:
        return self._compiled

    @property
    def theorem_ids(self) -> tuple[str, ...]:
        return tuple(c.spec.theorem_id for c in self._compiled)

    def get_by_id(self, theorem_id: str) -> CompiledInvariant:
        if theorem_id not in self._by_id:
            raise KeyError(f"Unknown p4i/v2 invariant theorem_id: {theorem_id!r}")
        return self._by_id[theorem_id]

    def get_by_number(self, number: int) -> CompiledInvariant:
        require_int(number, "invariant_number", minimum=1)
        if number not in self._by_number:
            raise KeyError(f"Unknown p4i/v2 invariant number: {number}")
        return self._by_number[number]

    def select(self, theorem_ids: Sequence[str] | None = None) -> tuple[CompiledInvariant, ...]:
        if theorem_ids is None:
            return self._compiled
        return tuple(self.get_by_id(tid) for tid in theorem_ids)

    def evaluate(
        self,
        env: Mapping[str, Any],
        *,
        theorem_ids: Sequence[str] | None = None,
        strict_missing: bool = False,
    ) -> list[InvariantCheckResult]:
        selected = self.select(theorem_ids)
        return [ci.check(env, strict_missing=strict_missing) for ci in selected]

    def enforce(
        self,
        env: Mapping[str, Any],
        *,
        theorem_ids: Sequence[str] | None = None,
        strict_missing: bool = False,
    ) -> list[InvariantCheckResult]:
        results = self.evaluate(env, theorem_ids=theorem_ids, strict_missing=strict_missing)
        failed = [r for r in results if not r.passed]
        if failed:
            first = failed[0]
            spec = self._by_id[first.theorem_id].spec
            raise P4IInvariantViolation(
                theorem_id=first.theorem_id,
                invariant_number=first.invariant_number,
                module=first.module,
                lean_theorem=first.lean_theorem,
                message=spec.plain_english,
                predicate_expr=spec.predicate_expr,
                witness=first.witness,
                all_violated_theorem_ids=tuple(r.theorem_id for r in failed),
            )
        return results


class P4IInvariantCompiler:
    """Compiles declarative `InvariantSpec` tuples into an executable `P4IInvariantSuite`."""

    def __init__(self, specs: Sequence[InvariantSpec] = P4I_V2_INVARIANT_SPECS) -> None:
        self._specs: tuple[InvariantSpec, ...] = tuple(specs)

    def compile_spec(self, spec: InvariantSpec) -> CompiledInvariant:
        allowed = frozenset(spec.required_vars)
        evaluator = _ExactIntExprCompiler.compile_expr(spec.predicate_expr, allowed)
        return CompiledInvariant(spec=spec, evaluator=evaluator)

    def compile_all(self) -> P4IInvariantSuite:
        return P4IInvariantSuite(tuple(self.compile_spec(spec) for spec in self._specs))

    def export_declarative_ir(self) -> dict[str, Any]:
        return {
            "protocol": "p4i/v2",
            "arithmetic_mode": "exact_integer_zero_float",
            "lean_spec_file": "p4i_invariants.lean",
            "invariant_count": len(self._specs),
            "invariants": [spec.to_ir_dict() for spec in self._specs],
        }


DEFAULT_COMPILER: P4IInvariantCompiler = P4IInvariantCompiler(P4I_V2_INVARIANT_SPECS)
DEFAULT_SUITE: P4IInvariantSuite = DEFAULT_COMPILER.compile_all()


# ---------------------------------------------------------------------------
# Live Runtime Decorator Guard (`@enforce_p4i_invariants`)
# ---------------------------------------------------------------------------

def enforce_p4i_invariants(
    func: F | None = None,
    *,
    suite: P4IInvariantSuite = DEFAULT_SUITE,
    theorem_ids: Sequence[str] | None = None,
    env_builder: Callable[..., Mapping[str, Any]] | None = None,
    audit_sink: list[list[InvariantCheckResult]] | None = None,
    strict_missing: bool = True,
) -> Any:
    """Decorator enforcing compiled `p4i/v2` invariants on every transition return value."""

    def _decorator(target: F) -> F:
        @functools.wraps(target)
        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            result = target(*args, **kwargs)
            if env_builder is not None:
                env = env_builder(result, *args, **kwargs)
            elif hasattr(result, "to_contract_env"):
                env = result.to_contract_env()
            elif isinstance(result, Mapping):
                env = result
            else:
                raise TypeError(
                    "Guarded function must return a P4ITransitionReceipt, a Mapping, "
                    "or supply an explicit `env_builder`"
                )
            checks = suite.enforce(env, theorem_ids=theorem_ids, strict_missing=strict_missing)
            if audit_sink is not None:
                audit_sink.append(checks)
            return result

        return _wrapped  # type: ignore[return-value]

    if func is not None:
        return _decorator(func)
    return _decorator


# ---------------------------------------------------------------------------
# Typed `p4i/v2` State Machine & Guarded Transition Operations
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class P4IIdentitySet:
    """Cryptographic role identities for one `p4i/v2` inference job."""

    worker_pubkey: str
    verifier_pubkey: str
    tiebreaker_pubkeys: tuple[str, ...]
    challenger_pubkey: str = ""

    def core_role_pubkeys(self) -> tuple[str, ...]:
        return (self.worker_pubkey, self.verifier_pubkey) + self.tiebreaker_pubkeys


@dataclass(frozen=True)
class P4IJobState:
    """Immutable exact-integer state snapshot for one `p4i/v2` job lifecycle."""

    job_id: str
    phase: int
    phase_seq: int
    identities: P4IIdentitySet
    buyer_balance: int
    worker_balance: int
    verifier_balance: int
    challenger_balance: int
    tiebreaker_balances: tuple[int, ...]
    escrow_sats: int
    initial_escrow_sats: int
    worker_bounty_sats: int
    verifier_bounty_sats: int
    worker_bond_sats: int
    verifier_bond_sats: int
    challenger_bond_sats: int
    tiebreaker_bonds: tuple[int, ...]
    burned_sats: int
    worker_commit_digest: str = ""
    verifier_commit_digest: str = ""
    worker_output_digest: str = ""
    verifier_output_digest: str = ""
    reexec_verdict: str = ""
    dispute_open: bool = False
    fraud_proven: bool = False
    colluding_verifier: bool = False
    committee_size: int = 0
    fraud_votes: int = 0
    settled_verdict: str = ""

    def balances_tuple(self) -> tuple[int, ...]:
        return (
            self.buyer_balance,
            self.worker_balance,
            self.verifier_balance,
            self.challenger_balance,
        ) + self.tiebreaker_balances

    def bonds_tuple(self) -> tuple[int, ...]:
        return (
            self.worker_bond_sats,
            self.verifier_bond_sats,
            self.challenger_bond_sats,
        ) + self.tiebreaker_bonds

    def total_supply(self) -> int:
        return (
            _fn_sum_seq(self.balances_tuple())
            + self.escrow_sats
            + _fn_sum_seq(self.bonds_tuple())
            + self.burned_sats
        )


@dataclass(frozen=True)
class P4ITransitionReceipt:
    """Auditable transition receipt between `before` and `after` `P4IJobState`."""

    op_name: str
    before: P4IJobState
    after: P4IJobState
    worker_slash_sats: int = 0
    verifier_slash_sats: int = 0
    challenger_slash_sats: int = 0
    buyer_refund_sats: int = 0
    worker_bounty_paid_sats: int = 0
    verifier_bounty_paid_sats: int = 0
    challenger_bounty_sats: int = 0
    tiebreaker_payouts: tuple[int, ...] = ()
    worker_vindication_comp_sats: int = 0
    slash_burn_delta: int = 0

    @property
    def total_slash_sats(self) -> int:
        return self.worker_slash_sats + self.verifier_slash_sats + self.challenger_slash_sats

    @property
    def supply_before(self) -> int:
        return self.before.total_supply()

    @property
    def supply_after(self) -> int:
        return self.after.total_supply()

    @property
    def supply_drift(self) -> int:
        return self.supply_after - self.supply_before

    def to_contract_env(self) -> dict[str, Any]:
        ids = self.after.identities
        return {
            # Invariant 1: Conservation
            "supply_before": self.supply_before,
            "supply_after": self.supply_after,
            "supply_drift": self.supply_drift,
            "balances_before": self.before.balances_tuple(),
            "balances_after": self.after.balances_tuple(),
            "escrow_before": self.before.escrow_sats,
            "escrow_after": self.after.escrow_sats,
            "bonds_before": self.before.bonds_tuple(),
            "bonds_after": self.after.bonds_tuple(),
            "burned_before": self.before.burned_sats,
            "burned_after": self.after.burned_sats,
            "slash_burn_delta": self.slash_burn_delta,
            "challenger_bounty_sats": self.challenger_bounty_sats,
            "tiebreaker_payouts": self.tiebreaker_payouts,
            "worker_vindication_comp_sats": self.worker_vindication_comp_sats,
            "total_slash_sats": self.total_slash_sats,
            # Invariant 2: Non-negative balances (reuses balances/bonds/escrow/burned)
            "buyer_refund_sats": self.buyer_refund_sats,
            # Invariant 3: Bond solvency
            "worker_slash_sats": self.worker_slash_sats,
            "verifier_slash_sats": self.verifier_slash_sats,
            "challenger_slash_sats": self.challenger_slash_sats,
            "worker_bond_before": self.before.worker_bond_sats,
            "worker_bond_after": self.after.worker_bond_sats,
            "verifier_bond_before": self.before.verifier_bond_sats,
            "verifier_bond_after": self.after.verifier_bond_sats,
            "challenger_bond_before": self.before.challenger_bond_sats,
            "challenger_bond_after": self.after.challenger_bond_sats,
            # Invariant 4: Distinct role identities
            "core_role_pubkeys": ids.core_role_pubkeys(),
            "worker_pubkey": ids.worker_pubkey.strip().lower(),
            "verifier_pubkey": ids.verifier_pubkey.strip().lower(),
            "tiebreaker_pubkeys": tuple(p.strip().lower() for p in ids.tiebreaker_pubkeys),
            "has_challenger": len(ids.challenger_pubkey.strip()) > 0,
            "challenger_pubkey": ids.challenger_pubkey.strip().lower(),
            # Invariant 5: Monotonic lifecycle
            "phase_before": self.before.phase,
            "phase_after": self.after.phase,
            "phase_seq_before": self.before.phase_seq,
            "phase_seq_after": self.after.phase_seq,
            # Invariant 6: 100% buyer refund on proven fraud
            "fraud_proven": self.after.fraud_proven,
            "initial_escrow_sats": self.before.initial_escrow_sats,
            "buyer_balance_before": self.before.buyer_balance,
            "buyer_balance_after": self.after.buyer_balance,
            "worker_bounty_paid_sats": self.worker_bounty_paid_sats,
            "committee_size": self.after.committee_size,
            "fraud_votes": self.after.fraud_votes,
        }


def create_p4i_job(
    *,
    job_id: str,
    identities: P4IIdentitySet,
    buyer_initial_balance: int,
    worker_balance: int,
    verifier_balance: int,
    challenger_balance: int,
    tiebreaker_balances: Sequence[int],
    worker_bounty_sats: int,
    verifier_bounty_sats: int,
    worker_bond_sats: int,
    verifier_bond_sats: int,
    tiebreaker_bonds: Sequence[int],
    burned_sats: int = 0,
) -> P4IJobState:
    """Initialize a `CREATED` `p4i/v2` job locking buyer escrow with exact conservation."""
    clean_id = require_nonempty_str(job_id, "job_id")
    b_init = require_int(buyer_initial_balance, "buyer_initial_balance", minimum=0)
    w_bal = require_int(worker_balance, "worker_balance", minimum=0)
    v_bal = require_int(verifier_balance, "verifier_balance", minimum=0)
    c_bal = require_int(challenger_balance, "challenger_balance", minimum=0)
    w_bounty = require_int(worker_bounty_sats, "worker_bounty_sats", minimum=1)
    v_bounty = require_int(verifier_bounty_sats, "verifier_bounty_sats", minimum=0)
    w_bond = require_int(worker_bond_sats, "worker_bond_sats", minimum=1)
    v_bond = require_int(verifier_bond_sats, "verifier_bond_sats", minimum=1)
    burned = require_int(burned_sats, "burned_sats", minimum=0)

    tb_bals = tuple(require_int(x, "tiebreaker_balance", minimum=0) for x in tiebreaker_balances)
    tb_bonds = tuple(require_int(x, "tiebreaker_bond", minimum=1) for x in tiebreaker_bonds)
    if len(tb_bals) != len(identities.tiebreaker_pubkeys) or len(tb_bonds) != len(identities.tiebreaker_pubkeys):
        raise ValueError("tiebreaker balances and bonds must match tiebreaker_pubkeys length")

    escrow = w_bounty + v_bounty
    if b_init < escrow:
        raise ValueError(f"Insufficient buyer balance ({b_init}) to fund escrow ({escrow})")

    # Enforce identity distinctness immediately at job creation
    DEFAULT_SUITE.enforce(
        {
            "core_role_pubkeys": identities.core_role_pubkeys(),
            "worker_pubkey": identities.worker_pubkey.strip().lower(),
            "verifier_pubkey": identities.verifier_pubkey.strip().lower(),
            "tiebreaker_pubkeys": tuple(p.strip().lower() for p in identities.tiebreaker_pubkeys),
            "has_challenger": len(identities.challenger_pubkey.strip()) > 0,
            "challenger_pubkey": identities.challenger_pubkey.strip().lower(),
        },
        theorem_ids=("P4I.Identity.distinct_role_identity_set",),
        strict_missing=True,
    )

    return P4IJobState(
        job_id=clean_id,
        phase=PHASE_CREATED,
        phase_seq=0,
        identities=identities,
        buyer_balance=b_init - escrow,
        worker_balance=w_bal,
        verifier_balance=v_bal,
        challenger_balance=c_bal,
        tiebreaker_balances=tb_bals,
        escrow_sats=escrow,
        initial_escrow_sats=escrow,
        worker_bounty_sats=w_bounty,
        verifier_bounty_sats=v_bounty,
        worker_bond_sats=w_bond,
        verifier_bond_sats=v_bond,
        challenger_bond_sats=0,
        tiebreaker_bonds=tb_bonds,
        burned_sats=burned,
    )


@enforce_p4i_invariants(strict_missing=True)
def step_commit(
    state: P4IJobState,
    *,
    worker_commit_digest: str,
    verifier_commit_digest: str,
) -> P4ITransitionReceipt:
    """Guarded transition `CREATED (0) -> COMMIT (1)` sealing worker & verifier commitments."""
    w_c = require_nonempty_str(worker_commit_digest, "worker_commit_digest")
    v_c = require_nonempty_str(verifier_commit_digest, "verifier_commit_digest")
    after = replace(
        state,
        phase=PHASE_COMMIT,
        phase_seq=state.phase_seq + 1,
        worker_commit_digest=w_c,
        verifier_commit_digest=v_c,
    )
    return P4ITransitionReceipt(op_name="commit", before=state, after=after)


@enforce_p4i_invariants(strict_missing=True)
def step_reveal(
    state: P4IJobState,
    *,
    worker_output_digest: str,
    verifier_output_digest: str,
) -> P4ITransitionReceipt:
    """Guarded transition `COMMIT (1) -> REVEAL (2)` opening sealed commitments."""
    w_o = require_nonempty_str(worker_output_digest, "worker_output_digest")
    v_o = require_nonempty_str(verifier_output_digest, "verifier_output_digest")
    after = replace(
        state,
        phase=PHASE_REVEAL,
        phase_seq=state.phase_seq + 1,
        worker_output_digest=w_o,
        verifier_output_digest=v_o,
    )
    return P4ITransitionReceipt(op_name="reveal", before=state, after=after)


@enforce_p4i_invariants(strict_missing=True)
def step_reexec(
    state: P4IJobState,
    *,
    reexec_verdict: str,
) -> P4ITransitionReceipt:
    """Guarded transition `REVEAL (2) -> REEXEC (3)` recording verifier comparison."""
    if reexec_verdict not in ("MATCH", "MISMATCH"):
        raise ValueError(f"reexec_verdict must be 'MATCH' or 'MISMATCH', got {reexec_verdict!r}")
    after = replace(
        state,
        phase=PHASE_REEXEC,
        phase_seq=state.phase_seq + 1,
        reexec_verdict=reexec_verdict,
    )
    return P4ITransitionReceipt(op_name="reexec", before=state, after=after)


@enforce_p4i_invariants(strict_missing=True)
def step_open_dispute(
    state: P4IJobState,
    *,
    dispute_bond_sats: int,
    challenger_pubkey: str = "",
    colluding_verifier: bool = False,
) -> P4ITransitionReceipt:
    """Guarded transition `REEXEC (3) -> DISPUTE (4)` locking challenger dispute bond."""
    d_bond = require_int(dispute_bond_sats, "dispute_bond_sats", minimum=1)
    if state.challenger_balance < d_bond:
        raise ValueError(
            f"Challenger balance ({state.challenger_balance}) < dispute_bond_sats ({d_bond})"
        )
    new_ids = state.identities
    if challenger_pubkey.strip():
        new_ids = replace(state.identities, challenger_pubkey=challenger_pubkey.strip())
    after = replace(
        state,
        phase=PHASE_DISPUTE,
        phase_seq=state.phase_seq + 1,
        identities=new_ids,
        challenger_balance=state.challenger_balance - d_bond,
        challenger_bond_sats=state.challenger_bond_sats + d_bond,
        dispute_open=True,
        colluding_verifier=bool(colluding_verifier),
    )
    return P4ITransitionReceipt(op_name="dispute", before=state, after=after)


@enforce_p4i_invariants(strict_missing=True)
def step_settle_honest(
    state: P4IJobState,
    *,
    committee_size: int = 0,
    fraud_votes: int = 0,
    challenger_slash_bps: int = 5_000,
    tiebreaker_share_bps: int = 3_000,
    worker_comp_bps: int = 4_000,
) -> P4ITransitionReceipt:
    """Guarded settlement `REEXEC/DISPUTE -> SETTLE (5)` for honest or vindicated worker."""
    c_size = require_int(committee_size, "committee_size", minimum=0)
    f_votes = require_int(fraud_votes, "fraud_votes", minimum=0)
    c_slash_bps = require_int(challenger_slash_bps, "challenger_slash_bps", minimum=0)
    tb_bps = require_int(tiebreaker_share_bps, "tiebreaker_share_bps", minimum=0)
    w_comp_bps = require_int(worker_comp_bps, "worker_comp_bps", minimum=0)
    if c_slash_bps > BPS_DENOM:
        raise ValueError("challenger_slash_bps must be <= 10000")
    if tb_bps + w_comp_bps > BPS_DENOM:
        raise ValueError("tiebreaker_share_bps + worker_comp_bps must be <= 10000")
    if c_size > 0 and f_votes > c_size:
        raise ValueError("fraud_votes cannot exceed committee_size")
    if c_size > 0 and (3 * f_votes) >= (2 * c_size):
        raise ValueError("Cannot settle honest when committee confirmed fraud (>= 2/3)")

    # Escrow pays worker and verifier identically
    w_pay = state.worker_bounty_sats
    v_pay = state.verifier_bounty_sats
    if w_pay + v_pay != state.escrow_sats:
        raise ValueError("Escrow does not match worker_bounty_sats + verifier_bounty_sats")

    # If a false dispute was opened, slash challenger's dispute bond strictly zero-sum
    c_slash = 0
    c_bond_refund = state.challenger_bond_sats
    w_comp = 0
    tb_payouts = tuple(0 for _ in state.tiebreaker_balances)
    burn_delta = 0

    if state.phase == PHASE_DISPUTE and state.challenger_bond_sats > 0:
        c_slash = (state.challenger_bond_sats * c_slash_bps) // BPS_DENOM
        c_bond_refund = state.challenger_bond_sats - c_slash
        w_comp = (c_slash * w_comp_bps) // BPS_DENOM
        tb_pool = (c_slash * tb_bps) // BPS_DENOM
        k = len(state.tiebreaker_balances)
        if k > 0:
            per_tb = tb_pool // k
            tb_payouts = tuple(per_tb for _ in range(k))
        else:
            tb_payouts = ()
        burn_delta = c_slash - w_comp - _fn_sum_seq(tb_payouts)

    new_tb_balances = tuple(b + p for b, p in zip(state.tiebreaker_balances, tb_payouts))
    after = replace(
        state,
        phase=PHASE_SETTLE,
        phase_seq=state.phase_seq + 1,
        worker_balance=state.worker_balance + w_pay + w_comp,
        verifier_balance=state.verifier_balance + v_pay,
        challenger_balance=state.challenger_balance + c_bond_refund,
        tiebreaker_balances=new_tb_balances,
        escrow_sats=0,
        challenger_bond_sats=0,
        burned_sats=state.burned_sats + burn_delta,
        fraud_proven=False,
        committee_size=c_size,
        fraud_votes=f_votes,
        settled_verdict="HONEST_VINDICATED" if state.phase == PHASE_DISPUTE else "HONEST_SETTLE",
    )
    return P4ITransitionReceipt(
        op_name="settle_honest",
        before=state,
        after=after,
        challenger_slash_sats=c_slash,
        worker_bounty_paid_sats=w_pay,
        verifier_bounty_paid_sats=v_pay,
        tiebreaker_payouts=tb_payouts,
        worker_vindication_comp_sats=w_comp,
        slash_burn_delta=burn_delta,
    )


@enforce_p4i_invariants(strict_missing=True)
def step_settle_fraud(
    state: P4IJobState,
    *,
    worker_slash_bps: int = 5_000,
    verifier_slash_bps: int = 0,
    challenger_bounty_bps: int = 5_000,
    tiebreaker_share_bps: int = 2_000,
    committee_size: int = 0,
    fraud_votes: int = 0,
) -> P4ITransitionReceipt:
    """Guarded settlement `REEXEC/DISPUTE -> SETTLE (5)` on proven fraud.

    Guarantees:
      - 100% buyer refund (`buyer_refund_sats == state.initial_escrow_sats`)
      - Zero dishonest worker bounty payout
      - Solvent worker (and optional colluding verifier) slashing (`<= bond`)
      - Exact zero-sum distribution (`supply_drift == 0`) with remainder burned
      - Exact-integer `>= 2/3` supermajority when adjudicated by tie-breaker committee.
    """
    w_s_bps = require_int(worker_slash_bps, "worker_slash_bps", minimum=1)
    v_s_bps = require_int(verifier_slash_bps, "verifier_slash_bps", minimum=0)
    c_b_bps = require_int(challenger_bounty_bps, "challenger_bounty_bps", minimum=0)
    tb_bps = require_int(tiebreaker_share_bps, "tiebreaker_share_bps", minimum=0)
    c_size = require_int(committee_size, "committee_size", minimum=0)
    f_votes = require_int(fraud_votes, "fraud_votes", minimum=0)

    if w_s_bps > BPS_DENOM or v_s_bps > BPS_DENOM:
        raise ValueError("slash_bps cannot exceed 10000")
    if c_b_bps + tb_bps > BPS_DENOM:
        raise ValueError("challenger_bounty_bps + tiebreaker_share_bps cannot exceed 10000")
    if c_size > 0 and (f_votes > c_size or (3 * f_votes) < (2 * c_size)):
        raise ValueError("Proven fraud settlement requires exact-integer 3 * fraud_votes >= 2 * committee_size")

    w_slash = max(1, (state.worker_bond_sats * w_s_bps) // BPS_DENOM)
    if w_slash > state.worker_bond_sats:
        w_slash = state.worker_bond_sats

    v_slash = 0
    if state.colluding_verifier and v_s_bps > 0:
        v_slash = max(1, (state.verifier_bond_sats * v_s_bps) // BPS_DENOM)
        if v_slash > state.verifier_bond_sats:
            v_slash = state.verifier_bond_sats

    total_slash = w_slash + v_slash
    challenger_bounty = (total_slash * c_b_bps) // BPS_DENOM
    tb_pool = (total_slash * tb_bps) // BPS_DENOM
    k = len(state.tiebreaker_balances)
    if k > 0 and c_size > 0:
        per_tb = tb_pool // k
        tb_payouts = tuple(per_tb for _ in range(k))
    else:
        tb_payouts = tuple(0 for _ in range(k))
    burn_delta = total_slash - challenger_bounty - _fn_sum_seq(tb_payouts)

    buyer_refund = state.initial_escrow_sats
    new_tb_balances = tuple(b + p for b, p in zip(state.tiebreaker_balances, tb_payouts))

    # Return honest challenger's dispute bond alongside challenger slash bounty
    after = replace(
        state,
        phase=PHASE_SETTLE,
        phase_seq=state.phase_seq + 1,
        buyer_balance=state.buyer_balance + buyer_refund,
        challenger_balance=state.challenger_balance + state.challenger_bond_sats + challenger_bounty,
        tiebreaker_balances=new_tb_balances,
        escrow_sats=0,
        worker_bond_sats=state.worker_bond_sats - w_slash,
        verifier_bond_sats=state.verifier_bond_sats - v_slash,
        challenger_bond_sats=0,
        burned_sats=state.burned_sats + burn_delta,
        fraud_proven=True,
        committee_size=c_size,
        fraud_votes=f_votes,
        settled_verdict="FRAUD_SLASHED_COLLUSION" if v_slash > 0 else "FRAUD_SLASHED",
    )
    return P4ITransitionReceipt(
        op_name="settle_fraud",
        before=state,
        after=after,
        worker_slash_sats=w_slash,
        verifier_slash_sats=v_slash,
        buyer_refund_sats=buyer_refund,
        worker_bounty_paid_sats=0,
        verifier_bounty_paid_sats=0,
        challenger_bounty_sats=challenger_bounty,
        tiebreaker_payouts=tb_payouts,
        slash_burn_delta=burn_delta,
    )


# ---------------------------------------------------------------------------
# 1,000-Trial Randomized State-Machine Fuzzer & 6/6 Bug-Injection Audit
# ---------------------------------------------------------------------------

def _hex_pubkey(rng: random.Random, tag: int) -> str:
    """Generate a deterministic 64-hex synthetic test pubkey."""
    return f"{tag:08x}{rng.getrandbits(224):056x}"


class P4IStateMachineFuzzer:
    """Deterministic randomized state-machine fuzzer and adversarial bug-catcher."""

    def __init__(self, *, seed: int = 20261202, suite: P4IInvariantSuite = DEFAULT_SUITE) -> None:
        self.seed = require_int(seed, "seed")
        self.suite = suite

    def _random_valid_job(self, rng: random.Random, trial_idx: int, *, high_precision: bool = False) -> P4IJobState:
        tb_count = 3 if (trial_idx % 2 == 0) else 5
        base_tag = (trial_idx + 1) * 16
        w_pk = _hex_pubkey(rng, base_tag + 1)
        v_pk = _hex_pubkey(rng, base_tag + 2)
        tb_pks = tuple(_hex_pubkey(rng, base_tag + 3 + i) for i in range(tb_count))
        c_pk = _hex_pubkey(rng, base_tag + 10)

        scale = (10 ** 15) if high_precision else 1
        w_bounty = rng.randint(100, 500_000) * scale + rng.randint(1, 97)
        v_bounty = rng.randint(50, 100_000) * scale + rng.randint(0, 53)
        escrow = w_bounty + v_bounty

        buyer_init = escrow + rng.randint(0, 1_000_000) * scale + rng.randint(0, 999)
        w_bal = rng.randint(10_000, 500_000) * scale
        v_bal = rng.randint(10_000, 500_000) * scale
        c_bal = rng.randint(50_000, 1_000_000) * scale
        tb_bals = tuple(rng.randint(0, 200_000) * scale for _ in range(tb_count))

        w_bond = rng.randint(50_000, 5_000_000) * scale + rng.randint(1, 99)
        v_bond = rng.randint(50_000, 5_000_000) * scale + rng.randint(1, 99)
        tb_bonds = tuple(rng.randint(50_000, 1_000_000) * scale for _ in range(tb_count))
        burned = rng.randint(0, 100_000) * scale

        ids = P4IIdentitySet(
            worker_pubkey=w_pk,
            verifier_pubkey=v_pk,
            tiebreaker_pubkeys=tb_pks,
            challenger_pubkey=c_pk,
        )
        return create_p4i_job(
            job_id=f"p4i-fuzz-{trial_idx:04d}",
            identities=ids,
            buyer_initial_balance=buyer_init,
            worker_balance=w_bal,
            verifier_balance=v_bal,
            challenger_balance=c_bal,
            tiebreaker_balances=tb_bals,
            worker_bounty_sats=w_bounty,
            verifier_bounty_sats=v_bounty,
            worker_bond_sats=w_bond,
            verifier_bond_sats=v_bond,
            tiebreaker_bonds=tb_bonds,
            burned_sats=burned,
        )

    def fuzz_valid_lifecycles(self, *, trials: int = 1_000) -> dict[str, Any]:
        """Run `trials` randomized full `p4i/v2` lifecycles proving 0 invariant violations."""
        require_int(trials, "trials", minimum=1)
        rng = random.Random(self.seed)

        scenario_counts: dict[str, int] = {
            "HONEST_DIRECT": 0,
            "PROVEN_FRAUD_WORKER": 0,
            "PROVEN_FRAUD_COLLUDING_VERIFIER": 0,
            "FALSE_DISPUTE_WORKER_VINDICATED": 0,
        }
        total_transitions = 0
        passed_trials = 0
        failed_trials = 0
        max_abs_supply_drift = 0
        high_precision_trials = 0

        for idx in range(trials):
            high_prec = (idx % 20 == 0)
            if high_prec:
                high_precision_trials += 1
            state = self._random_valid_job(rng, idx, high_precision=high_prec)
            initial_supply = state.total_supply()
            scenario_roll = idx % 4

            try:
                r1 = step_commit(
                    state,
                    worker_commit_digest=f"{rng.getrandbits(256):064x}",
                    verifier_commit_digest=f"{rng.getrandbits(256):064x}",
                )
                r2 = step_reveal(
                    r1.after,
                    worker_output_digest=f"{rng.getrandbits(256):064x}",
                    verifier_output_digest=f"{rng.getrandbits(256):064x}",
                )
                step_receipts: list[P4ITransitionReceipt] = [r1, r2]

                if scenario_roll == 0:
                    # Clean honest direct settlement: CREATED -> COMMIT -> REVEAL -> REEXEC -> SETTLE
                    r3 = step_reexec(r2.after, reexec_verdict="MATCH")
                    r4 = step_settle_honest(r3.after)
                    step_receipts.extend((r3, r4))
                    scenario_counts["HONEST_DIRECT"] += 1
                elif scenario_roll == 1:
                    # Worker fraud caught -> tie-breaker >= 2/3 supermajority -> worker slashed, 100% buyer refund
                    r3 = step_reexec(r2.after, reexec_verdict="MISMATCH")
                    d_bond = rng.randint(1, max(1, r3.after.challenger_balance // 4))
                    r4 = step_open_dispute(r3.after, dispute_bond_sats=d_bond, colluding_verifier=False)
                    k = len(r4.after.tiebreaker_balances)
                    min_votes = (2 * k + 2) // 3
                    f_votes = rng.randint(min_votes, k)
                    c_bps = rng.randint(1_000, 6_000)
                    tb_bps = rng.randint(500, 3_000)
                    r5 = step_settle_fraud(
                        r4.after,
                        worker_slash_bps=rng.randint(1_000, 10_000),
                        verifier_slash_bps=0,
                        challenger_bounty_bps=c_bps,
                        tiebreaker_share_bps=tb_bps,
                        committee_size=k,
                        fraud_votes=f_votes,
                    )
                    step_receipts.extend((r3, r4, r5))
                    scenario_counts["PROVEN_FRAUD_WORKER"] += 1
                elif scenario_roll == 2:
                    # Colluding verifier falsely attested MATCH -> independent challenger catches both
                    r3 = step_reexec(r2.after, reexec_verdict="MATCH")
                    d_bond = rng.randint(1, max(1, r3.after.challenger_balance // 4))
                    r4 = step_open_dispute(r3.after, dispute_bond_sats=d_bond, colluding_verifier=True)
                    k = len(r4.after.tiebreaker_balances)
                    min_votes = (2 * k + 2) // 3
                    f_votes = rng.randint(min_votes, k)
                    r5 = step_settle_fraud(
                        r4.after,
                        worker_slash_bps=rng.randint(2_500, 10_000),
                        verifier_slash_bps=rng.randint(2_500, 10_000),
                        challenger_bounty_bps=5_000,
                        tiebreaker_share_bps=2_000,
                        committee_size=k,
                        fraud_votes=f_votes,
                    )
                    step_receipts.extend((r3, r4, r5))
                    scenario_counts["PROVEN_FRAUD_COLLUDING_VERIFIER"] += 1
                else:
                    # False dispute -> tie-breaker vindicates worker -> challenger bond slashed zero-sum
                    r3 = step_reexec(r2.after, reexec_verdict="MISMATCH")
                    d_bond = rng.randint(1, max(1, r3.after.challenger_balance // 4))
                    r4 = step_open_dispute(r3.after, dispute_bond_sats=d_bond, colluding_verifier=False)
                    k = len(r4.after.tiebreaker_balances)
                    # Strictly less than 2/3 fraud votes -> worker vindicated
                    max_fraud = (2 * k - 1) // 3
                    f_votes = rng.randint(0, max_fraud)
                    r5 = step_settle_honest(
                        r4.after,
                        committee_size=k,
                        fraud_votes=f_votes,
                        challenger_slash_bps=rng.randint(2_000, 10_000),
                        tiebreaker_share_bps=3_000,
                        worker_comp_bps=4_000,
                    )
                    step_receipts.extend((r3, r4, r5))
                    scenario_counts["FALSE_DISPUTE_WORKER_VINDICATED"] += 1

                for rec in step_receipts:
                    total_transitions += 1
                    drift = abs(rec.supply_drift)
                    if drift > max_abs_supply_drift:
                        max_abs_supply_drift = drift
                    if rec.after.total_supply() != initial_supply:
                        raise AssertionError("Multi-step cumulative supply drift detected")
                passed_trials += 1
            except (P4IInvariantViolation, AssertionError, ValueError):
                failed_trials += 1

        return {
            "seed": self.seed,
            "total_trials": trials,
            "passed_trials": passed_trials,
            "failed_trials": failed_trials,
            "invariant_violations": failed_trials,
            "total_guarded_transitions": total_transitions,
            "max_abs_supply_drift": max_abs_supply_drift,
            "high_precision_gt_2p53_trials": high_precision_trials,
            "scenarios": scenario_counts,
        }

    def _build_buggy_receipt(
        self,
        bug_id: str,
        rng: random.Random,
        trial_idx: int,
    ) -> P4ITransitionReceipt:
        """Synthesize a surgically isolated adversarial transition for each of the 6 invariants."""
        state = self._random_valid_job(rng, trial_idx + 10_000, high_precision=(trial_idx % 10 == 0))
        r1 = step_commit(
            state,
            worker_commit_digest=f"{rng.getrandbits(256):064x}",
            verifier_commit_digest=f"{rng.getrandbits(256):064x}",
        )
        r2 = step_reveal(
            r1.after,
            worker_output_digest=f"{rng.getrandbits(256):064x}",
            verifier_output_digest=f"{rng.getrandbits(256):064x}",
        )

        if bug_id == "BUG_1_SUPPLY_DRIFT_MINT":
            r3 = step_reexec(r2.after, reexec_verdict="MATCH")
            clean = step_settle_honest(r3.after)
            phantom_mint = rng.randint(1, 500)
            bad_after = replace(clean.after, worker_balance=clean.after.worker_balance + phantom_mint)
            return replace(clean, after=bad_after)

        if bug_id == "BUG_2_NEGATIVE_BALANCE_OVERDRAW":
            r3 = step_reexec(r2.after, reexec_verdict="MATCH")
            clean = step_settle_honest(r3.after)
            overdraw = clean.after.buyer_balance + rng.randint(1, 1_000)
            # Zero-sum overdraw so ONLY Invariant 2 (non-negative balance) is violated
            bad_after = replace(
                clean.after,
                buyer_balance=clean.after.buyer_balance - overdraw,
                worker_balance=clean.after.worker_balance + overdraw,
            )
            return replace(clean, after=bad_after)

        if bug_id == "BUG_3_INSOLVENT_BOND_SLASH":
            r3 = step_reexec(r2.after, reexec_verdict="MISMATCH")
            d_bond = rng.randint(1, max(1, r3.after.challenger_balance // 4))
            r4 = step_open_dispute(r3.after, dispute_bond_sats=d_bond)
            k = len(r4.after.tiebreaker_balances)
            clean = step_settle_fraud(
                r4.after,
                worker_slash_bps=10_000,
                challenger_bounty_bps=5_000,
                tiebreaker_share_bps=2_000,
                committee_size=k,
                fraud_votes=k,
            )
            # Slash exceeds worker_bond_before by `excess`, funded from liquid worker_balance so
            # conservation & non-negativity still hold and ONLY Invariant 3 (bond solvency) breaks!
            excess = rng.randint(1, max(1, min(500, clean.after.worker_balance)))
            bad_after = replace(
                clean.after,
                worker_balance=clean.after.worker_balance - excess,
                burned_sats=clean.after.burned_sats + excess,
            )
            return replace(
                clean,
                after=bad_after,
                worker_slash_sats=clean.worker_slash_sats + excess,
                slash_burn_delta=clean.slash_burn_delta + excess,
            )

        if bug_id == "BUG_4_DUPLICATE_ROLE_IDENTITY":
            r3 = step_reexec(r2.after, reexec_verdict="MATCH")
            ids = r3.after.identities
            mode = trial_idx % 4
            if mode == 0:
                bad_ids = replace(ids, verifier_pubkey=ids.worker_pubkey)
            elif mode == 1:
                bad_ids = replace(ids, tiebreaker_pubkeys=(ids.worker_pubkey,) + ids.tiebreaker_pubkeys[1:])
            elif mode == 2:
                bad_ids = replace(ids, tiebreaker_pubkeys=(ids.verifier_pubkey,) + ids.tiebreaker_pubkeys[1:])
            else:
                bad_ids = replace(ids, tiebreaker_pubkeys=(ids.tiebreaker_pubkeys[0], ids.tiebreaker_pubkeys[0]) + ids.tiebreaker_pubkeys[2:])
            return replace(r3, after=replace(r3.after, identities=bad_ids))

        if bug_id == "BUG_5_NON_MONOTONIC_PHASE_SKIP":
            mode = trial_idx % 4
            if mode == 0:
                # Skip reveal & reexec: COMMIT (1) -> SETTLE (5)
                bad_after = replace(r1.after, phase=PHASE_SETTLE, phase_seq=r1.after.phase_seq + 1)
                return P4ITransitionReceipt(op_name="bug_skip_to_settle", before=r1.after, after=bad_after)
            if mode == 1:
                # Backward phase regression: REVEAL (2) -> COMMIT (1)
                bad_after = replace(r2.after, phase=PHASE_COMMIT, phase_seq=r2.after.phase_seq + 1)
                return P4ITransitionReceipt(op_name="bug_regress_to_commit", before=r2.after, after=bad_after)
            if mode == 2:
                # Same-phase replay: REVEAL (2) -> REVEAL (2)
                bad_after = replace(r2.after, phase=PHASE_REVEAL, phase_seq=r2.after.phase_seq + 1)
                return P4ITransitionReceipt(op_name="bug_replay_reveal", before=r2.after, after=bad_after)
            # Post-settlement mutation: SETTLE (5) -> SETTLE (5)
            r3 = step_reexec(r2.after, reexec_verdict="MATCH")
            r4 = step_settle_honest(r3.after)
            bad_after = replace(r4.after, phase=PHASE_SETTLE, phase_seq=r4.after.phase_seq + 1)
            return P4ITransitionReceipt(op_name="bug_post_settle_replay", before=r4.after, after=bad_after)

        if bug_id == "BUG_6_PARTIAL_BUYER_REFUND_ON_FRAUD":
            r3 = step_reexec(r2.after, reexec_verdict="MISMATCH")
            d_bond = rng.randint(1, max(1, r3.after.challenger_balance // 4))
            r4 = step_open_dispute(r3.after, dispute_bond_sats=d_bond)
            k = len(r4.after.tiebreaker_balances)
            clean = step_settle_fraud(
                r4.after,
                worker_slash_bps=5_000,
                challenger_bounty_bps=5_000,
                tiebreaker_share_bps=2_000,
                committee_size=k,
                fraud_votes=k,
            )
            # Skim part of buyer's locked escrow to verifier while preserving total supply == 0
            skim = rng.randint(1, max(1, clean.buyer_refund_sats))
            bad_after = replace(
                clean.after,
                buyer_balance=clean.after.buyer_balance - skim,
                verifier_balance=clean.after.verifier_balance + skim,
            )
            return replace(clean, after=bad_after, buyer_refund_sats=clean.buyer_refund_sats - skim)

        raise ValueError(f"Unknown intentional bug_id: {bug_id!r}")

    def fuzz_intentional_bugs(self, *, trials_per_bug: int = 100) -> dict[str, Any]:
        """Run adversarial trials across all 6 bug classes verifying 6/6 (100%) exact catches."""
        require_int(trials_per_bug, "trials_per_bug", minimum=1)
        rng = random.Random(self.seed ^ 0x5A5A5A5A)

        bug_catalog: tuple[tuple[str, str], ...] = (
            ("BUG_1_SUPPLY_DRIFT_MINT", "P4I.Conservation.exact_escrow_bond_zero_sum"),
            ("BUG_2_NEGATIVE_BALANCE_OVERDRAW", "P4I.Balances.non_negative_account_and_bond_balances"),
            ("BUG_3_INSOLVENT_BOND_SLASH", "P4I.Slashing.bond_solvency_bound"),
            ("BUG_4_DUPLICATE_ROLE_IDENTITY", "P4I.Identity.distinct_role_identity_set"),
            ("BUG_5_NON_MONOTONIC_PHASE_SKIP", "P4I.Lifecycle.monotonic_phase_transition"),
            ("BUG_6_PARTIAL_BUYER_REFUND_ON_FRAUD", "P4I.Settlement.buyer_full_refund_on_proven_fraud"),
        )

        bug_reports: list[dict[str, Any]] = []
        total_trials = 0
        total_caught_exact = 0
        total_missed = 0

        for bug_id, expected_tid in bug_catalog:
            caught_exact = 0
            caught_sole_violation = 0
            missed = 0
            sample_witness: dict[str, Any] = {}

            for t in range(trials_per_bug):
                total_trials += 1
                receipt = self._build_buggy_receipt(bug_id, rng, t)
                try:
                    self.suite.enforce(receipt.to_contract_env(), strict_missing=True)
                    missed += 1
                    total_missed += 1
                except P4IInvariantViolation as exc:
                    if exc.theorem_id == expected_tid:
                        caught_exact += 1
                        total_caught_exact += 1
                        if exc.all_violated_theorem_ids == (expected_tid,):
                            caught_sole_violation += 1
                        if not sample_witness:
                            sample_witness = exc.to_dict()
                    else:
                        missed += 1
                        total_missed += 1

            bug_reports.append(
                {
                    "bug_id": bug_id,
                    "expected_theorem_id": expected_tid,
                    "trials": trials_per_bug,
                    "caught_exact": caught_exact,
                    "caught_sole_violation": caught_sole_violation,
                    "missed": missed,
                    "sample_witness": sample_witness,
                }
            )

        classes_100_pct = sum(1 for r in bug_reports if r["caught_exact"] == r["trials"] and r["missed"] == 0)
        return {
            "seed": self.seed,
            "bug_classes_tested": len(bug_catalog),
            "bug_classes_caught_100_pct": classes_100_pct,
            "total_trials": total_trials,
            "total_caught_exact": total_caught_exact,
            "total_missed": total_missed,
            "all_6_of_6_caught": classes_100_pct == 6 and total_missed == 0,
            "bugs": bug_reports,
        }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="p4i/v2 Formal Conservation & Slashing Invariant Bridge (exact integer, zero float)."
    )
    parser.add_argument("--summary", action="store_true", help="Print compiled invariant catalog summary JSON.")
    parser.add_argument("--export-ir", action="store_true", help="Export declarative AST IR JSON.")
    parser.add_argument("--fuzz", action="store_true", help="Run randomized state-machine fuzzer and 6/6 bug audit.")
    parser.add_argument("--trials", type=int, default=1_000, help="Number of valid lifecycle fuzz trials (default: 1000).")
    parser.add_argument("--bug-trials", type=int, default=100, help="Trials per intentional bug class (default: 100).")
    parser.add_argument("--seed", type=int, default=20261202, help="Deterministic PRNG seed.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if not (args.summary or args.export_ir or args.fuzz):
        args.summary = True

    if args.export_ir:
        payload = DEFAULT_COMPILER.export_declarative_ir()
        print(json.dumps(format_exact(payload), indent=2, sort_keys=True))
        return 0

    if args.fuzz:
        fuzzer = P4IStateMachineFuzzer(seed=args.seed)
        valid_rep = fuzzer.fuzz_valid_lifecycles(trials=args.trials)
        bug_rep = fuzzer.fuzz_intentional_bugs(trials_per_bug=args.bug_trials)
        out = {
            "protocol": "p4i/v2",
            "arithmetic_mode": "exact_integer_zero_float",
            "valid_lifecycle_fuzz": valid_rep,
            "intentional_bug_audit": bug_rep,
        }
        print(json.dumps(format_exact(out), indent=2, sort_keys=True))
        ok = (valid_rep["invariant_violations"] == 0) and bool(bug_rep["all_6_of_6_caught"])
        return 0 if ok else 1

    summary = {
        "protocol": "p4i/v2",
        "arithmetic_mode": "exact_integer_zero_float",
        "lean_spec_file": "p4i_invariants.lean",
        "invariant_count": len(DEFAULT_SUITE.invariants),
        "invariants": [
            {
                "invariant_number": ci.spec.invariant_number,
                "theorem_id": ci.spec.theorem_id,
                "module": ci.spec.module,
                "lean_theorem": ci.spec.lean_theorem,
                "plain_english": ci.spec.plain_english,
            }
            for ci in DEFAULT_SUITE.invariants
        ],
    }
    print(json.dumps(format_exact(summary), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
