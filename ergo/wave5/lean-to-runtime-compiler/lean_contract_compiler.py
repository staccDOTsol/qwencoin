#!/usr/bin/env python3
"""Formal Theorem-to-Runtime Contract Compiler & Counterexample Fuzzer (cascades-lean).

Pure Python standard library implementation using 100% exact arbitrary-precision
integer and `fractions.Fraction` arithmetic — ZERO floating-point operations,
ZERO float literals, ZERO `/` true-division operators, and ZERO `eval()`.

Declaratively encodes executable contract specifications for all 8 `cascades-lean`
formal proof modules into one unified runtime contract engine:
  1. SingleTarget         — reserve/NAV conservation, floor-rounding solvency,
                            constant-product monotonicity, non-negative reserves
  2. GraphSchedule        — multi-hop flow conservation, triangular arb optimal
                            sizing (D*r/3), surplus conservation (D*eps^2/2),
                            free-loop acyclicity
  3. YieldScaling         — harmonic saturation peak (s*(1-s)*W <= W/4 at s=1/2),
                            StakePool yield conservation, pro-rata no-dilution mint,
                            yield sublinearity
  4. UniversalBounds      — permanent-shock LVR vs burn boundary (|u_a-u_b| > 8f),
                            strict reserve bound, effective-vs-spot slippage bound,
                            fee-rate conservation bounds
  5. NonlinearCLMM        — concentrated liquidity active-tick solvency, exact
                            virtual-reserve invariant (x_virt * y_virt >= L^2),
                            CLMM swap conservation, LVR concentration amplification
  6. NetLedger            — zero fee-leak conservation, non-negative balances,
                            headline closed-system zero-sum law
                            (`no_strictly_positive_closed_system`), multi-asset
                            unit-for-unit conservation
  7. FullDynamics         — cumulative burn monotonicity, multi-step supply
                            invariance, exact LP-vs-HODL regime trichotomy
                            (squared AM-GM without floats), mean-reversion vs trend
  8. CompoundingAndLimits — discrete compounding bounded by exact (1+r)^n,
                            geometric reserve decay floor, StakePool share-index
                            monotonicity, asymptotic supply-cap geometric limit

Compiles every declarative specification via a safe exact-rational AST compiler into:
  (a) Runtime decorator guards (`@enforce_conservation_contracts`) wrapping any
      AMM, bonding-curve, StakePool, CLMM, or multi-account state transition and
      immediately raising `ConservationContractViolation(theorem_id=...)` if even
      one single unit of value is created from thin air.
  (b) A deterministic counterexample fuzzer (`DeterministicContractFuzzer`) proving
      valid transitions pass 1000/1000 randomized cases while intentionally buggy
      transitions (ceil rounding, fee leak, negative reserve, 1-unit thin-air mint,
      StakePool dilution, compounding overclaim, LVR overclaim, CLMM invariant
      break) are caught 100% with the exact violated `theorem_id`.

Scope note:
  Experimental open-source mathematical research and verification tooling only.
  Formal runtime contracts verify mathematical conservation identities of modeled
  state transitions; they do not constitute financial advice, investment offers,
  or third-party smart-contract security audits.
"""
from __future__ import annotations

import argparse
import ast
import functools
import json
import math
import random
import sys
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Callable, Mapping, Sequence, TypeVar

# ---------------------------------------------------------------------------
# Protocol & Exact Rational Constants (Zero Floats)
# ---------------------------------------------------------------------------

BPS_DENOM: int = 10_000
COIN: int = 100_000_000

CASCADES_LEAN_MODULES: tuple[str, ...] = (
    "SingleTarget",
    "GraphSchedule",
    "YieldScaling",
    "UniversalBounds",
    "NonlinearCLMM",
    "NetLedger",
    "FullDynamics",
    "CompoundingAndLimits",
)

F = TypeVar("F", bound=Callable[..., Any])


# ---------------------------------------------------------------------------
# Exact Integer & Rational Helpers (Zero Float, Zero `/` True Division)
# ---------------------------------------------------------------------------

def require_int(value: Any, name: str) -> int:
    """Reject booleans, floats, and non-integers strictly."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an exact int, got {type(value).__name__}")
    return value


def require_exact_number(value: Any, name: str) -> int | Fraction:
    """Accept only exact `int` (not `bool`) or `Fraction`."""
    if isinstance(value, bool):
        raise TypeError(f"{name} must be exact int or Fraction, got bool")
    if isinstance(value, (int, Fraction)):
        return value
    raise TypeError(f"{name} must be exact int or Fraction, got {type(value).__name__}")


def to_fraction(value: int | Fraction) -> Fraction:
    """Convert an exact integer or Fraction into a Fraction without float coercion."""
    if isinstance(value, bool):
        raise TypeError("bool cannot be coerced to exact Fraction")
    if isinstance(value, Fraction):
        return value
    if isinstance(value, int):
        return Fraction(value, 1)
    raise TypeError(f"Expected int or Fraction, got {type(value).__name__}")


def rat(numerator: int | Fraction, denominator: int | Fraction) -> Fraction:
    """Exact rational division numerator / denominator without using `/`."""
    a = to_fraction(numerator)
    b = to_fraction(denominator)
    if b.numerator == 0:
        raise ZeroDivisionError("Exact rational division by zero")
    return Fraction(a.numerator * b.denominator, a.denominator * b.numerator)


def floor_frac(value: int | Fraction) -> int:
    """Exact floor of an integer or Fraction."""
    if isinstance(value, bool):
        raise TypeError("bool is not a numeric value")
    if isinstance(value, int):
        return value
    if isinstance(value, Fraction):
        return value.numerator // value.denominator
    raise TypeError(f"Expected int or Fraction, got {type(value).__name__}")


def ceil_div(numerator: int, denominator: int) -> int:
    """Exact integer ceiling division (used strictly for intentional bug models)."""
    require_int(numerator, "numerator")
    require_int(denominator, "denominator")
    if denominator <= 0:
        raise ValueError("denominator must be strictly positive")
    if numerator < 0:
        raise ValueError("numerator must be non-negative")
    return (numerator + denominator - 1) // denominator


def pow_frac(base: int | Fraction, exponent: int) -> Fraction:
    """Exact integer-exponent power of a Fraction (non-negative integer exponent)."""
    require_int(exponent, "exponent")
    if exponent < 0:
        raise ValueError("exponent must be non-negative")
    f = to_fraction(base)
    return Fraction(f.numerator ** exponent, f.denominator ** exponent)


def _contains_float(value: Any) -> bool:
    """Recursively detect any floating-point value inside nested exact inputs."""
    if isinstance(value, float):
        return True
    if isinstance(value, (list, tuple)):
        return any(_contains_float(v) for v in value)
    if isinstance(value, Mapping):
        return any(_contains_float(v) for v in value.values())
    return False


def format_exact(value: Any) -> Any:
    """Convert exact nested values into JSON-safe representation with zero floats."""
    if isinstance(value, bool) or value is None or isinstance(value, (int, str)):
        return value
    if isinstance(value, Fraction):
        if value.denominator == 1:
            return value.numerator
        return f"{value.numerator}/{value.denominator}"
    if isinstance(value, (list, tuple)):
        return [format_exact(v) for v in value]
    if isinstance(value, Mapping):
        return {str(k): format_exact(v) for k, v in value.items()}
    raise TypeError(f"Unsupported non-exact value type in witness: {type(value).__name__}")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class ContractCompilationError(ValueError):
    """Raised when a declarative contract specification fails static AST validation."""


class ConservationContractViolation(AssertionError):
    """Raised immediately when a guarded transition violates a compiled theorem."""

    def __init__(
        self,
        theorem_id: str,
        module: str,
        message: str,
        *,
        lean_signature: str = "",
        predicate_expr: str = "",
        witness: Mapping[str, Any] | None = None,
        all_violated_theorem_ids: tuple[str, ...] = (),
    ) -> None:
        self.theorem_id = theorem_id
        self.module = module
        self.lean_signature = lean_signature
        self.predicate_expr = predicate_expr
        self.witness: dict[str, Any] = dict(witness) if witness is not None else {}
        self.all_violated_theorem_ids: tuple[str, ...] = (
            all_violated_theorem_ids if all_violated_theorem_ids else (theorem_id,)
        )
        super().__init__(f"[{theorem_id}] ({module}) {message}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "theorem_id": self.theorem_id,
            "module": self.module,
            "message": str(self),
            "lean_signature": self.lean_signature,
            "predicate_expr": self.predicate_expr,
            "all_violated_theorem_ids": list(self.all_violated_theorem_ids),
            "witness": format_exact(self.witness),
        }


# ---------------------------------------------------------------------------
# Declarative Specification IR & Exact-Rational AST Compiler
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TheoremSpec:
    """Declarative specification for one formal `cascades-lean` theorem."""

    theorem_id: str
    module: str
    lean_signature: str
    predicate_expr: str
    domain: str
    required_vars: tuple[str, ...]
    plain_english: str

    def to_ir_dict(self) -> dict[str, Any]:
        return {
            "theorem_id": self.theorem_id,
            "module": self.module,
            "lean_signature": self.lean_signature,
            "predicate_expr": self.predicate_expr,
            "domain": self.domain,
            "required_vars": list(self.required_vars),
            "plain_english": self.plain_english,
        }


@dataclass(frozen=True)
class TheoremCheckResult:
    """Outcome of evaluating one compiled theorem against a transition environment."""

    theorem_id: str
    module: str
    passed: bool
    skipped: bool
    witness: dict[str, Any] = field(default_factory=dict)


def _fn_implies(premise: Any, conclusion: Any) -> bool:
    return (not bool(premise)) or bool(conclusion)


def _fn_sum_seq(seq: Sequence[int | Fraction]) -> int | Fraction:
    total: int | Fraction = 0
    for item in seq:
        require_exact_number(item, "seq_item")
        total = total + item
    return total


def _fn_all_nonneg(seq: Sequence[int | Fraction]) -> bool:
    for item in seq:
        require_exact_number(item, "seq_item")
        if item < 0:
            return False
    return True


def _fn_all_le_floor(
    payouts: Sequence[int],
    shares: Sequence[int],
    total_shares: int,
    distributable: int,
) -> bool:
    require_int(total_shares, "total_shares")
    require_int(distributable, "distributable")
    if len(payouts) != len(shares):
        return False
    for payout, share in zip(payouts, shares):
        require_int(payout, "payout")
        require_int(share, "share")
        if payout < 0 or share < 0:
            return False
        if payout * total_shares > share * distributable:
            return False
    return True


def _fn_all_hop_conserved(
    hop_ins: Sequence[int],
    hop_outs: Sequence[int],
) -> bool:
    if len(hop_ins) == 0 or len(hop_ins) != len(hop_outs):
        return False
    for idx in range(len(hop_ins) - 1):
        require_int(hop_ins[idx + 1], "hop_in")
        require_int(hop_outs[idx], "hop_out")
        if hop_ins[idx + 1] > hop_outs[idx]:
            return False
    return True


def _fn_isqrt(value: int) -> int:
    require_int(value, "isqrt_arg")
    if value < 0:
        raise ValueError("isqrt requires non-negative integer")
    return math.isqrt(value)


def _fn_abs(value: int | Fraction) -> int | Fraction:
    require_exact_number(value, "abs_arg")
    return abs(value)


def _fn_min(*args: int | Fraction) -> int | Fraction:
    for a in args:
        require_exact_number(a, "min_arg")
    return min(args)


def _fn_max(*args: int | Fraction) -> int | Fraction:
    for a in args:
        require_exact_number(a, "max_arg")
    return max(args)


_SAFE_COMPILER_FUNCTIONS: dict[str, Callable[..., Any]] = {
    "rat": rat,
    "floor_frac": floor_frac,
    "pow_frac": pow_frac,
    "implies": _fn_implies,
    "sum_seq": _fn_sum_seq,
    "all_nonneg": _fn_all_nonneg,
    "all_le_floor": _fn_all_le_floor,
    "all_hop_conserved": _fn_all_hop_conserved,
    "isqrt": _fn_isqrt,
    "abs": _fn_abs,
    "min": _fn_min,
    "max": _fn_max,
}


class _ExactExprCompiler:
    """Compiles a declarative exact-rational predicate string into a Python closure.

    Strictly forbids float constants, true division (`/`), attribute lookups,
    subscripts, comprehensions, lambdas, or non-whitelisted function calls.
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
            raise ContractCompilationError(f"Invalid predicate syntax: {exc}") from exc
        return cls._compile_node(tree.body, allowed_vars)

    @classmethod
    def _compile_node(
        cls,
        node: ast.AST,
        allowed_vars: frozenset[str],
    ) -> Callable[[Mapping[str, Any]], Any]:
        if isinstance(node, ast.Constant):
            if isinstance(node.value, float):
                raise ContractCompilationError("Float constants are strictly forbidden in contract IR")
            if not isinstance(node.value, (int, bool, str)):
                raise ContractCompilationError(f"Unsupported constant type: {type(node.value).__name__}")
            val = node.value
            return lambda _env, _v=val: _v

        if isinstance(node, ast.Name):
            if node.id not in allowed_vars:
                raise ContractCompilationError(f"Undeclared variable in contract predicate: {node.id!r}")
            var_name = node.id
            return lambda env, _k=var_name: env[_k]

        if isinstance(node, ast.UnaryOp):
            operand_fn = cls._compile_node(node.operand, allowed_vars)
            if isinstance(node.op, ast.Not):
                return lambda env, _f=operand_fn: not bool(_f(env))
            if isinstance(node.op, ast.USub):
                return lambda env, _f=operand_fn: -require_exact_number(_f(env), "usub")
            if isinstance(node.op, ast.UAdd):
                return lambda env, _f=operand_fn: +require_exact_number(_f(env), "uadd")
            raise ContractCompilationError(f"Unsupported unary op: {type(node.op).__name__}")

        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Div):
                raise ContractCompilationError("True division `/` is forbidden; use exact rat(a, b) or //")
            left_fn = cls._compile_node(node.left, allowed_vars)
            right_fn = cls._compile_node(node.right, allowed_vars)
            if isinstance(node.op, ast.Add):
                return lambda env, _l=left_fn, _r=right_fn: (
                    require_exact_number(_l(env), "lhs") + require_exact_number(_r(env), "rhs")
                )
            if isinstance(node.op, ast.Sub):
                return lambda env, _l=left_fn, _r=right_fn: (
                    require_exact_number(_l(env), "lhs") - require_exact_number(_r(env), "rhs")
                )
            if isinstance(node.op, ast.Mult):
                return lambda env, _l=left_fn, _r=right_fn: (
                    require_exact_number(_l(env), "lhs") * require_exact_number(_r(env), "rhs")
                )
            if isinstance(node.op, ast.FloorDiv):
                return lambda env, _l=left_fn, _r=right_fn: (
                    require_int(_l(env), "lhs") // require_int(_r(env), "rhs")
                )
            if isinstance(node.op, ast.Mod):
                return lambda env, _l=left_fn, _r=right_fn: (
                    require_int(_l(env), "lhs") % require_int(_r(env), "rhs")
                )
            raise ContractCompilationError(f"Unsupported binary op: {type(node.op).__name__}")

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
            raise ContractCompilationError(f"Unsupported bool op: {type(node.op).__name__}")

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
                        raise ContractCompilationError(f"Unsupported comparison op: {type(op).__name__}")
                    if not ok:
                        return False
                    lhs = rhs
                return True

            return _eval_cmp

        if isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name):
                raise ContractCompilationError("Only direct whitelisted function calls are allowed")
            fn_name = node.func.id
            if fn_name not in _SAFE_COMPILER_FUNCTIONS:
                raise ContractCompilationError(f"Function {fn_name!r} is not whitelisted in contract IR")
            if node.keywords:
                raise ContractCompilationError("Keyword arguments are not supported in contract IR")
            target_fn = _SAFE_COMPILER_FUNCTIONS[fn_name]
            arg_fns = tuple(cls._compile_node(a, allowed_vars) for a in node.args)
            return lambda env, _t=target_fn, _af=arg_fns: _t(*(f(env) for f in _af))

        if isinstance(node, ast.IfExp):
            test_fn = cls._compile_node(node.test, allowed_vars)
            body_fn = cls._compile_node(node.body, allowed_vars)
            orelse_fn = cls._compile_node(node.orelse, allowed_vars)
            return lambda env, _t=test_fn, _b=body_fn, _o=orelse_fn: _b(env) if bool(_t(env)) else _o(env)

        raise ContractCompilationError(f"Forbidden AST construct in contract IR: {type(node).__name__}")


@dataclass(frozen=True)
class CompiledTheorem:
    """Compiled executable contract predicate bound to a `cascades-lean` TheoremSpec."""

    spec: TheoremSpec
    evaluator: Callable[[Mapping[str, Any]], Any]

    def can_evaluate(self, env: Mapping[str, Any]) -> bool:
        return all(var in env for var in self.spec.required_vars)

    def check(self, env: Mapping[str, Any], *, strict_missing: bool = False) -> TheoremCheckResult:
        missing = [v for v in self.spec.required_vars if v not in env]
        if missing:
            if strict_missing:
                raise ConservationContractViolation(
                    theorem_id=self.spec.theorem_id,
                    module=self.spec.module,
                    message=f"Missing required contract variables: {missing}",
                    lean_signature=self.spec.lean_signature,
                    predicate_expr=self.spec.predicate_expr,
                    witness={"missing_vars": missing},
                )
            return TheoremCheckResult(
                theorem_id=self.spec.theorem_id,
                module=self.spec.module,
                passed=True,
                skipped=True,
            )

        # Strict zero-float runtime guard on all bound variables (including nested sequences)
        for var in self.spec.required_vars:
            val = env[var]
            if _contains_float(val):
                raise ConservationContractViolation(
                    theorem_id=self.spec.theorem_id,
                    module=self.spec.module,
                    message=f"Float value rejected in exact contract variable {var!r}",
                    lean_signature=self.spec.lean_signature,
                    predicate_expr=self.spec.predicate_expr,
                    witness={"rejected_var": var, "rejected_type": "float"},
                )

        ok = bool(self.evaluator(env))
        if ok:
            return TheoremCheckResult(
                theorem_id=self.spec.theorem_id,
                module=self.spec.module,
                passed=True,
                skipped=False,
            )
        witness = {var: env[var] for var in self.spec.required_vars}
        return TheoremCheckResult(
            theorem_id=self.spec.theorem_id,
            module=self.spec.module,
            passed=False,
            skipped=False,
            witness=witness,
        )


# ---------------------------------------------------------------------------
# Canonical Declarative Specification Catalog (All 8 `cascades-lean` Modules)
# ---------------------------------------------------------------------------

CASCADES_LEAN_SPECS: tuple[TheoremSpec, ...] = (
    # =======================================================================
    # Module 1: SingleTarget (4 compiled theorems)
    # =======================================================================
    TheoremSpec(
        theorem_id="SingleTarget.non_negative_reserves",
        module="SingleTarget",
        lean_signature="forall x1 y1 S1 B0 B1, x1 >= 0 /\\ y1 >= 0 /\\ S1 >= 0 /\\ B1 >= B0 >= 0",
        predicate_expr=(
            "reserve_x_after >= 0 and reserve_y_after >= 0 and "
            "supply_after >= 0 and burned_before >= 0 and burned_after >= burned_before"
        ),
        domain="AMM",
        required_vars=(
            "reserve_x_after",
            "reserve_y_after",
            "supply_after",
            "burned_before",
            "burned_after",
        ),
        plain_english="No single-target pool reserve or supply may become negative, and burned supply cannot shrink.",
    ),
    TheoremSpec(
        theorem_id="SingleTarget.floor_rounding_solvency",
        module="SingleTarget",
        lean_signature="forall out num den, den > 0 -> 0 <= out /\\ out * den <= num",
        predicate_expr=(
            "exact_out_den > 0 and actual_out >= 0 and "
            "actual_out * exact_out_den <= exact_out_num"
        ),
        domain="AMM",
        required_vars=("actual_out", "exact_out_num", "exact_out_den"),
        plain_english="Discrete integer outputs must round down (floor) so rounding dust never mints value out of thin air.",
    ),
    TheoremSpec(
        theorem_id="SingleTarget.constant_product_monotonicity",
        module="SingleTarget",
        lean_signature="forall x0 y0 dx_net x1 y1, is_cp -> x1 > 0 /\\ y1 > 0 /\\ (x0 + dx_net) * y1 >= x0 * y0",
        predicate_expr=(
            "implies(is_constant_product, "
            "reserve_x_after > 0 and reserve_y_after > 0 and "
            "reserve_x_after >= reserve_x_before + dx_net and "
            "(reserve_x_before + dx_net) * reserve_y_after >= reserve_x_before * reserve_y_before)"
        ),
        domain="AMM",
        required_vars=(
            "is_constant_product",
            "reserve_x_before",
            "reserve_y_before",
            "reserve_x_after",
            "reserve_y_after",
            "dx_net",
        ),
        plain_english="Constant-product swap transitions must preserve or increase invariant k = x * y with strictly positive reserves.",
    ),
    TheoremSpec(
        theorem_id="SingleTarget.reserve_nav_conservation",
        module="SingleTarget",
        lean_signature="forall S0 B_sh R0 NAV, (S0 - B_sh) * NAV = R0",
        predicate_expr=(
            "implies(has_nav_backing and supply_after > 0, "
            "supply_before - burned_delta == supply_after and "
            "reserve_backing_after >= 0 and redeemed_out >= 0 and "
            "reserve_backing_after + redeemed_out == reserve_backing_before and "
            "supply_after * nav_after == reserve_backing_after)"
        ),
        domain="BONDING_CURVE",
        required_vars=(
            "has_nav_backing",
            "supply_before",
            "supply_after",
            "burned_delta",
            "reserve_backing_before",
            "reserve_backing_after",
            "redeemed_out",
            "nav_after",
        ),
        plain_english="Burning or redeeming shares preserves exact reserve-backed NAV identity (S_0 - B_sh) * NAV = R_after.",
    ),
    # =======================================================================
    # Module 2: GraphSchedule (4 compiled theorems)
    # =======================================================================
    TheoremSpec(
        theorem_id="GraphSchedule.path_flow_conservation",
        module="GraphSchedule",
        lean_signature="forall hops, all_nonneg(in) /\\ all_nonneg(out) /\\ (forall i, in[i+1] <= out[i])",
        predicate_expr=(
            "all_nonneg(hop_ins) and all_nonneg(hop_outs) and "
            "all_hop_conserved(hop_ins, hop_outs)"
        ),
        domain="GRAPH_ROUTING",
        required_vars=("hop_ins", "hop_outs"),
        plain_english="No scheduled multi-hop route may inject intermediate tokens between consecutive hops.",
    ),
    TheoremSpec(
        theorem_id="GraphSchedule.triangular_arb_optimal_size",
        module="GraphSchedule",
        lean_signature="forall D r q_opt q_exec, D > 0 /\\ r >= 0 -> q_opt = D * r / 3 /\\ 0 <= q_exec <= q_opt",
        predicate_expr=(
            "implies(is_triangular_arb, "
            "depth > 0 and spread_frac >= 0 and "
            "q_opt == rat(depth * spread_frac, 3) and "
            "0 <= q_exec and q_exec <= q_opt)"
        ),
        domain="GRAPH_ROUTING",
        required_vars=("is_triangular_arb", "depth", "spread_frac", "q_opt", "q_exec"),
        plain_english="Optimal triangular arbitrage trade size on symmetric depth D with spread r equals q = D * r / 3.",
    ),
    TheoremSpec(
        theorem_id="GraphSchedule.triangular_arb_surplus_bound",
        module="GraphSchedule",
        lean_signature="forall D eps surplus, surplus <= D * eps^2 / 2 /\\ surplus + pool_delta + fees = 0",
        predicate_expr=(
            "implies(is_triangular_arb, "
            "surplus_bound == rat(depth * spread_frac * spread_frac, 2) and "
            "realized_surplus <= surplus_bound and "
            "total_fees >= 0 and "
            "realized_surplus + aggregate_pool_delta + total_fees == 0)"
        ),
        domain="GRAPH_ROUTING",
        required_vars=(
            "is_triangular_arb",
            "depth",
            "spread_frac",
            "surplus_bound",
            "realized_surplus",
            "aggregate_pool_delta",
            "total_fees",
        ),
        plain_english="Triangular arbitrage surplus cannot exceed D * eps^2 / 2 and must sum to zero with pool reserve deltas and fees.",
    ),
    TheoremSpec(
        theorem_id="GraphSchedule.schedule_acyclicity_no_free_loop",
        module="GraphSchedule",
        lean_signature="forall in_amt out_amt, closed_cycle /\\ price_prod = 1 /\\ fees >= 0 -> out_amt <= in_amt",
        predicate_expr=(
            "implies(is_closed_cycle and cycle_price_product == 1 and all_fees_nonneg, "
            "amount_out <= amount_in)"
        ),
        domain="GRAPH_ROUTING",
        required_vars=(
            "is_closed_cycle",
            "cycle_price_product",
            "all_fees_nonneg",
            "amount_in",
            "amount_out",
        ),
        plain_english="Under consistent pool prices and non-negative fees, no closed routing cycle can return more than its input.",
    ),
    # =======================================================================
    # Module 3: YieldScaling (4 compiled theorems)
    # =======================================================================
    TheoremSpec(
        theorem_id="YieldScaling.harmonic_saturation_peak",
        module="YieldScaling",
        lean_signature="forall s W, 0 <= s <= 1 -> D_eff = s*(1-s)*W /\\ D_eff <= W/4",
        predicate_expr=(
            "0 <= sovereign_share and sovereign_share <= 1 and total_depth >= 0 and "
            "effective_depth == sovereign_share * (1 - sovereign_share) * total_depth and "
            "effective_depth * 4 <= total_depth and "
            "implies(sovereign_share == 0 or sovereign_share == 1, effective_depth == 0)"
        ),
        domain="STAKE_POOL",
        required_vars=("sovereign_share", "total_depth", "effective_depth"),
        plain_english="Harmonic depth D_eff = s * (1 - s) * W peaks uniquely at sovereign share s = 1/2 (W/4) and collapses to 0 as s -> 1.",
    ),
    TheoremSpec(
        theorem_id="YieldScaling.pro_rata_no_dilution_mint",
        module="YieldScaling",
        lean_signature="forall R0 S0 d m R1 S1, m * R0 <= d * S0 /\\ R1 * S0 >= R0 * S1",
        predicate_expr=(
            "implies(is_deposit and shares_before > 0 and reserve_before > 0, "
            "deposit_amount >= 0 and minted_shares >= 0 and "
            "minted_shares * reserve_before <= deposit_amount * shares_before and "
            "reserve_after * shares_before >= reserve_before * shares_after)"
        ),
        domain="STAKE_POOL",
        required_vars=(
            "is_deposit",
            "reserve_before",
            "reserve_after",
            "shares_before",
            "shares_after",
            "deposit_amount",
            "minted_shares",
        ),
        plain_english="StakePool share minting on deposit must floor-round so new deposits never dilute existing holders' backing per share.",
    ),
    TheoremSpec(
        theorem_id="YieldScaling.stakepool_yield_conservation",
        module="YieldScaling",
        lean_signature="forall payouts dust R0 R1 inflow, sum(payouts) + dust + R1 = R0 + inflow",
        predicate_expr=(
            "all_nonneg(staker_payouts) and undistributed_dust >= 0 and "
            "external_reward_inflow >= 0 and pool_reserve_after >= 0 and "
            "sum_seq(staker_payouts) + undistributed_dust + pool_reserve_after == "
            "pool_reserve_before + external_reward_inflow and "
            "implies(total_shares > 0, all_le_floor(staker_payouts, staker_shares, total_shares, distributable_reward))"
        ),
        domain="STAKE_POOL",
        required_vars=(
            "staker_payouts",
            "staker_shares",
            "total_shares",
            "distributable_reward",
            "undistributed_dust",
            "external_reward_inflow",
            "pool_reserve_before",
            "pool_reserve_after",
        ),
        plain_english="Every unit of distributed StakePool reward plus retained dust must match actual reserve and external inflow identically.",
    ),
    TheoremSpec(
        theorem_id="YieldScaling.yield_scaling_sublinearity",
        module="YieldScaling",
        lean_signature="forall inflow payouts R0 R1, inflow = 0 -> sum(payouts) + (R1 - R0) <= 0",
        predicate_expr=(
            "implies(external_reward_inflow == 0, "
            "sum_seq(staker_payouts) + (pool_reserve_after - pool_reserve_before) <= 0)"
        ),
        domain="STAKE_POOL",
        required_vars=(
            "external_reward_inflow",
            "staker_payouts",
            "pool_reserve_before",
            "pool_reserve_after",
        ),
        plain_english="With zero external fee inflow, closed StakePool accounting yields zero positive net aggregate gain.",
    ),
    # =======================================================================
    # Module 4: UniversalBounds (4 compiled theorems)
    # =======================================================================
    TheoremSpec(
        theorem_id="UniversalBounds.lvr_vs_burn_threshold",
        module="UniversalBounds",
        lean_signature="forall u_a u_b f, |u_a - u_b| > 8 * f -> not burn_beats_lvr",
        predicate_expr=(
            "fee_frac >= 0 and "
            "burn_minus_lvr_margin == 8 * fee_frac - abs(shock_u_a - shock_u_b) and "
            "implies(abs(shock_u_a - shock_u_b) > 8 * fee_frac, not claimed_burn_beats_lvr)"
        ),
        domain="UNIVERSAL",
        required_vars=(
            "shock_u_a",
            "shock_u_b",
            "fee_frac",
            "burn_minus_lvr_margin",
            "claimed_burn_beats_lvr",
        ),
        plain_english="Burn-only pools lose to permanent-shock Loss-Versus-Rebalancing (LVR) strictly whenever |u_a - u_b| > 8 * f.",
    ),
    TheoremSpec(
        theorem_id="UniversalBounds.output_strictly_below_reserve",
        module="UniversalBounds",
        lean_signature="forall y0 dx dy, is_cp /\\ y0 > 0 /\\ dx >= 0 -> 0 <= dy < y0",
        predicate_expr=(
            "implies(is_constant_product and reserve_y_before > 0 and dx >= 0, "
            "0 <= dy and dy < reserve_y_before)"
        ),
        domain="AMM",
        required_vars=("is_constant_product", "reserve_y_before", "dx", "dy"),
        plain_english="No finite trade into a constant-product pool can drain 100% of the output reserve.",
    ),
    TheoremSpec(
        theorem_id="UniversalBounds.effective_price_worse_than_spot",
        module="UniversalBounds",
        lean_signature="forall x0 y0 dx dy, is_cp /\\ dx > 0 -> dy * x0 <= dx * y0",
        predicate_expr=(
            "implies(is_constant_product and dx > 0 and reserve_x_before > 0 and reserve_y_before > 0, "
            "dy * reserve_x_before <= dx * reserve_y_before)"
        ),
        domain="AMM",
        required_vars=("is_constant_product", "reserve_x_before", "reserve_y_before", "dx", "dy"),
        plain_english="Convex AMM execution price (dy / dx) can never beat the pre-trade marginal spot price (y_0 / x_0).",
    ),
    TheoremSpec(
        theorem_id="UniversalBounds.fee_conservation_bounds",
        module="UniversalBounds",
        lean_signature="forall fee_bps fee_charged gross_in, 0 <= fee_bps < 10000 /\\ 0 <= fee_charged <= gross_in",
        predicate_expr=(
            "0 <= fee_bps and fee_bps < 10000 and "
            "0 <= fee_charged and fee_charged <= gross_input"
        ),
        domain="UNIVERSAL",
        required_vars=("fee_bps", "fee_charged", "gross_input"),
        plain_english="Fee basis points must lie in [0, 9999] and charged fees can never be negative or exceed gross input.",
    ),
    # =======================================================================
    # Module 5: NonlinearCLMM (4 compiled theorems)
    # =======================================================================
    TheoremSpec(
        theorem_id="NonlinearCLMM.active_tick_solvency",
        module="NonlinearCLMM",
        lean_signature="forall sp_a sp0 sp1 sp_b x1 y1 L, 0 < sp_a <= sp1 <= sp_b /\\ x1 >= 0 /\\ y1 >= 0 /\\ L >= 0",
        predicate_expr=(
            "sp_lower > 0 and sp_lower < sp_upper and "
            "sp_lower <= sp_before and sp_before <= sp_upper and "
            "sp_lower <= sp_after and sp_after <= sp_upper and "
            "x_real_after >= 0 and y_real_after >= 0 and liquidity_after >= 0"
        ),
        domain="CLMM",
        required_vars=(
            "sp_lower",
            "sp_upper",
            "sp_before",
            "sp_after",
            "x_real_after",
            "y_real_after",
            "liquidity_after",
        ),
        plain_english="Active CLMM tick prices must stay within [sp_lower, sp_upper] with non-negative real reserves and liquidity.",
    ),
    TheoremSpec(
        theorem_id="NonlinearCLMM.virtual_reserve_invariant",
        module="NonlinearCLMM",
        lean_signature="forall x1 y1 L sp_a sp_b, (x1 + L/sp_b) * (y1 + L*sp_a) >= L^2",
        predicate_expr=(
            "liquidity_after > 0 and sp_upper > 0 and "
            "(x_real_after + rat(liquidity_after, sp_upper)) * "
            "(y_real_after + liquidity_after * sp_lower) >= liquidity_after * liquidity_after"
        ),
        domain="CLMM",
        required_vars=(
            "x_real_after",
            "y_real_after",
            "liquidity_after",
            "sp_lower",
            "sp_upper",
        ),
        plain_english="Concentrated-liquidity virtual reserves (x_real + L/sp_b) * (y_real + L*sp_a) must never fall below L^2.",
    ),
    TheoremSpec(
        theorem_id="NonlinearCLMM.clmm_swap_value_conservation",
        module="NonlinearCLMM",
        lean_signature="forall x0 x1 y0 y1 dx dy fee L sp0 sp1, x1 - x0 + fee = dx /\\ y0 - y1 = dy <= L*(sp0 - sp1)",
        predicate_expr=(
            "fee_x_extracted >= 0 and dx >= 0 and dy >= 0 and "
            "x_real_after - x_real_before + fee_x_extracted == dx and "
            "y_real_before - y_real_after == dy and "
            "sp_after <= sp_before and "
            "dy <= liquidity_after * (sp_before - sp_after)"
        ),
        domain="CLMM",
        required_vars=(
            "x_real_before",
            "x_real_after",
            "y_real_before",
            "y_real_after",
            "dx",
            "dy",
            "fee_x_extracted",
            "liquidity_after",
            "sp_before",
            "sp_after",
        ),
        plain_english="CLMM swap accounting must conserve exact X/Y reserve deltas and cap Y output at L * (sp_before - sp_after).",
    ),
    TheoremSpec(
        theorem_id="NonlinearCLMM.concentrated_lvr_amplification",
        module="NonlinearCLMM",
        lean_signature="forall sp_a sp_b base_lvr amp_lvr, kappa = sp_b/(sp_b - sp_a) > 1 /\\ amp_lvr = kappa * base_lvr",
        predicate_expr=(
            "sp_lower > 0 and sp_lower < sp_upper and base_lvr >= 0 and "
            "kappa == rat(sp_upper, sp_upper - sp_lower) and "
            "kappa > 1 and amplified_lvr == kappa * base_lvr"
        ),
        domain="CLMM",
        required_vars=("sp_lower", "sp_upper", "kappa", "base_lvr", "amplified_lvr"),
        plain_english="Narrowing a CLMM range multiplies both fee density and LVR by identical concentration factor kappa > 1.",
    ),
    # =======================================================================
    # Module 6: NetLedger (4 compiled theorems)
    # =======================================================================
    TheoremSpec(
        theorem_id="NetLedger.zero_fee_leak_conservation",
        module="NetLedger",
        lean_signature="forall f_chg f_lp f_proto f_burn, f_lp + f_proto + f_burn = f_chg",
        predicate_expr=(
            "fee_charged >= 0 and fee_to_lp >= 0 and fee_to_protocol >= 0 and fee_burned >= 0 and "
            "fee_to_lp + fee_to_protocol + fee_burned == fee_charged"
        ),
        domain="LEDGER",
        required_vars=("fee_charged", "fee_to_lp", "fee_to_protocol", "fee_burned"),
        plain_english="Every charged fee unit must be explicitly routed to LPs, protocol vault, or burn sink with zero silent leaks.",
    ),
    TheoremSpec(
        theorem_id="NetLedger.non_negative_account_balances",
        module="NetLedger",
        lean_signature="forall bals B0 B1 V1, all_nonneg(bals) /\\ B1 >= B0 >= 0 /\\ V1 >= 0",
        predicate_expr=(
            "all_nonneg(balances_after) and burned_before >= 0 and "
            "burned_after >= burned_before and fees_vault_after >= 0"
        ),
        domain="LEDGER",
        required_vars=("balances_after", "burned_before", "burned_after", "fees_vault_after"),
        plain_english="No ledger account or fee vault may go negative and burned balances are monotonically non-decreasing.",
    ),
    TheoremSpec(
        theorem_id="NetLedger.no_strictly_positive_closed_system",
        module="NetLedger",
        lean_signature="forall B0 B1 burn0 burn1 V0 V1, sum(B1) + burn1 + V1 = sum(B0) + burn0 + V0",
        predicate_expr=(
            "sum_seq(balances_after) + burned_after + fees_vault_after == "
            "sum_seq(balances_before) + burned_before + fees_vault_before"
        ),
        domain="LEDGER",
        required_vars=(
            "balances_before",
            "balances_after",
            "burned_before",
            "burned_after",
            "fees_vault_before",
            "fees_vault_after",
        ),
        plain_english="Closed accounting systems conjure zero value from thin air: total balances + burned + fee vault is strictly invariant.",
    ),
    TheoremSpec(
        theorem_id="NetLedger.conservation_under_multi_asset_swap",
        module="NetLedger",
        lean_signature="forall X0 X1 Y0 Y1, sum(X1) = sum(X0) /\\ sum(Y1) = sum(Y0)",
        predicate_expr=(
            "all_nonneg(asset_x_after) and all_nonneg(asset_y_after) and "
            "sum_seq(asset_x_after) == sum_seq(asset_x_before) and "
            "sum_seq(asset_y_after) == sum_seq(asset_y_before)"
        ),
        domain="AMM",
        required_vars=("asset_x_before", "asset_x_after", "asset_y_before", "asset_y_after"),
        plain_english="Every asset in a multi-asset swap is conserved unit-for-unit across pool, trader, fee vault, and burn sink.",
    ),
    # =======================================================================
    # Module 7: FullDynamics (4 compiled theorems)
    # =======================================================================
    TheoremSpec(
        theorem_id="FullDynamics.cumulative_burn_monotonicity",
        module="FullDynamics",
        lean_signature="forall B0 B1 F0 F1, B1 >= B0 >= 0 /\\ F1 >= F0 >= 0",
        predicate_expr=(
            "burned_before >= 0 and burned_after >= burned_before and "
            "cumulative_fees_before >= 0 and cumulative_fees_after >= cumulative_fees_before"
        ),
        domain="DYNAMICS",
        required_vars=(
            "burned_before",
            "burned_after",
            "cumulative_fees_before",
            "cumulative_fees_after",
        ),
        plain_english="Irreversible cumulative burn and cumulative fee counters must be monotonically non-decreasing over time.",
    ),
    TheoremSpec(
        theorem_id="FullDynamics.multi_step_supply_invariant",
        module="FullDynamics",
        lean_signature="forall C B V R0, C >= 0 /\\ B >= 0 /\\ V >= 0 /\\ C + B + V = R0",
        predicate_expr=(
            "circulating_after >= 0 and burned_after >= 0 and vault_after >= 0 and "
            "circulating_after + burned_after + vault_after == initial_total_supply"
        ),
        domain="DYNAMICS",
        required_vars=(
            "circulating_after",
            "burned_after",
            "vault_after",
            "initial_total_supply",
        ),
        plain_english="Across arbitrary multi-step trajectories, circulating + burned + vault supply equals initial total supply R_0.",
    ),
    TheoremSpec(
        theorem_id="FullDynamics.regime_trichotomy_accounting",
        module="FullDynamics",
        lean_signature="forall V_LP V_HODL F IL P0 PT, V_LP - V_HODL = F - IL /\\ (F=0 -> V_LP <= V_HODL)",
        predicate_expr=(
            "cumulative_il_lvr_loss >= 0 and "
            "v_lp_after - v_hodl_after == cumulative_fees_after - cumulative_il_lvr_loss and "
            "implies(cumulative_fees_after == 0 and p_initial > 0 and p_terminal > 0, "
            "4 * p_initial * p_terminal <= (p_initial + p_terminal) * (p_initial + p_terminal) and "
            "v_lp_after <= v_hodl_after)"
        ),
        domain="DYNAMICS",
        required_vars=(
            "v_lp_after",
            "v_hodl_after",
            "cumulative_fees_after",
            "cumulative_il_lvr_loss",
            "p_initial",
            "p_terminal",
        ),
        plain_english="LP terminal value minus passive HODL equals cumulative fees minus cumulative IL/LVR, never exceeding HODL at zero fees.",
    ),
    TheoremSpec(
        theorem_id="FullDynamics.mean_reversion_vs_trend_bound",
        module="FullDynamics",
        lean_signature="forall P0 PT F IL V_LP V_HODL, (PT=P0 /\\ F>0 /\\ IL=0 -> V_LP>V_HODL) /\\ (PT!=P0 /\\ F=0 -> V_LP<V_HODL)",
        predicate_expr=(
            "implies(p_terminal == p_initial and cumulative_fees_after > 0 and cumulative_il_lvr_loss == 0, "
            "v_lp_after > v_hodl_after) and "
            "implies(p_terminal != p_initial and cumulative_fees_after == 0, "
            "v_lp_after < v_hodl_after)"
        ),
        domain="DYNAMICS",
        required_vars=(
            "p_initial",
            "p_terminal",
            "cumulative_fees_after",
            "cumulative_il_lvr_loss",
            "v_lp_after",
            "v_hodl_after",
        ),
        plain_english="Pure fee-earning mean reversion beats passive holding while zero-fee directional trends lose strictly to holding.",
    ),
    # =======================================================================
    # Module 8: CompoundingAndLimits (4 compiled theorems)
    # =======================================================================
    TheoremSpec(
        theorem_id="CompoundingAndLimits.discrete_compounding_below_continuous_exact",
        module="CompoundingAndLimits",
        lean_signature="forall P r n A_n, P >= 0 /\\ r >= 0 -> P <= A_n <= P * (1 + r)^n",
        predicate_expr=(
            "principal >= 0 and rate_frac >= 0 and epochs >= 0 and "
            "amount_after >= principal and "
            "amount_after <= principal * pow_frac(1 + rate_frac, epochs)"
        ),
        domain="COMPOUNDING",
        required_vars=("principal", "rate_frac", "epochs", "amount_after"),
        plain_english="Discrete integer compounding over n epochs must stay bounded above by exact rational P * (1 + r)^n.",
    ),
    TheoremSpec(
        theorem_id="CompoundingAndLimits.geometric_decay_reserve_floor",
        module="CompoundingAndLimits",
        lean_signature="forall R0 q n R_n D_n, 0 < q <= 1 -> 0 <= R_n <= R0 * q^n /\\ D_n = R0 - R_n <= R0",
        predicate_expr=(
            "initial_reserve >= 0 and retain_frac > 0 and retain_frac <= 1 and epochs >= 0 and "
            "remaining_reserve >= 0 and "
            "remaining_reserve <= initial_reserve * pow_frac(retain_frac, epochs) and "
            "drained_total == initial_reserve - remaining_reserve and "
            "drained_total <= initial_reserve"
        ),
        domain="COMPOUNDING",
        required_vars=(
            "initial_reserve",
            "retain_frac",
            "epochs",
            "remaining_reserve",
            "drained_total",
        ),
        plain_english="Repeated retention scaling preserves non-negative reserves bounded by R_0 * q^n with drained total never exceeding R_0.",
    ),
    TheoremSpec(
        theorem_id="CompoundingAndLimits.share_index_monotonicity",
        module="CompoundingAndLimits",
        lean_signature="forall R0 R1 S0 S1 inflow, R0*S1 <= R1*S0 <= (R0 + inflow)*S1",
        predicate_expr=(
            "implies(shares_before > 0 and shares_after > 0 and reward_inflow >= 0, "
            "reserve_after * shares_before >= reserve_before * shares_after and "
            "reserve_after * shares_before <= (reserve_before + reward_inflow) * shares_after)"
        ),
        domain="STAKE_POOL",
        required_vars=(
            "reserve_before",
            "reserve_after",
            "shares_before",
            "shares_after",
            "reward_inflow",
        ),
        plain_english="Compounding StakePool share index is monotonically non-decreasing and bounded above by exact external reward inflow.",
    ),
    TheoremSpec(
        theorem_id="CompoundingAndLimits.asymptotic_supply_cap_limit",
        module="CompoundingAndLimits",
        lean_signature="forall E0 q n M_n CAP, 0 <= q < 1 -> M_n <= CAP /\\ M_n*(1-q) <= E0*(1 - q^n)",
        predicate_expr=(
            "initial_emission >= 0 and decay_frac >= 0 and decay_frac < 1 and "
            "epochs >= 0 and supply_cap >= 0 and cumulative_minted >= 0 and "
            "cumulative_minted <= supply_cap and "
            "cumulative_minted * (1 - decay_frac) <= initial_emission * (1 - pow_frac(decay_frac, epochs))"
        ),
        domain="COMPOUNDING",
        required_vars=(
            "initial_emission",
            "decay_frac",
            "epochs",
            "supply_cap",
            "cumulative_minted",
        ),
        plain_english="Decaying geometric emission schedules can never exceed the finite partial sum or asymptotic supply cap.",
    ),
)


# ---------------------------------------------------------------------------
# Compiler & Compiled Contract Suite
# ---------------------------------------------------------------------------

class CompiledContractSuite:
    """Immutable compiled executable contract engine across selected modules."""

    def __init__(self, compiled_theorems: Sequence[CompiledTheorem]) -> None:
        self._theorems: tuple[CompiledTheorem, ...] = tuple(compiled_theorems)
        self._by_id: dict[str, CompiledTheorem] = {t.spec.theorem_id: t for t in self._theorems}
        self._by_module: dict[str, tuple[CompiledTheorem, ...]] = {}
        for mod in CASCADES_LEAN_MODULES:
            mod_theorems = tuple(t for t in self._theorems if t.spec.module == mod)
            if mod_theorems:
                self._by_module[mod] = mod_theorems

    @property
    def theorems(self) -> tuple[CompiledTheorem, ...]:
        return self._theorems

    @property
    def modules(self) -> tuple[str, ...]:
        return tuple(self._by_module.keys())

    def get_theorem(self, theorem_id: str) -> CompiledTheorem:
        if theorem_id not in self._by_id:
            raise KeyError(f"Unknown compiled theorem_id: {theorem_id!r}")
        return self._by_id[theorem_id]

    def get_module_theorems(self, module: str) -> tuple[CompiledTheorem, ...]:
        if module not in self._by_module:
            raise KeyError(f"Unknown or uncompiled module: {module!r}")
        return self._by_module[module]

    def audit(
        self,
        env: Mapping[str, Any],
        *,
        modules: Sequence[str] | None = None,
        theorem_ids: Sequence[str] | None = None,
        strict_missing: bool = False,
    ) -> list[TheoremCheckResult]:
        """Evaluate every applicable compiled theorem and return all check results."""
        selected = self._select(modules=modules, theorem_ids=theorem_ids)
        return [ct.check(env, strict_missing=strict_missing) for ct in selected]

    def enforce(
        self,
        env: Mapping[str, Any],
        *,
        modules: Sequence[str] | None = None,
        theorem_ids: Sequence[str] | None = None,
        strict_missing: bool = False,
    ) -> list[TheoremCheckResult]:
        """Enforce all selected theorems; raise ConservationContractViolation on first failure."""
        results = self.audit(
            env,
            modules=modules,
            theorem_ids=theorem_ids,
            strict_missing=strict_missing,
        )
        failures = [r for r in results if not r.passed]
        if failures:
            primary = failures[0]
            spec = self._by_id[primary.theorem_id].spec
            all_ids = tuple(f.theorem_id for f in failures)
            raise ConservationContractViolation(
                theorem_id=primary.theorem_id,
                module=primary.module,
                message=spec.plain_english,
                lean_signature=spec.lean_signature,
                predicate_expr=spec.predicate_expr,
                witness=primary.witness,
                all_violated_theorem_ids=all_ids,
            )
        return results

    def _select(
        self,
        *,
        modules: Sequence[str] | None,
        theorem_ids: Sequence[str] | None,
    ) -> tuple[CompiledTheorem, ...]:
        if theorem_ids is not None:
            return tuple(self.get_theorem(tid) for tid in theorem_ids)
        if modules is not None:
            out: list[CompiledTheorem] = []
            for mod in modules:
                out.extend(self.get_module_theorems(mod))
            return tuple(out)
        return self._theorems


class LeanContractCompiler:
    """Compiles declarative `cascades-lean` TheoremSpecs into executable guards."""

    def __init__(self, specs: Sequence[TheoremSpec] = CASCADES_LEAN_SPECS) -> None:
        self._specs: tuple[TheoremSpec, ...] = tuple(specs)
        self._validate_spec_catalog()

    def _validate_spec_catalog(self) -> None:
        seen_ids: set[str] = set()
        for spec in self._specs:
            if spec.theorem_id in seen_ids:
                raise ContractCompilationError(f"Duplicate theorem_id: {spec.theorem_id!r}")
            seen_ids.add(spec.theorem_id)
            if not spec.module:
                raise ContractCompilationError(f"Empty module on {spec.theorem_id!r}")

    @property
    def specs(self) -> tuple[TheoremSpec, ...]:
        return self._specs

    def compile_spec(self, spec: TheoremSpec) -> CompiledTheorem:
        allowed_vars = frozenset(spec.required_vars)
        evaluator = _ExactExprCompiler.compile_expr(spec.predicate_expr, allowed_vars)
        return CompiledTheorem(spec=spec, evaluator=evaluator)

    def compile_module(self, module: str) -> CompiledContractSuite:
        mod_specs = [s for s in self._specs if s.module == module]
        if not mod_specs:
            raise ContractCompilationError(f"No declarative specs found for module {module!r}")
        return CompiledContractSuite([self.compile_spec(s) for s in mod_specs])

    def compile_all(self) -> CompiledContractSuite:
        return CompiledContractSuite([self.compile_spec(s) for s in self._specs])

    def export_declarative_ir(self) -> dict[str, Any]:
        by_module: dict[str, list[dict[str, Any]]] = {m: [] for m in CASCADES_LEAN_MODULES}
        for spec in self._specs:
            by_module.setdefault(spec.module, []).append(spec.to_ir_dict())
        return {
            "engine": "cascades-lean-runtime-contract-compiler",
            "module_count": len(by_module),
            "theorem_count": len(self._specs),
            "arithmetic_mode": "exact_int_and_fraction_zero_float",
            "modules": by_module,
        }


DEFAULT_COMPILER = LeanContractCompiler()
DEFAULT_SUITE = DEFAULT_COMPILER.compile_all()


# ---------------------------------------------------------------------------
# Typed Exact-Integer / Rational State & Transition Envelopes
# ---------------------------------------------------------------------------

class ContractObservable:
    """Protocol mixin for transitions that emit an exact contract environment."""

    def to_contract_env(self) -> dict[str, Any]:
        raise NotImplementedError


@dataclass(frozen=True)
class AMMState:
    """Exact-integer constant-product AMM + trader + vault closed-system state."""

    reserve_x: int
    reserve_y: int
    fee_bps: int
    fee_vault_x: int = 0
    fee_vault_y: int = 0
    burned_x: int = 0
    burned_y: int = 0
    trader_x: int = 0
    trader_y: int = 0
    supply: int = 0


@dataclass(frozen=True)
class AMMTransition(ContractObservable):
    """Completed AMM swap transition carrying pre/post states and exact receipts."""

    before: AMMState
    after: AMMState
    dx: int
    dy: int
    fee_charged: int
    fee_to_lp: int
    fee_to_protocol: int
    fee_burned: int
    exact_out_num: int
    exact_out_den: int

    def to_contract_env(self) -> dict[str, Any]:
        b = self.before
        a = self.after
        dx_net = self.dx - self.fee_charged
        return {
            "is_constant_product": True,
            "reserve_x_before": b.reserve_x,
            "reserve_y_before": b.reserve_y,
            "reserve_x_after": a.reserve_x,
            "reserve_y_after": a.reserve_y,
            "supply_after": a.supply,
            "burned_before": b.burned_x + b.burned_y,
            "burned_after": a.burned_x + a.burned_y,
            "dx": self.dx,
            "dy": self.dy,
            "dx_net": dx_net,
            "actual_out": self.dy,
            "exact_out_num": self.exact_out_num,
            "exact_out_den": self.exact_out_den,
            "fee_bps": b.fee_bps,
            "fee_charged": self.fee_charged,
            "gross_input": self.dx,
            "fee_to_lp": self.fee_to_lp,
            "fee_to_protocol": self.fee_to_protocol,
            "fee_burned": self.fee_burned,
            "balances_before": (b.reserve_x, b.trader_x, b.reserve_y, b.trader_y),
            "balances_after": (a.reserve_x, a.trader_x, a.reserve_y, a.trader_y),
            "fees_vault_before": b.fee_vault_x + b.fee_vault_y,
            "fees_vault_after": a.fee_vault_x + a.fee_vault_y,
            "asset_x_before": (b.reserve_x, b.trader_x, b.fee_vault_x, b.burned_x),
            "asset_x_after": (a.reserve_x, a.trader_x, a.fee_vault_x, a.burned_x),
            "asset_y_before": (b.reserve_y, b.trader_y, b.fee_vault_y, b.burned_y),
            "asset_y_after": (a.reserve_y, a.trader_y, a.fee_vault_y, a.burned_y),
        }


@dataclass(frozen=True)
class BondingCurveState:
    """Exact-integer reserve-backed bonding curve (Hashfun / SingleTarget compatible)."""

    virtual_x: int
    virtual_y: int
    real_x: int
    real_y: int
    supply: int
    burned_supply: int
    fee_bps: int
    fee_vault_x: int = 0
    burned_x: int = 0
    trader_x: int = 0
    trader_tokens: int = 0


@dataclass(frozen=True)
class BondingCurveTransition(ContractObservable):
    """Completed bonding-curve buy or burn-redemption transition."""

    before: BondingCurveState
    after: BondingCurveState
    dx: int
    dy: int
    fee_charged: int
    fee_to_lp: int
    fee_to_protocol: int
    fee_burned: int
    exact_out_num: int
    exact_out_den: int
    has_nav_backing: bool = False
    burned_delta: int = 0
    redeemed_out: int = 0
    nav_after: Fraction = Fraction(0, 1)

    def to_contract_env(self) -> dict[str, Any]:
        b = self.before
        a = self.after
        dx_net = self.dx - self.fee_charged
        return {
            "is_constant_product": not self.has_nav_backing,
            "reserve_x_before": b.virtual_x,
            "reserve_y_before": b.virtual_y,
            "reserve_x_after": a.virtual_x,
            "reserve_y_after": a.virtual_y,
            "supply_before": b.supply,
            "supply_after": a.supply,
            "burned_before": b.burned_supply + b.burned_x,
            "burned_after": a.burned_supply + a.burned_x,
            "dx": self.dx,
            "dy": self.dy,
            "dx_net": dx_net,
            "actual_out": self.dy if not self.has_nav_backing else self.redeemed_out,
            "exact_out_num": self.exact_out_num,
            "exact_out_den": self.exact_out_den,
            "has_nav_backing": self.has_nav_backing,
            "burned_delta": self.burned_delta,
            "reserve_backing_before": b.real_x,
            "reserve_backing_after": a.real_x,
            "redeemed_out": self.redeemed_out,
            "nav_after": self.nav_after,
            "fee_bps": b.fee_bps,
            "fee_charged": self.fee_charged,
            "gross_input": self.dx,
            "fee_to_lp": self.fee_to_lp,
            "fee_to_protocol": self.fee_to_protocol,
            "fee_burned": self.fee_burned,
            "balances_before": (b.real_x, b.trader_x, b.real_y, b.trader_tokens),
            "balances_after": (a.real_x, a.trader_x, a.real_y, a.trader_tokens),
            "fees_vault_before": b.fee_vault_x,
            "fees_vault_after": a.fee_vault_x,
            "asset_x_before": (b.real_x, b.trader_x, b.fee_vault_x, b.burned_x),
            "asset_x_after": (a.real_x, a.trader_x, a.fee_vault_x, a.burned_x),
            "asset_y_before": (b.real_y, b.trader_tokens, b.burned_supply),
            "asset_y_after": (a.real_y, a.trader_tokens, a.burned_supply),
        }


@dataclass(frozen=True)
class StakePoolState:
    """Exact-integer StakePool state with harmonic saturation and share accounting."""

    reserve: int
    total_shares: int
    staker_shares: tuple[tuple[str, int], ...]
    staker_balances: tuple[tuple[str, int], ...]
    undistributed_dust: int = 0
    burned: int = 0
    fee_vault: int = 0
    total_depth: int = 0
    sovereign_share_bps: int = 5_000


@dataclass(frozen=True)
class StakePoolTransition(ContractObservable):
    """Completed StakePool deposit or reward-distribution transition."""

    before: StakePoolState
    after: StakePoolState
    is_deposit: bool
    deposit_amount: int
    minted_shares: int
    external_reward_inflow: int
    distributable_reward: int
    staker_payouts: tuple[int, ...]
    effective_depth: Fraction
    exact_out_num: int
    exact_out_den: int

    def to_contract_env(self) -> dict[str, Any]:
        b = self.before
        a = self.after
        sovereign_share = Fraction(a.sovereign_share_bps, BPS_DENOM)
        shares_vec = tuple(s for _name, s in b.staker_shares)
        before_bals = (b.reserve, b.undistributed_dust) + tuple(v for _n, v in b.staker_balances)
        after_bals = (a.reserve, a.undistributed_dust) + tuple(v for _n, v in a.staker_balances)
        # In closed-system check, account for external inflow as initial external treasury source
        balances_before_closed = before_bals + (self.external_reward_inflow,)
        balances_after_closed = after_bals + (0,)
        return {
            "reserve_x_after": a.reserve,
            "reserve_y_after": a.undistributed_dust,
            "supply_after": a.total_shares,
            "burned_before": b.burned,
            "burned_after": a.burned,
            "actual_out": self.minted_shares if self.is_deposit else sum(self.staker_payouts),
            "exact_out_num": self.exact_out_num,
            "exact_out_den": self.exact_out_den,
            "sovereign_share": sovereign_share,
            "total_depth": a.total_depth,
            "effective_depth": self.effective_depth,
            "is_deposit": self.is_deposit,
            "reserve_before": b.reserve,
            "reserve_after": a.reserve,
            "shares_before": b.total_shares,
            "shares_after": a.total_shares,
            "deposit_amount": self.deposit_amount,
            "minted_shares": self.minted_shares,
            "staker_payouts": self.staker_payouts,
            "staker_shares": shares_vec,
            "total_shares": b.total_shares,
            "distributable_reward": self.distributable_reward,
            "undistributed_dust": a.undistributed_dust - b.undistributed_dust if not self.is_deposit else 0,
            "external_reward_inflow": self.external_reward_inflow if not self.is_deposit else self.deposit_amount,
            "pool_reserve_before": b.reserve,
            "pool_reserve_after": a.reserve,
            "reward_inflow": self.external_reward_inflow + (self.deposit_amount if self.is_deposit else 0),
            "balances_before": balances_before_closed,
            "balances_after": balances_after_closed,
            "fees_vault_before": b.fee_vault,
            "fees_vault_after": a.fee_vault,
        }


@dataclass(frozen=True)
class CLMMState:
    """Exact-rational single-tick Concentrated Liquidity Market Maker state."""

    sp_lower: Fraction
    sp_upper: Fraction
    sp_current: Fraction
    liquidity: int
    x_real: Fraction
    y_real: Fraction
    fee_bps: int
    fee_vault_x: int = 0
    trader_x: int = 0
    trader_y: int = 0


@dataclass(frozen=True)
class CLMMTransition(ContractObservable):
    """Completed CLMM swap transition inside active tick [sp_lower, sp_upper]."""

    before: CLMMState
    after: CLMMState
    dx: int
    dy: int
    fee_x_extracted: int
    base_lvr: Fraction
    kappa: Fraction
    amplified_lvr: Fraction

    def to_contract_env(self) -> dict[str, Any]:
        b = self.before
        a = self.after
        return {
            "sp_lower": a.sp_lower,
            "sp_upper": a.sp_upper,
            "sp_before": b.sp_current,
            "sp_after": a.sp_current,
            "x_real_before": b.x_real,
            "x_real_after": a.x_real,
            "y_real_before": b.y_real,
            "y_real_after": a.y_real,
            "liquidity_after": a.liquidity,
            "dx": self.dx,
            "dy": self.dy,
            "fee_x_extracted": self.fee_x_extracted,
            "base_lvr": self.base_lvr,
            "kappa": self.kappa,
            "amplified_lvr": self.amplified_lvr,
            "fee_bps": b.fee_bps,
            "fee_charged": self.fee_x_extracted,
            "gross_input": self.dx,
            "fee_to_lp": 0,
            "fee_to_protocol": self.fee_x_extracted,
            "fee_burned": 0,
            "asset_x_before": (b.x_real, b.trader_x, b.fee_vault_x),
            "asset_x_after": (a.x_real, a.trader_x, a.fee_vault_x),
            "asset_y_before": (b.y_real, b.trader_y),
            "asset_y_after": (a.y_real, a.trader_y),
        }


@dataclass(frozen=True)
class GraphScheduleTransition(ContractObservable):
    """Completed multi-hop or triangular arbitrage graph schedule transition."""

    hop_ins: tuple[int, ...]
    hop_outs: tuple[int, ...]
    is_triangular_arb: bool
    depth: int
    spread_frac: Fraction
    q_opt: Fraction
    q_exec: Fraction
    surplus_bound: Fraction
    realized_surplus: Fraction
    aggregate_pool_delta: Fraction
    total_fees: Fraction
    is_closed_cycle: bool
    cycle_price_product: Fraction
    all_fees_nonneg: bool
    amount_in: int
    amount_out: int

    def to_contract_env(self) -> dict[str, Any]:
        return {
            "hop_ins": self.hop_ins,
            "hop_outs": self.hop_outs,
            "is_triangular_arb": self.is_triangular_arb,
            "depth": self.depth,
            "spread_frac": self.spread_frac,
            "q_opt": self.q_opt,
            "q_exec": self.q_exec,
            "surplus_bound": self.surplus_bound,
            "realized_surplus": self.realized_surplus,
            "aggregate_pool_delta": self.aggregate_pool_delta,
            "total_fees": self.total_fees,
            "is_closed_cycle": self.is_closed_cycle,
            "cycle_price_product": self.cycle_price_product,
            "all_fees_nonneg": self.all_fees_nonneg,
            "amount_in": self.amount_in,
            "amount_out": self.amount_out,
        }


@dataclass(frozen=True)
class NetLedgerState:
    """Closed-system multi-account ledger state."""

    balances: tuple[tuple[str, int], ...]
    burned: int = 0
    fees_vault: int = 0


@dataclass(frozen=True)
class NetLedgerTransition(ContractObservable):
    """Completed closed-system multi-account transfer + fee + burn transition."""

    before: NetLedgerState
    after: NetLedgerState
    gross_input: int
    fee_bps: int
    fee_charged: int
    fee_to_lp: int
    fee_to_protocol: int
    fee_burned: int

    def to_contract_env(self) -> dict[str, Any]:
        return {
            "balances_before": tuple(v for _k, v in self.before.balances),
            "balances_after": tuple(v for _k, v in self.after.balances),
            "burned_before": self.before.burned,
            "burned_after": self.after.burned,
            "fees_vault_before": self.before.fees_vault,
            "fees_vault_after": self.after.fees_vault,
            "gross_input": self.gross_input,
            "fee_bps": self.fee_bps,
            "fee_charged": self.fee_charged,
            "fee_to_lp": self.fee_to_lp,
            "fee_to_protocol": self.fee_to_protocol,
            "fee_burned": self.fee_burned,
        }


@dataclass(frozen=True)
class DynamicsTransition(ContractObservable):
    """Multi-period LP-vs-HODL regime trichotomy and supply conservation transition."""

    initial_total_supply: int
    circulating_after: int
    burned_before: int
    burned_after: int
    vault_after: int
    cumulative_fees_before: Fraction
    cumulative_fees_after: Fraction
    cumulative_il_lvr_loss: Fraction
    p_initial: Fraction
    p_terminal: Fraction
    v_hodl_after: Fraction
    v_lp_after: Fraction

    def to_contract_env(self) -> dict[str, Any]:
        return {
            "initial_total_supply": self.initial_total_supply,
            "circulating_after": self.circulating_after,
            "burned_before": self.burned_before,
            "burned_after": self.burned_after,
            "vault_after": self.vault_after,
            "cumulative_fees_before": self.cumulative_fees_before,
            "cumulative_fees_after": self.cumulative_fees_after,
            "cumulative_il_lvr_loss": self.cumulative_il_lvr_loss,
            "p_initial": self.p_initial,
            "p_terminal": self.p_terminal,
            "v_hodl_after": self.v_hodl_after,
            "v_lp_after": self.v_lp_after,
        }


@dataclass(frozen=True)
class CompoundingTransition(ContractObservable):
    """Multi-epoch compounding, geometric reserve decay, share-index & emission limit transition."""

    principal: int
    rate_frac: Fraction
    epochs: int
    amount_after: int
    initial_reserve: int
    retain_frac: Fraction
    remaining_reserve: int
    drained_total: int
    reserve_before: int
    reserve_after: int
    shares_before: int
    shares_after: int
    reward_inflow: int
    initial_emission: int
    decay_frac: Fraction
    supply_cap: int
    cumulative_minted: int

    def to_contract_env(self) -> dict[str, Any]:
        return {
            "principal": self.principal,
            "rate_frac": self.rate_frac,
            "epochs": self.epochs,
            "amount_after": self.amount_after,
            "initial_reserve": self.initial_reserve,
            "retain_frac": self.retain_frac,
            "remaining_reserve": self.remaining_reserve,
            "drained_total": self.drained_total,
            "reserve_before": self.reserve_before,
            "reserve_after": self.reserve_after,
            "shares_before": self.shares_before,
            "shares_after": self.shares_after,
            "reward_inflow": self.reward_inflow,
            "initial_emission": self.initial_emission,
            "decay_frac": self.decay_frac,
            "supply_cap": self.supply_cap,
            "cumulative_minted": self.cumulative_minted,
        }


@dataclass(frozen=True)
class UniversalBoundsTransition(ContractObservable):
    """Universal permanent-shock LVR vs burn boundary & fee conservation check."""

    shock_u_a: Fraction
    shock_u_b: Fraction
    fee_frac: Fraction
    burn_minus_lvr_margin: Fraction
    claimed_burn_beats_lvr: bool
    fee_bps: int
    fee_charged: int
    gross_input: int

    def to_contract_env(self) -> dict[str, Any]:
        return {
            "shock_u_a": self.shock_u_a,
            "shock_u_b": self.shock_u_b,
            "fee_frac": self.fee_frac,
            "burn_minus_lvr_margin": self.burn_minus_lvr_margin,
            "claimed_burn_beats_lvr": self.claimed_burn_beats_lvr,
            "fee_bps": self.fee_bps,
            "fee_charged": self.fee_charged,
            "gross_input": self.gross_input,
        }


# ---------------------------------------------------------------------------
# Runtime Decorator Guard: `@enforce_conservation_contracts`
# ---------------------------------------------------------------------------

def _extract_contract_env(
    result: Any,
    env_builder: Callable[..., Mapping[str, Any]] | None,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> Mapping[str, Any]:
    if env_builder is not None:
        return env_builder(result, *args, **kwargs)
    if isinstance(result, ContractObservable):
        return result.to_contract_env()
    if isinstance(result, Mapping):
        return result
    if hasattr(result, "to_contract_env") and callable(result.to_contract_env):
        return result.to_contract_env()
    raise TypeError(
        "Guarded transition must return a ContractObservable, Mapping, or supply env_builder"
    )


def enforce_conservation_contracts(
    func: F | None = None,
    *,
    modules: Sequence[str] | None = None,
    theorem_ids: Sequence[str] | None = None,
    suite: CompiledContractSuite | None = None,
    env_builder: Callable[..., Mapping[str, Any]] | None = None,
    strict_missing: bool = False,
    audit_sink: list[list[TheoremCheckResult]] | None = None,
) -> Any:
    """Compile-time-bound runtime decorator guard for AMM / bonding-curve / StakePool transitions.

    Can be applied bare (`@enforce_conservation_contracts`) or parameterized
    (`@enforce_conservation_contracts(modules=("SingleTarget", "NetLedger"))`).
    Immediately raises `ConservationContractViolation(theorem_id=...)` if any
    applicable compiled theorem is violated by even a single unit.
    """
    active_suite = suite if suite is not None else DEFAULT_SUITE

    def _decorator(fn: F) -> F:
        @functools.wraps(fn)
        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            result = fn(*args, **kwargs)
            env = _extract_contract_env(result, env_builder, args, kwargs)
            checks = active_suite.enforce(
                env,
                modules=modules,
                theorem_ids=theorem_ids,
                strict_missing=strict_missing,
            )
            if audit_sink is not None:
                audit_sink.append(checks)
            return result

        return _wrapped  # type: ignore[return-value]

    if func is not None:
        return _decorator(func)
    return _decorator


# ---------------------------------------------------------------------------
# Canonical Valid Guarded Transitions (All 8 `cascades-lean` Modules)
# ---------------------------------------------------------------------------

@enforce_conservation_contracts(modules=("SingleTarget", "UniversalBounds", "NetLedger"))
def execute_amm_swap(
    state: AMMState,
    dx: int,
    *,
    protocol_fee_share_bps: int = 0,
    burn_fee_share_bps: int = 0,
) -> AMMTransition:
    """Exact-integer constant-product AMM X->Y swap with floor rounding & full fee conservation."""
    require_int(dx, "dx")
    require_int(protocol_fee_share_bps, "protocol_fee_share_bps")
    require_int(burn_fee_share_bps, "burn_fee_share_bps")
    if dx <= 0:
        raise ValueError("dx must be strictly positive")
    if dx > state.trader_x:
        raise ValueError("trader_x insufficient for swap input dx")
    if protocol_fee_share_bps < 0 or burn_fee_share_bps < 0 or (protocol_fee_share_bps + burn_fee_share_bps) > BPS_DENOM:
        raise ValueError("fee split basis points must sum to <= 10000")

    fee_charged = (dx * state.fee_bps) // BPS_DENOM
    fee_to_protocol = (fee_charged * protocol_fee_share_bps) // BPS_DENOM
    fee_burned = (fee_charged * burn_fee_share_bps) // BPS_DENOM
    fee_to_lp = fee_charged - fee_to_protocol - fee_burned

    dx_net = dx - fee_charged
    exact_num = dx_net * state.reserve_y
    exact_den = state.reserve_x + dx_net
    dy = exact_num // exact_den

    after = AMMState(
        reserve_x=state.reserve_x + dx_net + fee_to_lp,
        reserve_y=state.reserve_y - dy,
        fee_bps=state.fee_bps,
        fee_vault_x=state.fee_vault_x + fee_to_protocol,
        fee_vault_y=state.fee_vault_y,
        burned_x=state.burned_x + fee_burned,
        burned_y=state.burned_y,
        trader_x=state.trader_x - dx,
        trader_y=state.trader_y + dy,
        supply=state.supply,
    )
    return AMMTransition(
        before=state,
        after=after,
        dx=dx,
        dy=dy,
        fee_charged=fee_charged,
        fee_to_lp=fee_to_lp,
        fee_to_protocol=fee_to_protocol,
        fee_burned=fee_burned,
        exact_out_num=exact_num,
        exact_out_den=exact_den,
    )


@enforce_conservation_contracts(modules=("SingleTarget", "UniversalBounds", "NetLedger"))
def execute_bonding_curve_buy(
    state: BondingCurveState,
    dx: int,
    *,
    protocol_fee_share_bps: int = 5_000,
) -> BondingCurveTransition:
    """Exact-integer constant-product bonding curve buy transition."""
    require_int(dx, "dx")
    if dx <= 0 or dx > state.trader_x:
        raise ValueError("Invalid bonding curve buy dx")
    fee_charged = (dx * state.fee_bps) // BPS_DENOM
    fee_to_protocol = (fee_charged * protocol_fee_share_bps) // BPS_DENOM
    fee_to_lp = fee_charged - fee_to_protocol
    dx_net = dx - fee_charged
    exact_num = dx_net * state.virtual_y
    exact_den = state.virtual_x + dx_net
    dy = exact_num // exact_den
    if dy > state.real_y:
        raise ValueError("Insufficient real curve token inventory")

    after = BondingCurveState(
        virtual_x=state.virtual_x + dx_net + fee_to_lp,
        virtual_y=state.virtual_y - dy,
        real_x=state.real_x + dx_net + fee_to_lp,
        real_y=state.real_y - dy,
        supply=state.supply,
        burned_supply=state.burned_supply,
        fee_bps=state.fee_bps,
        fee_vault_x=state.fee_vault_x + fee_to_protocol,
        burned_x=state.burned_x,
        trader_x=state.trader_x - dx,
        trader_tokens=state.trader_tokens + dy,
    )
    return BondingCurveTransition(
        before=state,
        after=after,
        dx=dx,
        dy=dy,
        fee_charged=fee_charged,
        fee_to_lp=fee_to_lp,
        fee_to_protocol=fee_to_protocol,
        fee_burned=0,
        exact_out_num=exact_num,
        exact_out_den=exact_den,
        has_nav_backing=False,
    )


@enforce_conservation_contracts(modules=("SingleTarget", "NetLedger"))
def execute_single_target_burn(
    state: BondingCurveState,
    burn_shares: int,
    *,
    redeem_pro_rata: bool = True,
) -> BondingCurveTransition:
    """Exact-integer SingleTarget share burn / pro-rata NAV redemption."""
    require_int(burn_shares, "burn_shares")
    if burn_shares <= 0 or burn_shares >= state.supply:
        raise ValueError("burn_shares must satisfy 0 < burn_shares < supply")
    if burn_shares > state.trader_tokens:
        raise ValueError("trader_tokens insufficient to burn")

    exact_num = burn_shares * state.real_x if redeem_pro_rata else 0
    exact_den = state.supply
    redeemed = exact_num // exact_den if redeem_pro_rata else 0
    supply_after = state.supply - burn_shares
    real_x_after = state.real_x - redeemed
    nav_after = Fraction(real_x_after, supply_after)

    after = BondingCurveState(
        virtual_x=state.virtual_x,
        virtual_y=state.virtual_y,
        real_x=real_x_after,
        real_y=state.real_y,
        supply=supply_after,
        burned_supply=state.burned_supply + burn_shares,
        fee_bps=state.fee_bps,
        fee_vault_x=state.fee_vault_x,
        burned_x=state.burned_x,
        trader_x=state.trader_x + redeemed,
        trader_tokens=state.trader_tokens - burn_shares,
    )
    return BondingCurveTransition(
        before=state,
        after=after,
        dx=0,
        dy=0,
        fee_charged=0,
        fee_to_lp=0,
        fee_to_protocol=0,
        fee_burned=0,
        exact_out_num=exact_num,
        exact_out_den=exact_den,
        has_nav_backing=True,
        burned_delta=burn_shares,
        redeemed_out=redeemed,
        nav_after=nav_after,
    )


@enforce_conservation_contracts(modules=("SingleTarget", "YieldScaling", "NetLedger", "CompoundingAndLimits"))
def execute_stakepool_deposit(
    state: StakePoolState,
    staker: str,
    deposit_amount: int,
) -> StakePoolTransition:
    """Exact-integer StakePool deposit with floor share minting (zero dilution)."""
    require_int(deposit_amount, "deposit_amount")
    if deposit_amount <= 0 or state.reserve <= 0 or state.total_shares <= 0:
        raise ValueError("Deposit requires positive deposit_amount, reserve, and total_shares")

    bal_map = dict(state.staker_balances)
    if staker not in bal_map or bal_map[staker] < deposit_amount:
        raise ValueError(f"Staker {staker!r} lacks balance for deposit")

    exact_num = deposit_amount * state.total_shares
    exact_den = state.reserve
    minted_shares = exact_num // exact_den

    share_map = dict(state.staker_shares)
    share_map[staker] = share_map.get(staker, 0) + minted_shares
    bal_map[staker] = bal_map[staker] - deposit_amount

    s_frac = Fraction(state.sovereign_share_bps, BPS_DENOM)
    eff_depth = s_frac * (Fraction(1, 1) - s_frac) * state.total_depth

    after = StakePoolState(
        reserve=state.reserve + deposit_amount,
        total_shares=state.total_shares + minted_shares,
        staker_shares=tuple((k, share_map[k]) for k, _ in state.staker_shares),
        staker_balances=tuple((k, bal_map[k]) for k, _ in state.staker_balances),
        undistributed_dust=state.undistributed_dust,
        burned=state.burned,
        fee_vault=state.fee_vault,
        total_depth=state.total_depth,
        sovereign_share_bps=state.sovereign_share_bps,
    )
    return StakePoolTransition(
        before=state,
        after=after,
        is_deposit=True,
        deposit_amount=deposit_amount,
        minted_shares=minted_shares,
        external_reward_inflow=0,
        distributable_reward=0,
        staker_payouts=tuple(0 for _ in state.staker_shares),
        effective_depth=eff_depth,
        exact_out_num=exact_num,
        exact_out_den=exact_den,
    )


@enforce_conservation_contracts(modules=("SingleTarget", "YieldScaling", "NetLedger", "CompoundingAndLimits"))
def execute_stakepool_reward_distribution(
    state: StakePoolState,
    reward_inflow: int,
) -> StakePoolTransition:
    """Exact-integer StakePool pro-rata reward distribution with floor dust accounting."""
    require_int(reward_inflow, "reward_inflow")
    if reward_inflow < 0 or state.total_shares <= 0:
        raise ValueError("reward_inflow must be non-negative and total_shares positive")

    payouts: list[int] = []
    bal_map = dict(state.staker_balances)
    for staker, shares in state.staker_shares:
        payout = (shares * reward_inflow) // state.total_shares
        payouts.append(payout)
        bal_map[staker] = bal_map[staker] + payout

    total_paid = sum(payouts)
    dust_delta = reward_inflow - total_paid

    s_frac = Fraction(state.sovereign_share_bps, BPS_DENOM)
    eff_depth = s_frac * (Fraction(1, 1) - s_frac) * state.total_depth

    after = StakePoolState(
        reserve=state.reserve,
        total_shares=state.total_shares,
        staker_shares=state.staker_shares,
        staker_balances=tuple((k, bal_map[k]) for k, _ in state.staker_balances),
        undistributed_dust=state.undistributed_dust + dust_delta,
        burned=state.burned,
        fee_vault=state.fee_vault,
        total_depth=state.total_depth,
        sovereign_share_bps=state.sovereign_share_bps,
    )
    return StakePoolTransition(
        before=state,
        after=after,
        is_deposit=False,
        deposit_amount=0,
        minted_shares=0,
        external_reward_inflow=reward_inflow,
        distributable_reward=reward_inflow,
        staker_payouts=tuple(payouts),
        effective_depth=eff_depth,
        exact_out_num=reward_inflow,
        exact_out_den=1,
    )


@enforce_conservation_contracts(modules=("GraphSchedule",))
def execute_graph_triangular_arb(
    depth: int,
    spread_bps: int,
    fee_bps: int,
) -> GraphScheduleTransition:
    """Exact-rational triangular arbitrage schedule (q = D*r/3, surplus <= D*eps^2/2)."""
    require_int(depth, "depth")
    require_int(spread_bps, "spread_bps")
    require_int(fee_bps, "fee_bps")
    if depth <= 0 or spread_bps < 0 or fee_bps < 0 or fee_bps >= BPS_DENOM:
        raise ValueError("Invalid triangular arb parameters")

    spread_frac = Fraction(spread_bps, BPS_DENOM)
    q_opt = rat(depth * spread_frac, 3)
    q_exec = Fraction(floor_frac(q_opt), 1)
    surplus_bound = rat(depth * spread_frac * spread_frac, 2)
    gross_surplus = rat(q_exec * spread_frac, 2)
    if gross_surplus > surplus_bound:
        gross_surplus = surplus_bound
    total_fees = q_exec * Fraction(fee_bps, BPS_DENOM)
    realized_surplus = gross_surplus - total_fees
    aggregate_pool_delta = -(realized_surplus + total_fees)

    # Concrete 3-hop integer flow respecting intermediate conservation
    hop0_in = max(1, floor_frac(q_exec))
    hop0_out = hop0_in
    hop1_in = hop0_out
    hop1_out = hop1_in
    hop2_in = hop1_out
    if spread_bps == 0:
        fee_amt = (hop2_in * fee_bps) // BPS_DENOM
        hop2_out = hop2_in - fee_amt
        cycle_price_product = Fraction(1, 1)
    else:
        hop2_out = hop2_in + max(0, floor_frac(realized_surplus))
        cycle_price_product = Fraction(BPS_DENOM + spread_bps, BPS_DENOM)

    return GraphScheduleTransition(
        hop_ins=(hop0_in, hop1_in, hop2_in),
        hop_outs=(hop0_out, hop1_out, hop2_out),
        is_triangular_arb=True,
        depth=depth,
        spread_frac=spread_frac,
        q_opt=q_opt,
        q_exec=q_exec,
        surplus_bound=surplus_bound,
        realized_surplus=realized_surplus,
        aggregate_pool_delta=aggregate_pool_delta,
        total_fees=total_fees,
        is_closed_cycle=True,
        cycle_price_product=cycle_price_product,
        all_fees_nonneg=True,
        amount_in=hop0_in,
        amount_out=hop2_out,
    )


@enforce_conservation_contracts(modules=("NonlinearCLMM", "UniversalBounds", "NetLedger"))
def execute_clmm_swap(
    state: CLMMState,
    dx: int,
    *,
    base_lvr: Fraction = Fraction(1, 100),
) -> CLMMTransition:
    """Exact-rational CLMM X->Y swap inside active tick [sp_lower, sp_upper]."""
    require_int(dx, "dx")
    if dx <= 0 or dx > state.trader_x:
        raise ValueError("Invalid CLMM swap input dx")
    fee_x = (dx * state.fee_bps) // BPS_DENOM
    dx_net = dx - fee_x

    # Exact rational CLMM price step: sp_after = (L * sp_before) / (L + dx_net * sp_before)
    sp_after = rat(state.liquidity * state.sp_current, state.liquidity + dx_net * state.sp_current)
    if sp_after < state.sp_lower:
        raise ValueError("Swap exceeds active tick range [sp_lower, sp_upper]")

    exact_dy = state.liquidity * (state.sp_current - sp_after)
    dy = floor_frac(exact_dy)
    if dy > state.y_real:
        raise ValueError("Insufficient real Y reserve in active tick")

    kappa = rat(state.sp_upper, state.sp_upper - state.sp_lower)
    amplified_lvr = kappa * base_lvr

    after = CLMMState(
        sp_lower=state.sp_lower,
        sp_upper=state.sp_upper,
        sp_current=sp_after,
        liquidity=state.liquidity,
        x_real=state.x_real + dx_net,
        y_real=state.y_real - dy,
        fee_bps=state.fee_bps,
        fee_vault_x=state.fee_vault_x + fee_x,
        trader_x=state.trader_x - dx,
        trader_y=state.trader_y + dy,
    )
    return CLMMTransition(
        before=state,
        after=after,
        dx=dx,
        dy=dy,
        fee_x_extracted=fee_x,
        base_lvr=base_lvr,
        kappa=kappa,
        amplified_lvr=amplified_lvr,
    )


@enforce_conservation_contracts(modules=("NetLedger", "UniversalBounds"))
def execute_net_ledger_transfer(
    state: NetLedgerState,
    sender: str,
    recipient: str,
    amount: int,
    *,
    fee_bps: int = 30,
    burn_share_bps: int = 5_000,
) -> NetLedgerTransition:
    """Exact-integer closed-system ledger transfer with fee-to-vault + burn split."""
    require_int(amount, "amount")
    require_int(fee_bps, "fee_bps")
    require_int(burn_share_bps, "burn_share_bps")
    if amount <= 0 or fee_bps < 0 or fee_bps >= BPS_DENOM:
        raise ValueError("Invalid transfer amount or fee_bps")
    if burn_share_bps < 0 or burn_share_bps > BPS_DENOM:
        raise ValueError("Invalid burn_share_bps")

    bals = dict(state.balances)
    if sender not in bals or recipient not in bals or bals[sender] < amount:
        raise ValueError("Invalid accounts or insufficient sender balance")

    fee_charged = (amount * fee_bps) // BPS_DENOM
    fee_burned = (fee_charged * burn_share_bps) // BPS_DENOM
    fee_to_protocol = fee_charged - fee_burned
    net_transfer = amount - fee_charged

    bals[sender] = bals[sender] - amount
    bals[recipient] = bals[recipient] + net_transfer

    after = NetLedgerState(
        balances=tuple((k, bals[k]) for k, _ in state.balances),
        burned=state.burned + fee_burned,
        fees_vault=state.fees_vault + fee_to_protocol,
    )
    return NetLedgerTransition(
        before=state,
        after=after,
        gross_input=amount,
        fee_bps=fee_bps,
        fee_charged=fee_charged,
        fee_to_lp=0,
        fee_to_protocol=fee_to_protocol,
        fee_burned=fee_burned,
    )


@enforce_conservation_contracts(modules=("UniversalBounds",))
def evaluate_lvr_vs_burn_contract(
    shock_u_a_bps: int,
    shock_u_b_bps: int,
    fee_bps: int,
    gross_input: int = 10_000,
) -> UniversalBoundsTransition:
    """Exact rational evaluator for UniversalBounds permanent-shock LVR vs burn boundary."""
    require_int(shock_u_a_bps, "shock_u_a_bps")
    require_int(shock_u_b_bps, "shock_u_b_bps")
    require_int(fee_bps, "fee_bps")
    require_int(gross_input, "gross_input")
    if fee_bps < 0 or fee_bps >= BPS_DENOM or gross_input < 0:
        raise ValueError("Invalid fee_bps or gross_input")

    u_a = Fraction(shock_u_a_bps, BPS_DENOM)
    u_b = Fraction(shock_u_b_bps, BPS_DENOM)
    f_frac = Fraction(fee_bps, BPS_DENOM)
    margin = 8 * f_frac - abs(u_a - u_b)
    claimed_beats = margin >= 0
    fee_charged = (gross_input * fee_bps) // BPS_DENOM
    return UniversalBoundsTransition(
        shock_u_a=u_a,
        shock_u_b=u_b,
        fee_frac=f_frac,
        burn_minus_lvr_margin=margin,
        claimed_burn_beats_lvr=claimed_beats,
        fee_bps=fee_bps,
        fee_charged=fee_charged,
        gross_input=gross_input,
    )


@enforce_conservation_contracts(modules=("FullDynamics",))
def execute_dynamics_trajectory(
    initial_total_supply: int,
    burned_before: int,
    step_burn: int,
    vault_after: int,
    p_initial: Fraction,
    p_terminal: Fraction,
    cumulative_fees_before: Fraction,
    step_fees: Fraction,
) -> DynamicsTransition:
    """Exact-rational multi-period LP-vs-HODL regime trichotomy and supply evolution."""
    require_int(initial_total_supply, "initial_total_supply")
    require_int(burned_before, "burned_before")
    require_int(step_burn, "step_burn")
    require_int(vault_after, "vault_after")
    if p_initial <= 0 or p_terminal <= 0 or step_burn < 0 or step_fees < 0:
        raise ValueError("Invalid dynamics parameters")

    burned_after = burned_before + step_burn
    circulating_after = initial_total_supply - burned_after - vault_after
    if circulating_after < 0:
        raise ValueError("Burn + vault exceeds initial_total_supply")

    # Exact rational IL proxy using squared ratio identity:
    # For normalized 50/50 constant-product pool with initial value 2 * P_0:
    # V_HODL(P_T) = P_0 + P_T; exact non-negative AM-GM gap proxy (P_T - P_0)^2 / (P_0 + P_T)
    # ensures 0 at P_T == P_0 and strictly positive whenever P_T != P_0!
    v_hodl = p_initial + p_terminal
    diff = p_terminal - p_initial
    il_loss = rat(diff * diff, p_initial + p_terminal)
    cum_fees_after = cumulative_fees_before + step_fees
    v_lp = v_hodl + cum_fees_after - il_loss

    return DynamicsTransition(
        initial_total_supply=initial_total_supply,
        circulating_after=circulating_after,
        burned_before=burned_before,
        burned_after=burned_after,
        vault_after=vault_after,
        cumulative_fees_before=cumulative_fees_before,
        cumulative_fees_after=cum_fees_after,
        cumulative_il_lvr_loss=il_loss,
        p_initial=p_initial,
        p_terminal=p_terminal,
        v_hodl_after=v_hodl,
        v_lp_after=v_lp,
    )


@enforce_conservation_contracts(modules=("CompoundingAndLimits",))
def execute_compounding_schedule(
    principal: int,
    rate_bps: int,
    epochs: int,
    initial_reserve: int,
    retain_bps: int,
    shares: int,
    reward_inflow: int,
    initial_emission: int,
    decay_bps: int,
) -> CompoundingTransition:
    """Exact-integer multi-epoch compounding, reserve decay, share index & emission cap."""
    require_int(principal, "principal")
    require_int(rate_bps, "rate_bps")
    require_int(epochs, "epochs")
    require_int(initial_reserve, "initial_reserve")
    require_int(retain_bps, "retain_bps")
    require_int(shares, "shares")
    require_int(reward_inflow, "reward_inflow")
    require_int(initial_emission, "initial_emission")
    require_int(decay_bps, "decay_bps")
    if epochs < 0 or rate_bps < 0 or retain_bps <= 0 or retain_bps > BPS_DENOM:
        raise ValueError("Invalid compounding schedule parameters")
    if decay_bps < 0 or decay_bps >= BPS_DENOM or shares <= 0 or reward_inflow < 0:
        raise ValueError("Invalid decay or share parameters")

    # Discrete floor compounding over `epochs`
    amount = principal
    for _ in range(epochs):
        amount = amount + (amount * rate_bps) // BPS_DENOM

    # Discrete floor geometric reserve decay over `epochs`
    rem = initial_reserve
    for _ in range(epochs):
        rem = (rem * retain_bps) // BPS_DENOM
    drained = initial_reserve - rem

    # Discrete floor geometric emission over `epochs`
    decay_frac = Fraction(decay_bps, BPS_DENOM)
    minted = 0
    for ep in range(epochs):
        minted = minted + floor_frac(initial_emission * pow_frac(decay_frac, ep))
    # Exact asymptotic cap = ceil(E0 / (1 - q))
    asymp_cap_frac = rat(initial_emission, Fraction(1, 1) - decay_frac)
    supply_cap = floor_frac(asymp_cap_frac) + (1 if asymp_cap_frac.denominator != 1 else 0)

    return CompoundingTransition(
        principal=principal,
        rate_frac=Fraction(rate_bps, BPS_DENOM),
        epochs=epochs,
        amount_after=amount,
        initial_reserve=initial_reserve,
        retain_frac=Fraction(retain_bps, BPS_DENOM),
        remaining_reserve=rem,
        drained_total=drained,
        reserve_before=initial_reserve,
        reserve_after=initial_reserve + reward_inflow,
        shares_before=shares,
        shares_after=shares,
        reward_inflow=reward_inflow,
        initial_emission=initial_emission,
        decay_frac=decay_frac,
        supply_cap=supply_cap,
        cumulative_minted=minted,
    )


# ---------------------------------------------------------------------------
# Intentional Bug-Injected Transitions (For 100% Counterexample Catch Proof)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BugInjectionSpec:
    """Describes an intentionally buggy state transition and its expected theorem violation."""

    bug_id: str
    expected_theorem_id: str
    expected_module: str
    description: str
    runner: Callable[[random.Random], Any]


@enforce_conservation_contracts(modules=("SingleTarget", "UniversalBounds", "NetLedger"))
def _buggy_amm_ceil_rounding(state: AMMState, dx: int) -> AMMTransition:
    """INTENTIONAL BUG: uses ceiling division instead of floor for swap output dy."""
    fee_charged = (dx * state.fee_bps) // BPS_DENOM
    dx_net = dx - fee_charged
    exact_num = dx_net * state.reserve_y
    exact_den = state.reserve_x + dx_net
    dy_ceil = ceil_div(exact_num, exact_den)
    after = AMMState(
        reserve_x=state.reserve_x + dx_net + fee_charged,
        reserve_y=state.reserve_y - dy_ceil,
        fee_bps=state.fee_bps,
        fee_vault_x=state.fee_vault_x,
        fee_vault_y=state.fee_vault_y,
        burned_x=state.burned_x,
        burned_y=state.burned_y,
        trader_x=state.trader_x - dx,
        trader_y=state.trader_y + dy_ceil,
        supply=state.supply,
    )
    return AMMTransition(
        before=state,
        after=after,
        dx=dx,
        dy=dy_ceil,
        fee_charged=fee_charged,
        fee_to_lp=fee_charged,
        fee_to_protocol=0,
        fee_burned=0,
        exact_out_num=exact_num,
        exact_out_den=exact_den,
    )


@enforce_conservation_contracts(modules=("SingleTarget", "UniversalBounds", "NetLedger"))
def _buggy_amm_fee_leak(state: AMMState, dx: int) -> AMMTransition:
    """INTENTIONAL BUG: deducts fee from dx but silently leaks it (fee_to_lp=0, vault=0)."""
    fee_charged = max(1, (dx * state.fee_bps) // BPS_DENOM)
    dx_net = dx - fee_charged
    exact_num = dx_net * state.reserve_y
    exact_den = state.reserve_x + dx_net
    dy = exact_num // exact_den
    after = AMMState(
        reserve_x=state.reserve_x + dx_net,  # fee silently dropped!
        reserve_y=state.reserve_y - dy,
        fee_bps=state.fee_bps,
        fee_vault_x=state.fee_vault_x,
        fee_vault_y=state.fee_vault_y,
        burned_x=state.burned_x,
        burned_y=state.burned_y,
        trader_x=state.trader_x - dx,
        trader_y=state.trader_y + dy,
        supply=state.supply,
    )
    return AMMTransition(
        before=state,
        after=after,
        dx=dx,
        dy=dy,
        fee_charged=fee_charged,
        fee_to_lp=0,
        fee_to_protocol=0,
        fee_burned=0,
        exact_out_num=exact_num,
        exact_out_den=exact_den,
    )


@enforce_conservation_contracts(modules=("SingleTarget", "UniversalBounds", "NetLedger"))
def _buggy_amm_negative_reserve(state: AMMState, dx: int) -> AMMTransition:
    """INTENTIONAL BUG: unchecked output exceeds reserve_y causing negative reserve."""
    fee_charged = (dx * state.fee_bps) // BPS_DENOM
    dx_net = dx - fee_charged
    exact_num = dx_net * state.reserve_y
    exact_den = state.reserve_x + dx_net
    dy_over = state.reserve_y + 1
    after = AMMState(
        reserve_x=state.reserve_x + dx_net + fee_charged,
        reserve_y=state.reserve_y - dy_over,  # -1 negative reserve!
        fee_bps=state.fee_bps,
        fee_vault_x=state.fee_vault_x,
        fee_vault_y=state.fee_vault_y,
        burned_x=state.burned_x,
        burned_y=state.burned_y,
        trader_x=state.trader_x - dx,
        trader_y=state.trader_y + dy_over,
        supply=state.supply,
    )
    return AMMTransition(
        before=state,
        after=after,
        dx=dx,
        dy=dy_over,
        fee_charged=fee_charged,
        fee_to_lp=fee_charged,
        fee_to_protocol=0,
        fee_burned=0,
        exact_out_num=exact_num,
        exact_out_den=exact_den,
    )


@enforce_conservation_contracts(modules=("SingleTarget", "UniversalBounds", "NetLedger"))
def _buggy_amm_thin_air_mint(state: AMMState, dx: int) -> AMMTransition:
    """INTENTIONAL BUG: valid swap math but mints +1 phantom unit into trader_y."""
    fee_charged = (dx * state.fee_bps) // BPS_DENOM
    dx_net = dx - fee_charged
    exact_num = dx_net * state.reserve_y
    exact_den = state.reserve_x + dx_net
    dy = exact_num // exact_den
    after = AMMState(
        reserve_x=state.reserve_x + dx_net + fee_charged,
        reserve_y=state.reserve_y - dy,
        fee_bps=state.fee_bps,
        fee_vault_x=state.fee_vault_x,
        fee_vault_y=state.fee_vault_y,
        burned_x=state.burned_x,
        burned_y=state.burned_y,
        trader_x=state.trader_x - dx,
        trader_y=state.trader_y + dy + 1,  # +1 unit created from thin air!
        supply=state.supply,
    )
    return AMMTransition(
        before=state,
        after=after,
        dx=dx,
        dy=dy,
        fee_charged=fee_charged,
        fee_to_lp=fee_charged,
        fee_to_protocol=0,
        fee_burned=0,
        exact_out_num=exact_num,
        exact_out_den=exact_den,
    )


@enforce_conservation_contracts(modules=("YieldScaling", "NetLedger"))
def _buggy_stakepool_dilution_ceil(
    state: StakePoolState,
    staker: str,
    deposit_amount: int,
) -> StakePoolTransition:
    """INTENTIONAL BUG: StakePool deposit mints ceiling-rounded shares diluting existing holders."""
    bal_map = dict(state.staker_balances)
    share_map = dict(state.staker_shares)
    exact_num = deposit_amount * state.total_shares
    exact_den = state.reserve
    minted_ceil = ceil_div(exact_num, exact_den)
    share_map[staker] = share_map[staker] + minted_ceil
    bal_map[staker] = bal_map[staker] - deposit_amount
    s_frac = Fraction(state.sovereign_share_bps, BPS_DENOM)
    eff_depth = s_frac * (Fraction(1, 1) - s_frac) * state.total_depth
    after = StakePoolState(
        reserve=state.reserve + deposit_amount,
        total_shares=state.total_shares + minted_ceil,
        staker_shares=tuple((k, share_map[k]) for k, _ in state.staker_shares),
        staker_balances=tuple((k, bal_map[k]) for k, _ in state.staker_balances),
        undistributed_dust=state.undistributed_dust,
        burned=state.burned,
        fee_vault=state.fee_vault,
        total_depth=state.total_depth,
        sovereign_share_bps=state.sovereign_share_bps,
    )
    return StakePoolTransition(
        before=state,
        after=after,
        is_deposit=True,
        deposit_amount=deposit_amount,
        minted_shares=minted_ceil,
        external_reward_inflow=0,
        distributable_reward=0,
        staker_payouts=tuple(0 for _ in state.staker_shares),
        effective_depth=eff_depth,
        exact_out_num=exact_num,
        exact_out_den=exact_den,
    )


@enforce_conservation_contracts(modules=("CompoundingAndLimits",))
def _buggy_compounding_ceil_overclaim(
    principal: int,
    rate_bps: int,
    epochs: int,
    initial_reserve: int,
    retain_bps: int,
    shares: int,
    reward_inflow: int,
    initial_emission: int,
    decay_bps: int,
) -> CompoundingTransition:
    """INTENTIONAL BUG: uses ceiling rounding per epoch pushing amount above P * (1 + r)^n."""
    amount = principal
    for _ in range(epochs):
        amount = amount + ceil_div(amount * rate_bps, BPS_DENOM)
    rem = initial_reserve
    for _ in range(epochs):
        rem = (rem * retain_bps) // BPS_DENOM
    decay_frac = Fraction(decay_bps, BPS_DENOM)
    minted = 0
    for ep in range(epochs):
        minted = minted + floor_frac(initial_emission * pow_frac(decay_frac, ep))
    asymp_cap_frac = rat(initial_emission, Fraction(1, 1) - decay_frac)
    supply_cap = floor_frac(asymp_cap_frac) + (1 if asymp_cap_frac.denominator != 1 else 0)
    return CompoundingTransition(
        principal=principal,
        rate_frac=Fraction(rate_bps, BPS_DENOM),
        epochs=epochs,
        amount_after=amount,
        initial_reserve=initial_reserve,
        retain_frac=Fraction(retain_bps, BPS_DENOM),
        remaining_reserve=rem,
        drained_total=initial_reserve - rem,
        reserve_before=initial_reserve,
        reserve_after=initial_reserve + reward_inflow,
        shares_before=shares,
        shares_after=shares,
        reward_inflow=reward_inflow,
        initial_emission=initial_emission,
        decay_frac=decay_frac,
        supply_cap=supply_cap,
        cumulative_minted=minted,
    )


@enforce_conservation_contracts(modules=("UniversalBounds",))
def _buggy_lvr_overclaim(
    shock_u_a_bps: int,
    shock_u_b_bps: int,
    fee_bps: int,
) -> UniversalBoundsTransition:
    """INTENTIONAL BUG: claims burn beats LVR even when |u_a - u_b| > 8 * f."""
    u_a = Fraction(shock_u_a_bps, BPS_DENOM)
    u_b = Fraction(shock_u_b_bps, BPS_DENOM)
    f_frac = Fraction(fee_bps, BPS_DENOM)
    margin = 8 * f_frac - abs(u_a - u_b)
    return UniversalBoundsTransition(
        shock_u_a=u_a,
        shock_u_b=u_b,
        fee_frac=f_frac,
        burn_minus_lvr_margin=margin,
        claimed_burn_beats_lvr=True,  # false overclaim when |u_a - u_b| > 8f!
        fee_bps=fee_bps,
        fee_charged=(10_000 * fee_bps) // BPS_DENOM,
        gross_input=10_000,
    )


@enforce_conservation_contracts(modules=("NonlinearCLMM",))
def _buggy_clmm_linear_spot_payout(state: CLMMState, dx: int) -> CLMMTransition:
    """INTENTIONAL BUG: pays linear-spot dy (exceeding curved CLMM output), breaking x_virt*y_virt >= L^2."""
    fee_x = (dx * state.fee_bps) // BPS_DENOM
    dx_net = dx - fee_x
    sp_after = rat(state.liquidity * state.sp_current, state.liquidity + dx_net * state.sp_current)
    exact_dy = state.liquidity * (state.sp_current - sp_after)
    dy_over = floor_frac(exact_dy) + 1  # +1 unit breaks L^2 virtual invariant!
    kappa = rat(state.sp_upper, state.sp_upper - state.sp_lower)
    base_lvr = Fraction(1, 100)
    after = CLMMState(
        sp_lower=state.sp_lower,
        sp_upper=state.sp_upper,
        sp_current=sp_after,
        liquidity=state.liquidity,
        x_real=state.x_real + dx_net,
        y_real=state.y_real - dy_over,
        fee_bps=state.fee_bps,
        fee_vault_x=state.fee_vault_x + fee_x,
        trader_x=state.trader_x - dx,
        trader_y=state.trader_y + dy_over,
    )
    return CLMMTransition(
        before=state,
        after=after,
        dx=dx,
        dy=dy_over,
        fee_x_extracted=fee_x,
        base_lvr=base_lvr,
        kappa=kappa,
        amplified_lvr=kappa * base_lvr,
    )


# ---------------------------------------------------------------------------
# Deterministic Counterexample Fuzzer (Zero Float)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ModuleFuzzResult:
    module: str
    cases_run: int
    cases_passed: int
    cases_failed: int
    first_counterexample: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "cases_run": self.cases_run,
            "cases_passed": self.cases_passed,
            "cases_failed": self.cases_failed,
            "first_counterexample": self.first_counterexample,
        }


@dataclass(frozen=True)
class BugCatchResult:
    bug_id: str
    expected_theorem_id: str
    expected_module: str
    trials: int
    caught_exact: int
    caught_other: int
    missed: int
    sample_witness: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "bug_id": self.bug_id,
            "expected_theorem_id": self.expected_theorem_id,
            "expected_module": self.expected_module,
            "trials": self.trials,
            "caught_exact": self.caught_exact,
            "caught_other": self.caught_other,
            "missed": self.missed,
            "catch_rate_pct_int": (self.caught_exact * 100) // self.trials if self.trials else 0,
            "sample_witness": format_exact(self.sample_witness),
        }


class DeterministicContractFuzzer:
    """Deterministic zero-float fuzzer across all 8 `cascades-lean` modules & bug injections."""

    def __init__(self, seed: int = 20261201) -> None:
        require_int(seed, "seed")
        self.seed = seed

    # --- Random valid state generators (pure integer / Fraction, zero float) ---

    @staticmethod
    def _rand_amm(rng: random.Random) -> tuple[AMMState, int]:
        rx = rng.randint(10_000, 50_000_000)
        ry = rng.randint(10_000, 50_000_000)
        fee_bps = rng.choice((0, 5, 10, 30, 50, 100, 250))
        dx = rng.randint(100, max(101, rx // 2))
        state = AMMState(
            reserve_x=rx,
            reserve_y=ry,
            fee_bps=fee_bps,
            fee_vault_x=rng.randint(0, 10_000),
            fee_vault_y=rng.randint(0, 10_000),
            burned_x=rng.randint(0, 5_000),
            burned_y=rng.randint(0, 5_000),
            trader_x=dx + rng.randint(0, 100_000),
            trader_y=rng.randint(0, 100_000),
            supply=rng.randint(1_000, 1_000_000),
        )
        return state, dx

    @staticmethod
    def _rand_bonding_curve(rng: random.Random) -> BondingCurveState:
        vx = rng.randint(50_000, 10_000_000)
        vy = rng.randint(50_000, 10_000_000)
        real_x = rng.randint(10_000, vx)
        real_y = vy
        supply = rng.randint(10_000, 5_000_000)
        return BondingCurveState(
            virtual_x=vx,
            virtual_y=vy,
            real_x=real_x,
            real_y=real_y,
            supply=supply,
            burned_supply=rng.randint(0, 50_000),
            fee_bps=rng.choice((0, 10, 30, 100)),
            fee_vault_x=rng.randint(0, 10_000),
            burned_x=rng.randint(0, 5_000),
            trader_x=rng.randint(50_000, 5_000_000),
            trader_tokens=rng.randint(1_000, supply - 1),
        )

    @staticmethod
    def _rand_stakepool(rng: random.Random) -> StakePoolState:
        s1 = rng.randint(1_000, 500_000)
        s2 = rng.randint(1_000, 500_000)
        s3 = rng.randint(1_000, 500_000)
        total_shares = s1 + s2 + s3
        reserve = rng.randint(10_000, 5_000_000)
        return StakePoolState(
            reserve=reserve,
            total_shares=total_shares,
            staker_shares=(("alice", s1), ("bob", s2), ("carol", s3)),
            staker_balances=(
                ("alice", rng.randint(10_000, 1_000_000)),
                ("bob", rng.randint(10_000, 1_000_000)),
                ("carol", rng.randint(10_000, 1_000_000)),
            ),
            undistributed_dust=rng.randint(0, 500),
            burned=rng.randint(0, 10_000),
            fee_vault=rng.randint(0, 10_000),
            total_depth=rng.randint(10_000, 10_000_000),
            sovereign_share_bps=rng.randint(0, BPS_DENOM),
        )

    @staticmethod
    def _rand_clmm(rng: random.Random) -> tuple[CLMMState, int]:
        # Construct exact rational tick bounds sp_lower < sp_current < sp_upper
        den = rng.choice((10, 20, 50, 100))
        a_num = rng.randint(5, 40)
        c_num = a_num + rng.randint(5, 40)
        b_num = c_num + rng.randint(5, 40)
        sp_lower = Fraction(a_num, den)
        sp_current = Fraction(c_num, den)
        sp_upper = Fraction(b_num, den)
        liquidity = rng.randint(100_000, 10_000_000)
        x_real = liquidity * (rat(1, sp_current) - rat(1, sp_upper))
        y_real = liquidity * (sp_current - sp_lower)
        # Ensure dx_net stays strictly inside tick [sp_lower, sp_current]
        max_dx_in_tick = floor_frac(liquidity * (rat(1, sp_lower) - rat(1, sp_current)))
        dx = rng.randint(10, max(11, max_dx_in_tick // 2))
        fee_bps = rng.choice((0, 5, 30, 100))
        state = CLMMState(
            sp_lower=sp_lower,
            sp_upper=sp_upper,
            sp_current=sp_current,
            liquidity=liquidity,
            x_real=x_real,
            y_real=y_real,
            fee_bps=fee_bps,
            fee_vault_x=rng.randint(0, 1_000),
            trader_x=dx + rng.randint(1_000, 100_000),
            trader_y=rng.randint(0, 100_000),
        )
        return state, dx

    def _run_valid_case_for_module(self, module: str, rng: random.Random) -> Any:
        if module == "SingleTarget":
            if rng.randint(0, 1) == 0:
                state, dx = self._rand_amm(rng)
                return execute_amm_swap(state, dx, protocol_fee_share_bps=2_000, burn_fee_share_bps=1_000)
            curve = self._rand_bonding_curve(rng)
            if rng.randint(0, 1) == 0:
                dx = rng.randint(100, min(curve.trader_x, curve.virtual_x // 4))
                return execute_bonding_curve_buy(curve, dx)
            burn_amt = rng.randint(1, min(curve.trader_tokens, curve.supply - 1))
            return execute_single_target_burn(curve, burn_amt, redeem_pro_rata=bool(rng.randint(0, 1)))

        if module == "GraphSchedule":
            depth = rng.randint(10_000, 50_000_000)
            spread_bps = rng.choice((0, 5, 25, 100, 300, 750))
            fee_bps = rng.choice((0, 5, 10, 30, 50))
            return execute_graph_triangular_arb(depth, spread_bps, fee_bps)

        if module == "YieldScaling":
            sp = self._rand_stakepool(rng)
            if rng.randint(0, 1) == 0:
                staker, bal = rng.choice(sp.staker_balances)
                dep = rng.randint(10, max(11, bal // 2))
                return execute_stakepool_deposit(sp, staker, dep)
            inflow = rng.randint(0, 500_000)
            return execute_stakepool_reward_distribution(sp, inflow)

        if module == "UniversalBounds":
            if rng.randint(0, 1) == 0:
                u_a = rng.randint(-5_000, 5_000)
                u_b = rng.randint(-5_000, 5_000)
                fee_bps = rng.randint(1, 500)
                return evaluate_lvr_vs_burn_contract(u_a, u_b, fee_bps, rng.randint(100, 1_000_000))
            state, dx = self._rand_amm(rng)
            return execute_amm_swap(state, dx)

        if module == "NonlinearCLMM":
            clmm, dx = self._rand_clmm(rng)
            base_lvr = Fraction(rng.randint(1, 500), BPS_DENOM)
            return execute_clmm_swap(clmm, dx, base_lvr=base_lvr)

        if module == "NetLedger":
            a_bal = rng.randint(10_000, 5_000_000)
            b_bal = rng.randint(10_000, 5_000_000)
            c_bal = rng.randint(10_000, 5_000_000)
            ledger = NetLedgerState(
                balances=(("alice", a_bal), ("bob", b_bal), ("carol", c_bal)),
                burned=rng.randint(0, 50_000),
                fees_vault=rng.randint(0, 50_000),
            )
            amt = rng.randint(10, a_bal)
            fee_bps = rng.choice((0, 10, 30, 100, 500))
            burn_share = rng.choice((0, 2_500, 5_000, 10_000))
            return execute_net_ledger_transfer(
                ledger, "alice", "bob", amt, fee_bps=fee_bps, burn_share_bps=burn_share
            )

        if module == "FullDynamics":
            r0 = rng.randint(100_000, 50_000_000)
            burned_before = rng.randint(0, r0 // 4)
            step_burn = rng.randint(0, r0 // 8)
            vault = rng.randint(0, r0 // 4)
            p0 = Fraction(rng.randint(10, 10_000), rng.choice((1, 10, 100)))
            regime = rng.randint(0, 2)
            if regime == 0:
                # Pure mean reversion with fees
                pt = p0
                fees_before = Fraction(rng.randint(0, 100), 10)
                step_fees = Fraction(rng.randint(1, 500), 10)
            elif regime == 1:
                # Pure zero-fee trend
                delta = Fraction(rng.randint(1, 500), 10)
                pt = p0 + delta
                fees_before = Fraction(0, 1)
                step_fees = Fraction(0, 1)
            else:
                # General trajectory with fees
                pt = Fraction(rng.randint(10, 10_000), rng.choice((1, 10, 100)))
                fees_before = Fraction(rng.randint(0, 500), 10)
                step_fees = Fraction(rng.randint(0, 500), 10)
            return execute_dynamics_trajectory(
                r0, burned_before, step_burn, vault, p0, pt, fees_before, step_fees
            )

        if module == "CompoundingAndLimits":
            principal = rng.randint(1_000, 1_000_000)
            rate_bps = rng.randint(0, 500)
            epochs = rng.randint(0, 12)
            init_res = rng.randint(10_000, 5_000_000)
            retain_bps = rng.randint(5_000, BPS_DENOM)
            shares = rng.randint(1_000, 1_000_000)
            reward = rng.randint(0, 500_000)
            init_em = rng.randint(1_000, 500_000)
            decay_bps = rng.randint(1_000, 9_500)
            return execute_compounding_schedule(
                principal, rate_bps, epochs, init_res, retain_bps, shares, reward, init_em, decay_bps
            )

        raise ValueError(f"Unknown module: {module!r}")

    def fuzz_module(self, module: str, cases: int = 125) -> ModuleFuzzResult:
        """Run `cases` deterministic valid randomized transitions for one module."""
        require_int(cases, "cases")
        mod_idx = CASCADES_LEAN_MODULES.index(module)
        rng = random.Random(self.seed + mod_idx * 10_007)
        passed = 0
        failed = 0
        first_ce: dict[str, Any] | None = None
        for idx in range(cases):
            try:
                self._run_valid_case_for_module(module, rng)
                passed += 1
            except ConservationContractViolation as exc:
                failed += 1
                if first_ce is None:
                    first_ce = {"case_index": idx, **exc.to_dict()}
        return ModuleFuzzResult(
            module=module,
            cases_run=cases,
            cases_passed=passed,
            cases_failed=failed,
            first_counterexample=first_ce,
        )

    def fuzz_all_modules(self, cases_per_module: int = 125) -> dict[str, Any]:
        """Run randomized valid transitions across all 8 `cascades-lean` modules."""
        results = [self.fuzz_module(mod, cases=cases_per_module) for mod in CASCADES_LEAN_MODULES]
        total_run = sum(r.cases_run for r in results)
        total_passed = sum(r.cases_passed for r in results)
        total_failed = sum(r.cases_failed for r in results)
        return {
            "seed": self.seed,
            "modules_tested": len(results),
            "total_cases": total_run,
            "total_passed": total_passed,
            "total_failed": total_failed,
            "per_module": [r.to_dict() for r in results],
        }

    def fuzz_closed_system_conservation(self, cases: int = 1_000) -> dict[str, Any]:
        """Run `cases` randomized AMM + BondingCurve + StakePool guarded transitions."""
        require_int(cases, "cases")
        rng = random.Random(self.seed + 999_983)
        passed = 0
        failed = 0
        by_family = {"AMM": 0, "BONDING_CURVE": 0, "STAKE_POOL": 0}
        first_ce: dict[str, Any] | None = None
        for idx in range(cases):
            family = idx % 3
            try:
                if family == 0:
                    state, dx = self._rand_amm(rng)
                    execute_amm_swap(state, dx, protocol_fee_share_bps=2_500, burn_fee_share_bps=1_000)
                    by_family["AMM"] += 1
                elif family == 1:
                    curve = self._rand_bonding_curve(rng)
                    if (idx // 3) % 2 == 0:
                        dx = rng.randint(100, min(curve.trader_x, curve.virtual_x // 4))
                        execute_bonding_curve_buy(curve, dx)
                    else:
                        burn_amt = rng.randint(1, min(curve.trader_tokens, curve.supply - 1))
                        execute_single_target_burn(curve, burn_amt, redeem_pro_rata=True)
                    by_family["BONDING_CURVE"] += 1
                else:
                    sp = self._rand_stakepool(rng)
                    if (idx // 3) % 2 == 0:
                        staker, bal = rng.choice(sp.staker_balances)
                        execute_stakepool_deposit(sp, staker, rng.randint(10, max(11, bal // 2)))
                    else:
                        execute_stakepool_reward_distribution(sp, rng.randint(0, 500_000))
                    by_family["STAKE_POOL"] += 1
                passed += 1
            except ConservationContractViolation as exc:
                failed += 1
                if first_ce is None:
                    first_ce = {"case_index": idx, **exc.to_dict()}
        return {
            "seed": self.seed,
            "total_cases": cases,
            "passed": passed,
            "failed": failed,
            "by_family": by_family,
            "first_counterexample": first_ce,
        }

    def build_bug_injection_catalog(self) -> tuple[BugInjectionSpec, ...]:
        """Return 8 intentional bug-injected transitions spanning core DeFi & Lean failure modes."""

        def _run_ceil(rng: random.Random) -> Any:
            while True:
                state, dx = self._rand_amm(rng)
                fee = (dx * state.fee_bps) // BPS_DENOM
                dx_net = dx - fee
                if (dx_net * state.reserve_y) % (state.reserve_x + dx_net) != 0:
                    return _buggy_amm_ceil_rounding(state, dx)

        def _run_fee_leak(rng: random.Random) -> Any:
            state, dx = self._rand_amm(rng)
            if state.fee_bps == 0:
                state = AMMState(
                    reserve_x=state.reserve_x,
                    reserve_y=state.reserve_y,
                    fee_bps=30,
                    fee_vault_x=state.fee_vault_x,
                    fee_vault_y=state.fee_vault_y,
                    burned_x=state.burned_x,
                    burned_y=state.burned_y,
                    trader_x=state.trader_x,
                    trader_y=state.trader_y,
                    supply=state.supply,
                )
            return _buggy_amm_fee_leak(state, max(1_000, dx))

        def _run_neg_reserve(rng: random.Random) -> Any:
            state, dx = self._rand_amm(rng)
            return _buggy_amm_negative_reserve(state, dx)

        def _run_thin_air(rng: random.Random) -> Any:
            state, dx = self._rand_amm(rng)
            return _buggy_amm_thin_air_mint(state, dx)

        def _run_stakepool_dilution(rng: random.Random) -> Any:
            while True:
                sp = self._rand_stakepool(rng)
                staker, bal = rng.choice(sp.staker_balances)
                dep = rng.randint(10, max(11, bal // 2))
                if (dep * sp.total_shares) % sp.reserve != 0:
                    return _buggy_stakepool_dilution_ceil(sp, staker, dep)

        def _run_compounding_ceil(rng: random.Random) -> Any:
            while True:
                principal = rng.randint(1_001, 500_000)
                rate_bps = rng.randint(1, 499)
                if (principal * rate_bps) % BPS_DENOM != 0:
                    epochs = rng.randint(1, 8)
                    return _buggy_compounding_ceil_overclaim(
                        principal,
                        rate_bps,
                        epochs,
                        rng.randint(10_000, 1_000_000),
                        rng.randint(7_000, 9_900),
                        rng.randint(1_000, 100_000),
                        rng.randint(0, 50_000),
                        rng.randint(1_000, 100_000),
                        rng.randint(2_000, 8_000),
                    )

        def _run_lvr_overclaim(rng: random.Random) -> Any:
            fee_bps = rng.randint(1, 200)
            u_b = rng.randint(-1_000, 1_000)
            # Guarantee |u_a - u_b| >= 8 * fee_bps + 1
            shock_delta = 8 * fee_bps + rng.randint(1, 500)
            u_a = u_b + shock_delta if rng.randint(0, 1) == 0 else u_b - shock_delta
            return _buggy_lvr_overclaim(u_a, u_b, fee_bps)

        def _run_clmm_break(rng: random.Random) -> Any:
            clmm, dx = self._rand_clmm(rng)
            return _buggy_clmm_linear_spot_payout(clmm, dx)

        return (
            BugInjectionSpec(
                bug_id="BUG_CEIL_ROUNDING",
                expected_theorem_id="SingleTarget.floor_rounding_solvency",
                expected_module="SingleTarget",
                description="Ceiling rounding instead of floor on AMM swap output mints +1 rounding dust unit.",
                runner=_run_ceil,
            ),
            BugInjectionSpec(
                bug_id="BUG_FEE_LEAK",
                expected_theorem_id="NetLedger.zero_fee_leak_conservation",
                expected_module="NetLedger",
                description="Charged swap fee is deducted from input but silently leaked instead of credited to LP/vault/burn.",
                runner=_run_fee_leak,
            ),
            BugInjectionSpec(
                bug_id="BUG_NEGATIVE_RESERVE",
                expected_theorem_id="SingleTarget.non_negative_reserves",
                expected_module="SingleTarget",
                description="Unchecked swap output drains reserve_y below zero (-1 negative reserve).",
                runner=_run_neg_reserve,
            ),
            BugInjectionSpec(
                bug_id="BUG_THIN_AIR_MINT",
                expected_theorem_id="NetLedger.no_strictly_positive_closed_system",
                expected_module="NetLedger",
                description="Credits +1 phantom satoshi to trader_y violating closed-system zero-sum conservation.",
                runner=_run_thin_air,
            ),
            BugInjectionSpec(
                bug_id="BUG_STAKEPOOL_DILUTION_CEIL",
                expected_theorem_id="YieldScaling.pro_rata_no_dilution_mint",
                expected_module="YieldScaling",
                description="StakePool deposit mints ceiling-rounded shares diluting existing stakers' NAV per share.",
                runner=_run_stakepool_dilution,
            ),
            BugInjectionSpec(
                bug_id="BUG_COMPOUNDING_OVERCLAIM",
                expected_theorem_id="CompoundingAndLimits.discrete_compounding_below_continuous_exact",
                expected_module="CompoundingAndLimits",
                description="Multi-epoch ceiling compounding breaches exact rational upper bound P * (1 + r)^n.",
                runner=_run_compounding_ceil,
            ),
            BugInjectionSpec(
                bug_id="BUG_LVR_HYPE_OVERCLAIM",
                expected_theorem_id="UniversalBounds.lvr_vs_burn_threshold",
                expected_module="UniversalBounds",
                description="Claims burn-only pool beats LVR despite permanent shock |u_a - u_b| > 8 * f.",
                runner=_run_lvr_overclaim,
            ),
            BugInjectionSpec(
                bug_id="BUG_CLMM_VIRTUAL_INVARIANT_BREAK",
                expected_theorem_id="NonlinearCLMM.virtual_reserve_invariant",
                expected_module="NonlinearCLMM",
                description="CLMM swap overpays output by +1 unit breaking virtual invariant (x+L/sp_b)*(y+L*sp_a) >= L^2.",
                runner=_run_clmm_break,
            ),
        )

    def fuzz_bug_injections(self, trials_per_bug: int = 100) -> dict[str, Any]:
        """Fuzz all intentional bug injections and prove 100% exact theorem_id attribution."""
        require_int(trials_per_bug, "trials_per_bug")
        catalog = self.build_bug_injection_catalog()
        reports: list[BugCatchResult] = []
        for idx, bug in enumerate(catalog):
            rng = random.Random(self.seed + 500_000 + idx * 7_919)
            caught_exact = 0
            caught_other = 0
            missed = 0
            sample_witness: dict[str, Any] = {}
            for _ in range(trials_per_bug):
                try:
                    bug.runner(rng)
                    missed += 1
                except ConservationContractViolation as exc:
                    if exc.theorem_id == bug.expected_theorem_id:
                        caught_exact += 1
                        if not sample_witness:
                            sample_witness = exc.to_dict()
                    else:
                        caught_other += 1
                        if not sample_witness:
                            sample_witness = exc.to_dict()
            reports.append(
                BugCatchResult(
                    bug_id=bug.bug_id,
                    expected_theorem_id=bug.expected_theorem_id,
                    expected_module=bug.expected_module,
                    trials=trials_per_bug,
                    caught_exact=caught_exact,
                    caught_other=caught_other,
                    missed=missed,
                    sample_witness=sample_witness,
                )
            )
        total_trials = sum(r.trials for r in reports)
        total_caught_exact = sum(r.caught_exact for r in reports)
        total_missed = sum(r.missed for r in reports)
        return {
            "seed": self.seed,
            "bug_classes_tested": len(reports),
            "total_trials": total_trials,
            "total_caught_exact": total_caught_exact,
            "total_missed": total_missed,
            "all_100_pct_exact": total_caught_exact == total_trials and total_missed == 0,
            "bugs": [r.to_dict() for r in reports],
        }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="cascades-lean 8-module theorem-to-runtime contract compiler & fuzzer (exact int/Fraction, zero float).",
    )
    parser.add_argument("--summary", action="store_true", help="Print compiled 8-module contract catalog summary.")
    parser.add_argument("--export-ir", action="store_true", help="Export declarative contract IR as JSON.")
    parser.add_argument("--fuzz", action="store_true", help="Run 1000-case valid fuzz + intentional bug-injection suite.")
    parser.add_argument("--cases", type=int, default=1_000, help="Total valid conservation fuzz cases (default 1000).")
    parser.add_argument("--bug-trials", type=int, default=100, help="Adversarial trials per bug class (default 100).")
    parser.add_argument("--seed", type=int, default=20261201, help="Deterministic RNG seed.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.export_ir:
        print(json.dumps(DEFAULT_COMPILER.export_declarative_ir(), indent=2, sort_keys=True))
        return 0

    if args.summary:
        summary = {
            "modules": list(CASCADES_LEAN_MODULES),
            "module_count": len(CASCADES_LEAN_MODULES),
            "compiled_theorem_count": len(DEFAULT_SUITE.theorems),
            "theorems_per_module": {
                mod: [t.spec.theorem_id for t in DEFAULT_SUITE.get_module_theorems(mod)]
                for mod in CASCADES_LEAN_MODULES
            },
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0

    if args.fuzz or (not args.summary and not args.export_ir):
        fuzzer = DeterministicContractFuzzer(seed=args.seed)
        per_mod = max(1, args.cases // len(CASCADES_LEAN_MODULES))
        mod_report = fuzzer.fuzz_all_modules(cases_per_module=per_mod)
        cons_report = fuzzer.fuzz_closed_system_conservation(cases=args.cases)
        bug_report = fuzzer.fuzz_bug_injections(trials_per_bug=args.bug_trials)
        out = {
            "compiled_modules": len(CASCADES_LEAN_MODULES),
            "compiled_theorems": len(DEFAULT_SUITE.theorems),
            "eight_module_fuzz": mod_report,
            "closed_system_conservation_fuzz": cons_report,
            "bug_injection_audit": {
                "bug_classes_tested": bug_report["bug_classes_tested"],
                "total_trials": bug_report["total_trials"],
                "total_caught_exact": bug_report["total_caught_exact"],
                "total_missed": bug_report["total_missed"],
                "all_100_pct_exact": bug_report["all_100_pct_exact"],
                "per_bug": [
                    {
                        "bug_id": b["bug_id"],
                        "expected_theorem_id": b["expected_theorem_id"],
                        "caught_exact": b["caught_exact"],
                        "trials": b["trials"],
                    }
                    for b in bug_report["bugs"]
                ],
            },
        }
        print(json.dumps(out, indent=2, sort_keys=True))
        ok = (
            mod_report["total_failed"] == 0
            and cons_report["failed"] == 0
            and bug_report["all_100_pct_exact"]
        )
        return 0 if ok else 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
