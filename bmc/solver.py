"""Z3 Multi-Scan-Cycle Bounded Model Checker (BMC) for PLC Programs.

Compiles a PLCProgram IR into an exact SMT transition system over k scan cycles
(scan = 0, 1, ..., max_scans - 1) and uses z3.Solver() with incremental deepening
to find minimal-length concrete multi-scan-cycle counterexamples (SAT) or prove
bounded safety (UNSAT up to max_scans).

Exports deterministic SMT-LIB2 queries with SHA-256 digests so every proof or
counterexample can be cryptographically attested via Cardinal's hybrid
Ed25519 + ML-DSA-65 attestation pipeline.
"""
from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import dataclass, field, fields, is_dataclass
from typing import Any, Literal

import z3

from .coverage import verification_gaps
from .invariants import SafetyInvariant
from .ir import (
    AssignStmt,
    BinExpr,
    CallExpr,
    CtdStmt,
    CtuStmt,
    CtudStmt,
    Expr,
    FTrigStmt,
    IfStmt,
    LatchStmt,
    LitExpr,
    PLCProgram,
    RsStmt,
    RTrigStmt,
    SrStmt,
    Stmt,
    TofStmt,
    TonStmt,
    TpStmt,
    UnaryExpr,
    VarDecl,
    VarExpr,
    parse_st_expr,
)

BMCStatus = Literal["SAT", "UNSAT", "UNKNOWN"]
BMCVerdict = Literal["VULNERABLE", "SAFE_BOUNDED", "SAFE_INDUCTIVE", "UNKNOWN"]


@dataclass(frozen=True)
class ScanStep:
    scan: int
    inputs: dict[str, bool | int | float]
    state: dict[str, bool | int | float]
    invariant_holds: bool
    # True when this scan executed an integer/REAL division or MOD by zero.
    runtime_fault: bool = False


@dataclass(frozen=True)
class BMCResult:
    controller_id: str
    fmt: str
    invariant_id: str
    attack_class: str
    status: BMCStatus
    verdict: BMCVerdict
    max_scans: int
    violation_scan: int | None
    solve_time_ms: float
    program_sha256: str
    smt2_sha256: str
    smt2_query: str
    trace: tuple[ScanStep, ...] = field(default_factory=tuple)
    unknown_reason: str = ""

    def format_trace(self) -> str:
        if self.unknown_reason:
            return f"[UNKNOWN] {self.unknown_reason}"
        if not self.trace:
            return f"[{self.verdict}] UNSAT up to {self.max_scans} scan cycles ({self.solve_time_ms:.2f} ms)"
        lines = [
            f"[{self.verdict}] {self.controller_id} | {self.attack_class} ({self.invariant_id}) "
            f"violated at Scan {self.violation_scan} ({self.solve_time_ms:.2f} ms, smt2={self.smt2_sha256[:12]}):"
        ]
        for step in self.trace:
            in_str = ", ".join(f"{k}={v}" for k, v in sorted(step.inputs.items()))
            st_str = ", ".join(f"{k}={v}" for k, v in sorted(step.state.items()))
            tag = "OK" if step.invariant_holds else "INVARIANT VIOLATED"
            lines.append(f"  Scan {step.scan}: IN[{in_str}] => STATE[{st_str}] [{tag}]")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "controller_id": self.controller_id,
            "format": self.fmt,
            "invariant_id": self.invariant_id,
            "attack_class": self.attack_class,
            "status": self.status,
            "verdict": self.verdict,
            "max_scans": self.max_scans,
            "violation_scan": self.violation_scan,
            "solve_time_ms": round(self.solve_time_ms, 3),
            "program_sha256": self.program_sha256,
            "smt2_sha256": self.smt2_sha256,
            **({"unknown_reason": self.unknown_reason} if self.unknown_reason else {}),
            "trace": [
                {
                    "scan": s.scan,
                    "inputs": dict(s.inputs),
                    "state": dict(s.state),
                    "invariant_holds": s.invariant_holds,
                    "runtime_fault": s.runtime_fault,
                }
                for s in self.trace
            ],
        }


def _make_z3_var(name: str, vtype: str, ctx: z3.Context) -> Any:
    if vtype == "BOOL":
        return z3.Bool(name, ctx=ctx)
    if vtype == "REAL":
        return z3.Real(name, ctx=ctx)
    return z3.Int(name, ctx=ctx)


# Reserved per-scan flag: a division or MOD by zero executed during this scan.
# A controller faults on this (minor/major fault depending on vendor), so a
# reachable division by zero is reported as a violation of every invariant.
RUNTIME_FAULT_KEY = "__RUNTIME_FAULT__"


def _int_ranges(vars_map: dict[str, VarDecl]) -> dict[str, tuple[int, int]]:
    out: dict[str, tuple[int, int]] = {}
    for name, decl in vars_map.items():
        rng = decl.int_range()
        if rng is not None:
            out[name] = rng
    return out


Interval = tuple[int, int]


def _value_intervals(vars_map: dict[str, VarDecl]) -> dict[str, Interval]:
    """Sound static value range of every variable whose range is known."""
    out: dict[str, Interval] = {}
    for name, decl in vars_map.items():
        if decl.var_type == "BOOL":
            out[name] = (0, 1)
            continue
        rng = decl.int_range()
        if rng is None:
            continue
        lo, hi = rng
        if decl.is_input:
            if isinstance(decl.min_val, int) and not isinstance(decl.min_val, bool):
                lo = max(lo, decl.min_val)
            if isinstance(decl.max_val, int) and not isinstance(decl.max_val, bool):
                hi = min(hi, decl.max_val)
        out[name] = (lo, hi)
    return out


def _expr_interval(e: Expr, iv: dict[str, Interval]) -> Interval | None:
    """Conservative integer interval of an expression; None when unknown."""
    if isinstance(e, LitExpr):
        if isinstance(e.value, bool):
            return (int(e.value), int(e.value))
        if isinstance(e.value, int):
            return (e.value, e.value)
        return None
    if isinstance(e, VarExpr):
        return iv.get(e.name)
    if isinstance(e, UnaryExpr):
        if e.op == "NOT":
            return (0, 1)
        sub = _expr_interval(e.operand, iv)
        return None if sub is None else (-sub[1], -sub[0])
    if isinstance(e, BinExpr):
        if e.op in ("AND", "OR", "XOR", "=", "<>", "<", "<=", ">", ">="):
            return (0, 1)
        a = _expr_interval(e.left, iv)
        b = _expr_interval(e.right, iv)
        if a is None or b is None:
            return None
        if e.op == "+":
            return (a[0] + b[0], a[1] + b[1])
        if e.op == "-":
            return (a[0] - b[1], a[1] - b[0])
        if e.op == "*":
            prods = [x * y for x in a for y in b]
            return (min(prods), max(prods))
        if e.op == "/":
            m = max(abs(a[0]), abs(a[1]))
            return (-m, m)
        if e.op == "MOD":
            m = max(abs(a[0]), abs(a[1]))
            return (-m, m)
        return None
    if isinstance(e, CallExpr):
        fn = e.func.upper()
        if fn == "PREV" and e.args and isinstance(e.args[0], VarExpr):
            return iv.get(e.args[0].name)
        subs = [_expr_interval(a, iv) for a in e.args]
        if fn == "ABS" and subs and subs[0] is not None:
            lo, hi = subs[0]
            m = max(abs(lo), abs(hi))
            return (0 if lo <= 0 <= hi else min(abs(lo), abs(hi)), m)
        if fn in ("MIN", "MAX", "LIMIT") and subs and all(x is not None for x in subs):
            return (min(x[0] for x in subs), max(x[1] for x in subs))  # type: ignore[index]
        if fn == "SEL" and len(subs) == 3 and subs[1] is not None and subs[2] is not None:
            return (min(subs[1][0], subs[2][0]), max(subs[1][1], subs[2][1]))
        return None
    return None


def _init_intervals(vars_map: dict[str, VarDecl]) -> dict[str, Interval]:
    """Exact sound initial-state intervals for scan 0 (inputs use declared bounds, states use initial value)."""
    out = _value_intervals(vars_map)
    for name, decl in vars_map.items():
        if decl.is_input:
            continue
        if decl.var_type == "BOOL":
            v = int(bool(decl.initial))
            out[name] = (v, v)
        elif decl.var_type == "INT" and isinstance(decl.initial, int) and not isinstance(decl.initial, bool):
            out[name] = (decl.initial, decl.initial)
    return out


def _join_intervals(
    ivs: list[dict[str, Interval]],
    ranges: dict[str, tuple[int, int]],
) -> dict[str, Interval]:
    """Sound component-wise interval join across control-flow branches."""
    if len(ivs) == 1:
        return dict(ivs[0])
    keys: set[str] = set()
    for iv in ivs:
        keys.update(iv.keys())
    out: dict[str, Interval] = {}
    for k in keys:
        if all(k in iv for iv in ivs):
            out[k] = (min(iv[k][0] for iv in ivs), max(iv[k][1] for iv in ivs))
        elif k in ranges:
            out[k] = ranges[k]
    return out


def _wrap_z3(expr: Any, rng: tuple[int, int], ctx: z3.Context, interval: Interval | None = None) -> Any:
    """Two's-complement / unsigned wraparound of an Int term into rng (store semantics).

    Uses a sound static/flow-sensitive interval of the stored expression to avoid
    spurious wraparound ITE branches and nonlinear mod terms:
    - no-op when the interval is already within [lo, hi];
    - one-sided +/- span correction when only high overflow or only low underflow is reachable;
    - two-sided +/- span correction when within one span on both sides;
    - general modular form otherwise.
    """
    lo, hi = rng
    span = hi - lo + 1
    if interval is not None:
        ilo, ihi = interval
        if lo <= ilo and ihi <= hi:
            return expr
        if lo <= ilo and ihi <= hi + span:
            return z3.If(expr > z3.IntVal(hi, ctx=ctx), expr - z3.IntVal(span, ctx=ctx), expr)
        if lo - span <= ilo and ihi <= hi:
            return z3.If(expr < z3.IntVal(lo, ctx=ctx), expr + z3.IntVal(span, ctx=ctx), expr)
        if lo - span <= ilo and ihi <= hi + span:
            hi_v, lo_v, span_v = z3.IntVal(hi, ctx=ctx), z3.IntVal(lo, ctx=ctx), z3.IntVal(span, ctx=ctx)
            return z3.If(expr > hi_v, expr - span_v, z3.If(expr < lo_v, expr + span_v, expr))
    return ((expr - z3.IntVal(lo, ctx=ctx)) % z3.IntVal(span, ctx=ctx)) + z3.IntVal(lo, ctx=ctx)


def _range_constraint(sym: Any, rng: tuple[int, int], ctx: z3.Context) -> Any:
    return z3.And(sym >= z3.IntVal(rng[0], ctx=ctx), sym <= z3.IntVal(rng[1], ctx=ctx))


def _z3_tdiv(a: Any, b: Any) -> Any:
    """IEC 61131-3 integer division: truncate toward zero (b != 0 assumed)."""
    return z3.If(
        a >= 0,
        z3.If(b > 0, a / b, -(a / -b)),
        z3.If(b > 0, -((-a) / b), (-a) / (-b)),
    )


def _z3_imod(a: Any, b: Any) -> Any:
    """IEC 61131-3 MOD: result takes the sign of the dividend (b != 0 assumed)."""
    abs_b = z3.If(b >= 0, b, -b)
    return z3.If(a >= 0, a % abs_b, -((-a) % abs_b))


def _z3_lit(val: bool | int | float, ctx: z3.Context, vtype: str | None = None) -> Any:
    if isinstance(val, bool) or vtype == "BOOL":
        return z3.BoolVal(bool(val), ctx=ctx)
    if isinstance(val, float) or vtype == "REAL":
        return z3.RealVal(str(float(val)), ctx=ctx)
    return z3.IntVal(int(val), ctx=ctx)


def _coerce_numeric(a: Any, b: Any) -> tuple[Any, Any]:
    a_real = z3.is_real(a)
    b_real = z3.is_real(b)
    if a_real and not b_real and z3.is_int(b):
        return a, z3.ToReal(b)
    if b_real and not a_real and z3.is_int(a):
        return z3.ToReal(a), b
    return a, b


def _coerce_to_type(expr: Any, vtype: str, ctx: z3.Context) -> Any:
    if vtype == "BOOL":
        if isinstance(expr, z3.BoolRef):
            return expr
        return expr != 0
    if vtype == "INT":
        if isinstance(expr, z3.ArithRef) and expr.is_int():
            return expr
        if isinstance(expr, z3.ArithRef) and expr.is_real():
            return z3.ToInt(expr)
        if isinstance(expr, z3.BoolRef):
            return z3.If(expr, z3.IntVal(1, ctx=ctx), z3.IntVal(0, ctx=ctx))
        return expr
    if vtype == "REAL":
        if isinstance(expr, z3.ArithRef) and expr.is_real():
            return expr
        if isinstance(expr, z3.ArithRef) and expr.is_int():
            return z3.ToReal(expr)
        if isinstance(expr, z3.BoolRef):
            return z3.If(expr, z3.RealVal("1.0", ctx=ctx), z3.RealVal("0.0", ctx=ctx))
    return expr


def _expr_has_float(e: Expr) -> bool:
    if isinstance(e, LitExpr):
        return isinstance(e.value, float)
    if isinstance(e, UnaryExpr):
        return _expr_has_float(e.operand)
    if isinstance(e, BinExpr):
        return _expr_has_float(e.left) or _expr_has_float(e.right)
    if isinstance(e, CallExpr):
        return any(_expr_has_float(a) for a in e.args)
    return False


def _stmts_have_float(stmts: tuple[Stmt, ...]) -> bool:
    for st in stmts:
        if isinstance(st, AssignStmt) and _expr_has_float(st.expr):
            return True
        if isinstance(st, LatchStmt) and _expr_has_float(st.cond):
            return True
        if isinstance(st, IfStmt):
            for c, b in st.branches:
                if _expr_has_float(c) or _stmts_have_float(b):
                    return True
            if _stmts_have_float(st.else_body):
                return True
    return False


def _eval_expr(
    e: Expr,
    env: dict[str, Any],
    ctx: z3.Context,
    prev_env: dict[str, Any] | None = None,
    faults: list[Any] | None = None,
    *,
    has_real: bool = True,
    intervals: dict[str, Interval] | None = None,
) -> Any:
    if isinstance(e, LitExpr):
        return _z3_lit(e.value, ctx)
    if isinstance(e, VarExpr):
        if e.name not in env:
            raise KeyError(f"undeclared variable in expression: {e.name!r}")
        return env[e.name]
    if isinstance(e, UnaryExpr):
        sub = _eval_expr(e.operand, env, ctx, prev_env, faults)
        if e.op == "NOT":
            return z3.Not(_coerce_to_type(sub, "BOOL", ctx))
        return -sub
    if isinstance(e, BinExpr):
        lv = _eval_expr(e.left, env, ctx, prev_env, faults, has_real=has_real, intervals=intervals)
        rv = _eval_expr(e.right, env, ctx, prev_env, faults, has_real=has_real, intervals=intervals)
        op = e.op
        if op == "AND":
            return z3.And(_coerce_to_type(lv, "BOOL", ctx), _coerce_to_type(rv, "BOOL", ctx))
        if op == "OR":
            return z3.Or(_coerce_to_type(lv, "BOOL", ctx), _coerce_to_type(rv, "BOOL", ctx))
        if op == "XOR":
            return z3.Xor(_coerce_to_type(lv, "BOOL", ctx), _coerce_to_type(rv, "BOOL", ctx))
        if op in ("=", "<>"):
            if isinstance(lv, z3.BoolRef) or isinstance(rv, z3.BoolRef):
                lv = _coerce_to_type(lv, "BOOL", ctx)
                rv = _coerce_to_type(rv, "BOOL", ctx)
            elif has_real:
                lv, rv = _coerce_numeric(lv, rv)
            return (lv == rv) if op == "=" else (lv != rv)
        if has_real:
            lv, rv = _coerce_numeric(lv, rv)
        if op == "<":
            return lv < rv
        if op == "<=":
            return lv <= rv
        if op == ">":
            return lv > rv
        if op == ">=":
            return lv >= rv
        if op == "+":
            return lv + rv
        if op == "-":
            return lv - rv
        if op == "*":
            return lv * rv
        if op in ("/", "MOD"):
            both_int = (not has_real) or (z3.is_int(lv) and z3.is_int(rv))
            if not both_int and op == "MOD":
                return lv % rv
            rv_iv = _expr_interval(e.right, intervals) if intervals is not None else None
            nonzero_proven = rv_iv is not None and (rv_iv[0] > 0 or rv_iv[1] < 0)
            if both_int:
                q = _z3_tdiv(lv, rv) if op == "/" else _z3_imod(lv, rv)
            else:
                q = lv / rv
            if nonzero_proven:
                return q
            zero = z3.IntVal(0, ctx=ctx) if both_int else z3.RealVal("0.0", ctx=ctx)
            is_zero = rv == zero
            if faults is not None:
                faults.append(is_zero)
            # Value after a division by zero is irrelevant (the scan faults);
            # pin it to 0 so symbolic and concrete replay agree.
            return z3.If(is_zero, zero, q)
        raise ValueError(f"unsupported binary operator: {op!r}")
    if isinstance(e, CallExpr):
        fn = e.func.upper()
        if fn == "PREV":
            target_var = e.args[0]
            assert isinstance(target_var, VarExpr)
            if prev_env is None or target_var.name not in prev_env:
                raise KeyError(f"PREV({target_var.name!r}) requires previous scan state")
            return prev_env[target_var.name]
        if fn == "ABS":
            v = _eval_expr(e.args[0], env, ctx, prev_env, faults)
            zero = z3.RealVal("0.0", ctx=ctx) if z3.is_real(v) else z3.IntVal(0, ctx=ctx)
            return z3.If(v >= zero, v, -v)
        if fn == "MIN":
            acc = _eval_expr(e.args[0], env, ctx, prev_env, faults)
            for arg in e.args[1:]:
                rhs = _eval_expr(arg, env, ctx, prev_env, faults)
                acc, rhs = _coerce_numeric(acc, rhs)
                acc = z3.If(acc <= rhs, acc, rhs)
            return acc
        if fn == "MAX":
            acc = _eval_expr(e.args[0], env, ctx, prev_env, faults)
            for arg in e.args[1:]:
                rhs = _eval_expr(arg, env, ctx, prev_env, faults)
                acc, rhs = _coerce_numeric(acc, rhs)
                acc = z3.If(acc >= rhs, acc, rhs)
            return acc
        if fn == "LIMIT":
            mn = _eval_expr(e.args[0], env, ctx, prev_env, faults)
            xv = _eval_expr(e.args[1], env, ctx, prev_env, faults)
            mx = _eval_expr(e.args[2], env, ctx, prev_env, faults)
            xv, mx = _coerce_numeric(xv, mx)
            clamped_hi = z3.If(xv > mx, mx, xv)
            mn, clamped_hi = _coerce_numeric(mn, clamped_hi)
            return z3.If(clamped_hi < mn, mn, clamped_hi)
        if fn == "SEL":
            gb = _coerce_to_type(_eval_expr(e.args[0], env, ctx, prev_env, faults), "BOOL", ctx)
            v0 = _eval_expr(e.args[1], env, ctx, prev_env, faults)
            v1 = _eval_expr(e.args[2], env, ctx, prev_env, faults)
            if z3.is_bool(v0) or z3.is_bool(v1):
                v0 = _coerce_to_type(v0, "BOOL", ctx)
                v1 = _coerce_to_type(v1, "BOOL", ctx)
            else:
                v0, v1 = _coerce_numeric(v0, v1)
            return z3.If(gb, v1, v0)
        raise ValueError(f"unsupported CallExpr function: {fn!r}")
    raise TypeError(f"unsupported expression node: {type(e).__name__}")


def _exec_stmts(
    stmts: tuple[Stmt, ...],
    env: dict[str, Any],
    var_types: dict[str, str],
    ctx: z3.Context,
    int_ranges: dict[str, tuple[int, int]] | None = None,
    value_intervals: dict[str, Interval] | None = None,
    *,
    track_intervals: bool = False,
    has_real: bool = True,
) -> dict[str, Any]:
    """Symbolically execute statements in PLC scan order using functional env updates.

    Stores into declared fixed-width integers wrap (two's complement / unsigned).
    When env carries RUNTIME_FAULT_KEY, every executed division or MOD by zero
    is OR-ed into it under the path condition of the statement that executes it.
    When track_intervals=True, updates value_intervals in place with sound
    flow-sensitive post-statement intervals so reachable ranges eliminate
    spurious wraparound ITE splits across scan cycles.
    """
    cur = dict(env)
    ranges = int_ranges or {}
    intervals = value_intervals if value_intervals is not None else {}

    def _note_faults(target_env: dict[str, Any], fl: list[Any], guard: Any = None) -> None:
        if not fl or RUNTIME_FAULT_KEY not in target_env:
            return
        f = fl[0] if len(fl) == 1 else z3.Or(*fl)
        if guard is not None:
            f = z3.And(guard, f)
        target_env[RUNTIME_FAULT_KEY] = z3.Or(target_env[RUNTIME_FAULT_KEY], f)

    def ev(expr: Expr, target_env: dict[str, Any]) -> Any:
        fl: list[Any] = []
        v = _eval_expr(expr, target_env, ctx, faults=fl, has_real=has_real, intervals=intervals)
        _note_faults(target_env, fl)
        return v

    for st in stmts:
        if isinstance(st, AssignStmt):
            val = ev(st.expr, cur)
            vtype = var_types.get(st.target, "BOOL" if z3.is_bool(val) else ("REAL" if z3.is_real(val) else "INT"))
            coerced = _coerce_to_type(val, vtype, ctx)
            src_iv = _expr_interval(st.expr, intervals) if (vtype == "INT" and z3.is_int(val)) else None
            if vtype == "INT" and st.target in ranges:
                coerced = _wrap_z3(coerced, ranges[st.target], ctx, src_iv)
            cur[st.target] = coerced
            if track_intervals:
                if vtype == "BOOL":
                    intervals[st.target] = (0, 1)
                elif vtype == "INT":
                    if st.target in ranges:
                        lo, hi = ranges[st.target]
                        if src_iv is not None and lo <= src_iv[0] and src_iv[1] <= hi:
                            intervals[st.target] = src_iv
                        else:
                            intervals[st.target] = (lo, hi)
                    elif src_iv is not None:
                        intervals[st.target] = src_iv
                    else:
                        intervals.pop(st.target, None)
                else:
                    intervals.pop(st.target, None)
        elif isinstance(st, LatchStmt):
            cond = _coerce_to_type(ev(st.cond, cur), "BOOL", ctx)
            prev = _coerce_to_type(cur[st.target], "BOOL", ctx)
            cur[st.target] = z3.If(cond, z3.BoolVal(st.latch_value, ctx=ctx), prev)
            if track_intervals:
                intervals[st.target] = (0, 1)
        elif isinstance(st, IfStmt):
            # Branch conditions are evaluated in order; condition i only runs
            # (and can only fault) when every earlier condition was FALSE.
            conds: list[Any] = []
            cond_faults: list[Any] = []
            for cond_expr, _body in st.branches:
                fl: list[Any] = []
                c = _coerce_to_type(_eval_expr(cond_expr, cur, ctx, faults=fl, has_real=has_real, intervals=intervals), "BOOL", ctx)
                if fl:
                    f = fl[0] if len(fl) == 1 else z3.Or(*fl)
                    if conds:
                        f = z3.And(*[z3.Not(pc) for pc in conds], f)
                    cond_faults.append(f)
                conds.append(c)
            if cond_faults and RUNTIME_FAULT_KEY in cur:
                cur = dict(cur)
                _note_faults(cur, cond_faults)
            branch_ivs: list[dict[str, Interval]] = []
            if st.else_body:
                else_iv = dict(intervals) if track_intervals else intervals
                else_env = _exec_stmts(st.else_body, cur, var_types, ctx, ranges, else_iv, track_intervals=track_intervals, has_real=has_real)
                if track_intervals:
                    branch_ivs.append(else_iv)
            else:
                else_env = dict(cur)
                if track_intervals:
                    branch_ivs.append(dict(intervals))
            merged = else_env
            for cond, (_cond_expr, body) in reversed(list(zip(conds, st.branches))):
                then_iv = dict(intervals) if track_intervals else intervals
                then_env = _exec_stmts(body, cur, var_types, ctx, ranges, then_iv, track_intervals=track_intervals, has_real=has_real)
                if track_intervals:
                    branch_ivs.append(then_iv)
                new_merged: dict[str, Any] = {}
                for k in merged:
                    if then_env[k] is merged[k]:
                        new_merged[k] = merged[k]
                    else:
                        new_merged[k] = z3.If(cond, then_env[k], merged[k])
                merged = new_merged
            cur = merged
            if track_intervals:
                joined = _join_intervals(branch_ivs, ranges)
                intervals.clear()
                intervals.update(joined)
        elif isinstance(st, TonStmt):
            in_b = _coerce_to_type(ev(st.in_expr, cur), "BOOL", ctx)
            acc_name = f"{st.name}_ACC"
            prev_acc = cur[acc_name]
            next_acc = z3.If(in_b, prev_acc + z3.IntVal(1, ctx=ctx), z3.IntVal(0, ctx=ctx))
            done = next_acc >= z3.IntVal(st.pt, ctx=ctx)
            cur[acc_name] = next_acc
            cur[f"{st.name}_Q"] = done
            cur[f"{st.name}_DN"] = done
            if track_intervals:
                piv = intervals.get(acc_name)
                if piv is not None:
                    intervals[acc_name] = (min(0, piv[0]), max(0, piv[1] + 1))
                intervals[f"{st.name}_Q"] = (0, 1)
                intervals[f"{st.name}_DN"] = (0, 1)
        elif isinstance(st, CtuStmt):
            cu_b = _coerce_to_type(ev(st.cu_expr, cur), "BOOL", ctx)
            rst_b = _coerce_to_type(ev(st.reset_expr, cur), "BOOL", ctx)
            cv_name = f"{st.name}_CV"
            acc_name = f"{st.name}_ACC"
            prev_cv = cur[cv_name]
            inc = prev_cv + z3.IntVal(1, ctx=ctx)
            if st.wrap_mod is not None and st.wrap_mod > 0:
                wm = z3.IntVal(st.wrap_mod, ctx=ctx)
                inc = z3.If(inc >= wm, z3.IntVal(0, ctx=ctx), inc)
            next_cv = z3.If(rst_b, z3.IntVal(0, ctx=ctx), z3.If(cu_b, inc, prev_cv))
            done = next_cv >= z3.IntVal(st.pv, ctx=ctx)
            cur[cv_name] = next_cv
            cur[acc_name] = next_cv
            cur[f"{st.name}_Q"] = done
            cur[f"{st.name}_DN"] = done
            if track_intervals:
                piv = intervals.get(cv_name)
                if piv is not None:
                    hi_n = max(piv[1], st.wrap_mod - 1) if (st.wrap_mod is not None and st.wrap_mod > 0) else max(0, piv[1] + 1)
                    niv = (min(0, piv[0]), hi_n)
                    intervals[cv_name] = niv
                    intervals[acc_name] = niv
                intervals[f"{st.name}_Q"] = (0, 1)
                intervals[f"{st.name}_DN"] = (0, 1)
        elif isinstance(st, TofStmt):
            in_b = _coerce_to_type(ev(st.in_expr, cur), "BOOL", ctx)
            et_name = f"{st.name}_ET"
            q_name = f"{st.name}_Q"
            prev_et = cur[et_name]
            prev_q = _coerce_to_type(cur[q_name], "BOOL", ctx)
            pt_val = z3.IntVal(st.pt, ctx=ctx)
            inc = prev_et + z3.IntVal(1, ctx=ctx)
            next_et = z3.If(
                in_b,
                z3.IntVal(0, ctx=ctx),
                z3.If(prev_q, z3.If(inc >= pt_val, pt_val, inc), prev_et),
            )
            next_q = z3.If(
                in_b,
                z3.BoolVal(True, ctx=ctx),
                z3.If(prev_q, inc < pt_val, z3.BoolVal(False, ctx=ctx)),
            )
            cur[et_name] = next_et
            cur[f"{st.name}_ACC"] = next_et
            cur[q_name] = next_q
            cur[f"{st.name}_DN"] = next_q
            if track_intervals:
                piv = intervals.get(et_name)
                if piv is not None:
                    niv = (min(0, piv[0]), max(st.pt, piv[1] + 1))
                    intervals[et_name] = niv
                    intervals[f"{st.name}_ACC"] = niv
                intervals[q_name] = (0, 1)
                intervals[f"{st.name}_DN"] = (0, 1)
        elif isinstance(st, TpStmt):
            in_b = _coerce_to_type(ev(st.in_expr, cur), "BOOL", ctx)
            et_name = f"{st.name}_ET"
            q_name = f"{st.name}_Q"
            prev_in_name = f"{st.name}_PREV_IN"
            prev_et = cur[et_name]
            prev_q = _coerce_to_type(cur[q_name], "BOOL", ctx)
            prev_in = _coerce_to_type(cur[prev_in_name], "BOOL", ctx)
            pt_val = z3.IntVal(st.pt, ctx=ctx)
            rising = z3.And(in_b, z3.Not(prev_in))
            next_et = z3.If(
                prev_q,
                z3.If(prev_et < pt_val, prev_et + z3.IntVal(1, ctx=ctx), z3.IntVal(0, ctx=ctx)),
                z3.If(rising, z3.IntVal(1, ctx=ctx), z3.IntVal(0, ctx=ctx)),
            )
            next_q = z3.If(
                prev_q,
                prev_et < pt_val,
                rising,
            )
            cur[et_name] = next_et
            cur[f"{st.name}_ACC"] = next_et
            cur[q_name] = next_q
            cur[f"{st.name}_DN"] = next_q
            cur[prev_in_name] = in_b
            if track_intervals:
                piv = intervals.get(et_name)
                if piv is not None:
                    niv = (min(0, piv[0]), max(st.pt, piv[1] + 1))
                    intervals[et_name] = niv
                    intervals[f"{st.name}_ACC"] = niv
                intervals[q_name] = (0, 1)
                intervals[f"{st.name}_DN"] = (0, 1)
                intervals[prev_in_name] = (0, 1)
        elif isinstance(st, RTrigStmt):
            clk_b = _coerce_to_type(ev(st.clk_expr, cur), "BOOL", ctx)
            m_name = f"{st.name}_M"
            prev_m = _coerce_to_type(cur[m_name], "BOOL", ctx)
            cur[f"{st.name}_Q"] = z3.And(clk_b, z3.Not(prev_m))
            cur[m_name] = clk_b
        elif isinstance(st, FTrigStmt):
            clk_b = _coerce_to_type(ev(st.clk_expr, cur), "BOOL", ctx)
            m_name = f"{st.name}_M"
            prev_m = _coerce_to_type(cur[m_name], "BOOL", ctx)
            cur[f"{st.name}_Q"] = z3.And(z3.Not(clk_b), prev_m)
            cur[m_name] = clk_b
        elif isinstance(st, SrStmt):
            s_b = _coerce_to_type(ev(st.s_expr, cur), "BOOL", ctx)
            r_b = _coerce_to_type(ev(st.r_expr, cur), "BOOL", ctx)
            prev_q = _coerce_to_type(cur[st.name], "BOOL", ctx)
            next_q = z3.Or(s_b, z3.And(prev_q, z3.Not(r_b)))
            cur[st.name] = next_q
            cur[f"{st.name}_Q"] = next_q
        elif isinstance(st, RsStmt):
            s_b = _coerce_to_type(ev(st.s_expr, cur), "BOOL", ctx)
            r_b = _coerce_to_type(ev(st.r_expr, cur), "BOOL", ctx)
            prev_q = _coerce_to_type(cur[st.name], "BOOL", ctx)
            next_q = z3.And(z3.Not(r_b), z3.Or(s_b, prev_q))
            cur[st.name] = next_q
            cur[f"{st.name}_Q"] = next_q
        elif isinstance(st, CtdStmt):
            cd_b = _coerce_to_type(ev(st.cd_expr, cur), "BOOL", ctx)
            ld_b = _coerce_to_type(ev(st.ld_expr, cur), "BOOL", ctx)
            cv_name = f"{st.name}_CV"
            prev_cv = cur[cv_name]
            next_cv = z3.If(
                ld_b,
                z3.IntVal(st.pv, ctx=ctx),
                z3.If(cd_b, prev_cv - z3.IntVal(1, ctx=ctx), prev_cv),
            )
            done = next_cv <= z3.IntVal(0, ctx=ctx)
            cur[cv_name] = next_cv
            cur[f"{st.name}_ACC"] = next_cv
            cur[f"{st.name}_Q"] = done
            cur[f"{st.name}_DN"] = done
            if track_intervals:
                piv = intervals.get(cv_name)
                if piv is not None:
                    niv = (min(st.pv, piv[0] - 1), max(st.pv, piv[1]))
                    intervals[cv_name] = niv
                    intervals[f"{st.name}_ACC"] = niv
                intervals[f"{st.name}_Q"] = (0, 1)
                intervals[f"{st.name}_DN"] = (0, 1)
        elif isinstance(st, CtudStmt):
            cu_b = _coerce_to_type(ev(st.cu_expr, cur), "BOOL", ctx)
            cd_b = _coerce_to_type(ev(st.cd_expr, cur), "BOOL", ctx)
            rst_b = _coerce_to_type(ev(st.reset_expr, cur), "BOOL", ctx)
            ld_b = _coerce_to_type(ev(st.ld_expr, cur), "BOOL", ctx)
            cv_name = f"{st.name}_CV"
            prev_cv = cur[cv_name]
            next_cv = z3.If(
                rst_b,
                z3.IntVal(0, ctx=ctx),
                z3.If(
                    ld_b,
                    z3.IntVal(st.pv, ctx=ctx),
                    z3.If(
                        z3.And(cu_b, z3.Not(cd_b)),
                        prev_cv + z3.IntVal(1, ctx=ctx),
                        z3.If(
                            z3.And(cd_b, z3.Not(cu_b)),
                            prev_cv - z3.IntVal(1, ctx=ctx),
                            prev_cv,
                        ),
                    ),
                ),
            )
            qu = next_cv >= z3.IntVal(st.pv, ctx=ctx)
            qd = next_cv <= z3.IntVal(0, ctx=ctx)
            cur[cv_name] = next_cv
            cur[f"{st.name}_ACC"] = next_cv
            cur[f"{st.name}_QU"] = qu
            cur[f"{st.name}_QD"] = qd
            cur[f"{st.name}_Q"] = qu
            if track_intervals:
                piv = intervals.get(cv_name)
                if piv is not None:
                    niv = (min(0, st.pv, piv[0] - 1), max(0, st.pv, piv[1] + 1))
                    intervals[cv_name] = niv
                    intervals[f"{st.name}_ACC"] = niv
                intervals[f"{st.name}_QU"] = (0, 1)
                intervals[f"{st.name}_QD"] = (0, 1)
                intervals[f"{st.name}_Q"] = (0, 1)
        else:
            raise TypeError(f"unsupported statement node: {type(st).__name__}")
    return cur


def _extract_model_value(model: z3.ModelRef, sym: Any, vtype: str) -> bool | int | float:
    val = model.eval(sym, model_completion=True)
    if vtype == "BOOL":
        return z3.is_true(val)
    if vtype == "REAL":
        if z3.is_rational_value(val):
            return round(float(val.numerator_as_long()) / float(val.denominator_as_long()), 4)
        return float(str(val).replace("?", ""))
    return int(val.as_long())


def _build_unrolled_system(
    program: PLCProgram,
    num_scans: int,
    pinned_inputs: list[dict[str, Any]] | None = None,
) -> tuple[z3.Context, z3.Solver, list[dict[str, Any]], list[dict[str, Any]], dict[str, VarDecl]]:
    """Unroll PLCProgram for num_scans cycles in a fresh z3.Context for bit-exact SMT-LIB2 determinism."""
    ctx = _get_thread_ctx()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 10000)

    vars_map = program.variables
    var_types = {k: v.var_type for k, v in vars_map.items()}
    int_ranges = _int_ranges(vars_map)
    scan_iv = _init_intervals(vars_map)
    input_names = sorted(k for k, v in vars_map.items() if v.is_input)
    state_names = sorted(k for k, v in vars_map.items() if not v.is_input)

    init_state: dict[str, Any] = {}
    for name in state_names:
        decl = vars_map[name]
        s0 = _make_z3_var(f"{name}__init", decl.var_type, ctx)
        solver.add(s0 == _z3_lit(decl.initial, ctx, decl.var_type))
        init_state[name] = s0
    prev_state: dict[str, Any] = dict(init_state)

    inputs_by_scan: list[dict[str, Any]] = []
    states_by_scan: list[dict[str, Any]] = []

    for t in range(num_scans):
        scan_inputs: dict[str, Any] = {}
        for name in input_names:
            decl = vars_map[name]
            sym = _make_z3_var(f"{name}__in_{t}", decl.var_type, ctx)
            if decl.min_val is not None:
                solver.add(sym >= _z3_lit(decl.min_val, ctx, decl.var_type))
            if decl.max_val is not None:
                solver.add(sym <= _z3_lit(decl.max_val, ctx, decl.var_type))
            if name in int_ranges:
                solver.add(_range_constraint(sym, int_ranges[name], ctx))
            if pinned_inputs is not None and t < len(pinned_inputs) and name in pinned_inputs[t]:
                solver.add(sym == _z3_lit(pinned_inputs[t][name], ctx, decl.var_type))
            scan_inputs[name] = sym

        env = dict(prev_state)
        env.update(scan_inputs)
        env[RUNTIME_FAULT_KEY] = z3.BoolVal(False, ctx=ctx)
        after_env = _exec_stmts(program.statements, env, var_types, ctx, int_ranges, scan_iv, track_intervals=True)

        scan_state: dict[str, Any] = {}
        for name in state_names:
            decl = vars_map[name]
            st_sym = _make_z3_var(f"{name}__s_{t}", decl.var_type, ctx)
            solver.add(st_sym == after_env[name])
            scan_state[name] = st_sym
        scan_state[RUNTIME_FAULT_KEY] = after_env[RUNTIME_FAULT_KEY]

        inputs_by_scan.append(scan_inputs)
        states_by_scan.append(scan_state)
        prev_state = scan_state

    return ctx, solver, inputs_by_scan, states_by_scan, vars_map


@dataclass(frozen=True)
class _ParsedInvariant:
    base_ast: Expr
    fault_ast: Expr | None = None
    resp_ast: Expr | None = None


def _parse_invariant_asts(inv: SafetyInvariant) -> _ParsedInvariant:
    base_ast = parse_st_expr(inv.expression)
    if inv.sustained_fault_expr and inv.required_response_expr and inv.sustained_scans > 1:
        return _ParsedInvariant(
            base_ast=base_ast,
            fault_ast=parse_st_expr(inv.sustained_fault_expr),
            resp_ast=parse_st_expr(inv.required_response_expr),
        )
    return _ParsedInvariant(base_ast=base_ast)


def _invariant_expr_at_scan(
    inv: SafetyInvariant,
    scan: int,
    inputs_by_scan: list[dict[str, Any]],
    states_by_scan: list[dict[str, Any]],
    ctx: z3.Context,
    init_state: dict[str, Any] | None = None,
    parsed: _ParsedInvariant | None = None,
) -> Any:
    env_t = dict(states_by_scan[scan])
    env_t.update(inputs_by_scan[scan])
    if scan > 0:
        prev_env: dict[str, Any] | None = dict(states_by_scan[scan - 1])
        prev_env.update(inputs_by_scan[scan - 1])
    else:
        prev_env = dict(init_state) if init_state is not None else None
    p_inv = parsed if parsed is not None else _parse_invariant_asts(inv)
    base_z3 = _coerce_to_type(_eval_expr(p_inv.base_ast, env_t, ctx, prev_env=prev_env), "BOOL", ctx)

    if p_inv.fault_ast is not None and p_inv.resp_ast is not None and inv.sustained_scans > 1:
        if scan + 1 < inv.sustained_scans:
            return _without_runtime_fault(base_z3, states_by_scan[scan])
        window_faults = []
        for j in range(scan - inv.sustained_scans + 1, scan + 1):
            ej = dict(states_by_scan[j])
            ej.update(inputs_by_scan[j])
            window_faults.append(_coerce_to_type(_eval_expr(p_inv.fault_ast, ej, ctx), "BOOL", ctx))
        resp_t = _coerce_to_type(_eval_expr(p_inv.resp_ast, env_t, ctx), "BOOL", ctx)
        sustained_prop = z3.Implies(z3.And(*window_faults), resp_t)
        return _without_runtime_fault(z3.And(base_z3, sustained_prop), states_by_scan[scan])

    return _without_runtime_fault(base_z3, states_by_scan[scan])


def _without_runtime_fault(prop: Any, scan_state: dict[str, Any]) -> Any:
    fault = scan_state.get(RUNTIME_FAULT_KEY)
    if fault is None:
        return prop
    return z3.And(prop, z3.Not(fault))


def _collect_int_literals(node: Any, out: set[int]) -> None:
    if isinstance(node, LitExpr):
        if isinstance(node.value, int) and not isinstance(node.value, bool):
            out.add(node.value)
        return
    if isinstance(node, (list, tuple)):
        for x in node:
            _collect_int_literals(x, out)
        return
    if is_dataclass(node) and not isinstance(node, type):
        for f in fields(node):
            _collect_int_literals(getattr(node, f.name), out)


_MAX_RANGE_LEMMA_CANDIDATES = 64


_THREAD_LOCAL = threading.local()


def _get_thread_ctx() -> z3.Context:
    """Return a per-thread reusable z3.Context (avoids ~2.5 ms C++ Z3_mk_context_rc per call).

    Each check creates a fresh z3.Solver(ctx=ctx) with zero shared assertions or state,
    and _canonical_smt2() exports deterministic SMT-LIB2 via solver.sexpr() without
    context-dependent let-binding IDs so smt2_sha256 is 100% bit-exact across calls.
    """
    ctx = getattr(_THREAD_LOCAL, "z3_ctx", None)
    if ctx is None:
        ctx = z3.Context()
        _THREAD_LOCAL.z3_ctx = ctx
    return ctx


def _canonical_smt2(solver: z3.Solver) -> str:
    """Export solver state to deterministic canonical SMT-LIB2 independent of context AST IDs."""
    return solver.sexpr() + "(check-sat)\n"


def _collect_expr_vars(e: Expr, out: set[str]) -> None:
    if isinstance(e, VarExpr):
        out.add(e.name)
    elif isinstance(e, UnaryExpr):
        _collect_expr_vars(e.operand, out)
    elif isinstance(e, BinExpr):
        _collect_expr_vars(e.left, out)
        _collect_expr_vars(e.right, out)
    elif isinstance(e, CallExpr):
        for a in e.args:
            _collect_expr_vars(a, out)


def _expr_has_div_mod(e: Expr) -> bool:
    if isinstance(e, BinExpr):
        if e.op in ("/", "MOD"):
            return True
        return _expr_has_div_mod(e.left) or _expr_has_div_mod(e.right)
    if isinstance(e, UnaryExpr):
        return _expr_has_div_mod(e.operand)
    if isinstance(e, CallExpr):
        return any(_expr_has_div_mod(a) for a in e.args)
    return False


def _stmt_rw_and_fault(st: Stmt) -> tuple[set[str], set[str], bool]:
    """Return (reads, writes, may_fault) for a statement (recursing into IfStmt)."""
    reads: set[str] = set()
    writes: set[str] = set()
    may_fault = False
    if isinstance(st, AssignStmt):
        _collect_expr_vars(st.expr, reads)
        writes.add(st.target)
        may_fault = _expr_has_div_mod(st.expr)
    elif isinstance(st, LatchStmt):
        _collect_expr_vars(st.cond, reads)
        reads.add(st.target)
        writes.add(st.target)
        may_fault = _expr_has_div_mod(st.cond)
    elif isinstance(st, IfStmt):
        for cond_e, body in st.branches:
            _collect_expr_vars(cond_e, reads)
            if _expr_has_div_mod(cond_e):
                may_fault = True
            for sub in body:
                sr, sw, sf = _stmt_rw_and_fault(sub)
                reads.update(sr)
                writes.update(sw)
                may_fault = may_fault or sf
        for sub in st.else_body:
            sr, sw, sf = _stmt_rw_and_fault(sub)
            reads.update(sr)
            writes.update(sw)
            may_fault = may_fault or sf
    elif isinstance(st, TonStmt):
        _collect_expr_vars(st.in_expr, reads)
        may_fault = _expr_has_div_mod(st.in_expr)
        acc = f"{st.name}_ACC"
        reads.add(acc)
        writes.update((acc, f"{st.name}_Q", f"{st.name}_DN"))
    elif isinstance(st, CtuStmt):
        _collect_expr_vars(st.cu_expr, reads)
        _collect_expr_vars(st.reset_expr, reads)
        may_fault = _expr_has_div_mod(st.cu_expr) or _expr_has_div_mod(st.reset_expr)
        cv = f"{st.name}_CV"
        reads.add(cv)
        writes.update((cv, f"{st.name}_ACC", f"{st.name}_Q", f"{st.name}_DN"))
    elif isinstance(st, TofStmt):
        _collect_expr_vars(st.in_expr, reads)
        may_fault = _expr_has_div_mod(st.in_expr)
        et, q = f"{st.name}_ET", f"{st.name}_Q"
        reads.update((et, q))
        writes.update((et, f"{st.name}_ACC", q, f"{st.name}_DN"))
    elif isinstance(st, TpStmt):
        _collect_expr_vars(st.in_expr, reads)
        may_fault = _expr_has_div_mod(st.in_expr)
        et, q, pi = f"{st.name}_ET", f"{st.name}_Q", f"{st.name}_PREV_IN"
        reads.update((et, q, pi))
        writes.update((et, f"{st.name}_ACC", q, f"{st.name}_DN", pi))
    elif isinstance(st, (RTrigStmt, FTrigStmt)):
        _collect_expr_vars(st.clk_expr, reads)
        may_fault = _expr_has_div_mod(st.clk_expr)
        m = f"{st.name}_M"
        reads.add(m)
        writes.update((m, f"{st.name}_Q"))
    elif isinstance(st, (SrStmt, RsStmt)):
        _collect_expr_vars(st.s_expr, reads)
        _collect_expr_vars(st.r_expr, reads)
        may_fault = _expr_has_div_mod(st.s_expr) or _expr_has_div_mod(st.r_expr)
        reads.add(st.name)
        writes.update((st.name, f"{st.name}_Q"))
    elif isinstance(st, CtdStmt):
        _collect_expr_vars(st.cd_expr, reads)
        _collect_expr_vars(st.ld_expr, reads)
        may_fault = _expr_has_div_mod(st.cd_expr) or _expr_has_div_mod(st.ld_expr)
        cv = f"{st.name}_CV"
        reads.add(cv)
        writes.update((cv, f"{st.name}_ACC", f"{st.name}_Q", f"{st.name}_DN"))
    elif isinstance(st, CtudStmt):
        for ex in (st.cu_expr, st.cd_expr, st.reset_expr, st.ld_expr):
            _collect_expr_vars(ex, reads)
            if _expr_has_div_mod(ex):
                may_fault = True
        cv = f"{st.name}_CV"
        reads.add(cv)
        writes.update((cv, f"{st.name}_ACC", f"{st.name}_QU", f"{st.name}_QD", f"{st.name}_Q"))
    return reads, writes, may_fault


def _slice_program_coi(
    program: PLCProgram,
    parsed_inv: _ParsedInvariant,
) -> tuple[dict[str, VarDecl], tuple[Stmt, ...]]:
    """Sound backward Cone-of-Influence (COI) slice of variables and statements.

    Keeps all variables/statements that can influence the invariant OR trigger a
    division/MOD runtime fault, plus any input variable with an empty domain.
    """
    vars_map = program.variables
    stmts = program.statements
    coi: set[str] = set()
    _collect_expr_vars(parsed_inv.base_ast, coi)
    if parsed_inv.fault_ast is not None:
        _collect_expr_vars(parsed_inv.fault_ast, coi)
    if parsed_inv.resp_ast is not None:
        _collect_expr_vars(parsed_inv.resp_ast, coi)

    # Preserve any input with an unsatisfiable/empty domain so UNSATness is never lost.
    for name, decl in vars_map.items():
        if not decl.is_input:
            continue
        rng = decl.int_range()
        lo = decl.min_val
        hi = decl.max_val
        if lo is not None and hi is not None and lo > hi:
            coi.add(name)
        elif rng is not None:
            rlo, rhi = rng
            if (lo is not None and lo > rhi) or (hi is not None and hi < rlo):
                coi.add(name)

    stmt_info = [_stmt_rw_and_fault(st) for st in stmts]
    for reads, writes, may_fault in stmt_info:
        if may_fault:
            coi.update(reads)
            coi.update(writes)

    changed = True
    while changed:
        changed = False
        for reads, writes, _mf in stmt_info:
            if writes & coi:
                before = len(coi)
                coi.update(reads)
                coi.update(writes)
                if len(coi) > before:
                    changed = True

    active_vars = {k: v for k, v in vars_map.items() if k in coi}
    active_stmts = tuple(
        st for st, (_r, writes, may_fault) in zip(stmts, stmt_info)
        if may_fault or (writes & coi)
    )
    return active_vars, active_stmts


def _default_input_val(decl: VarDecl) -> bool | int | float:
    """Return a sound concrete in-range value for an unreferenced (non-COI) input."""
    v = decl.initial
    if decl.var_type == "BOOL":
        return bool(v)
    if decl.var_type == "REAL":
        fv = float(v)
        if decl.min_val is not None and fv < float(decl.min_val):
            fv = float(decl.min_val)
        if decl.max_val is not None and fv > float(decl.max_val):
            fv = float(decl.max_val)
        return fv
    iv = int(v)
    rng = decl.int_range()
    if rng is not None:
        iv = max(rng[0], min(rng[1], iv))
    if decl.min_val is not None and iv < int(decl.min_val):
        iv = int(decl.min_val)
    if decl.max_val is not None and iv > int(decl.max_val):
        iv = int(decl.max_val)
    return iv


def _inductive_range_lemmas(
    program: PLCProgram,
    *,
    vars_map: dict[str, VarDecl] | None = None,
    stmts: tuple[Stmt, ...] | None = None,
) -> list[tuple[str, str, int]]:
    """Houdini-style range lemmas for fixed-width integer state variables.

    Candidates are bounds x >= k / x <= k (k from program literals, 0 and the
    initial value) that hold in the initial state. Candidates that are not
    preserved by one scan, assuming all remaining candidates on an arbitrary
    in-range pre-state and any in-range inputs, are dropped until a fixpoint.
    The surviving set holds initially and is jointly inductive, so it holds in
    every reachable state and may be assumed on k-induction pre-states.
    """
    vmap = vars_map if vars_map is not None else program.variables
    active_stmts = stmts if stmts is not None else program.statements
    int_ranges = _int_ranges(vmap)
    cand_vars = sorted(n for n in int_ranges if not vmap[n].is_input)
    if not cand_vars:
        return []
    lits: set[int] = {0}
    _collect_int_literals(active_stmts, lits)
    cands: list[tuple[str, str, int]] = []
    for name in cand_vars:
        init = int(vmap[name].initial)
        lo, hi = int_ranges[name]
        for k in sorted(lits | {init}):
            if lo < k <= init:
                cands.append((name, ">=", k))
            if init <= k < hi:
                cands.append((name, "<=", k))
    if not cands:
        return []
    cands = cands[:_MAX_RANGE_LEMMA_CANDIDATES]

    ctx = _get_thread_ctx()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 2000)
    var_types = {k: v.var_type for k, v in vmap.items()}
    value_iv = _value_intervals(vmap)
    pre: dict[str, Any] = {}
    for name, decl in vmap.items():
        sym = _make_z3_var(f"{name}__lem", decl.var_type, ctx)
        if decl.is_input:
            if decl.min_val is not None:
                solver.add(sym >= _z3_lit(decl.min_val, ctx, decl.var_type))
            if decl.max_val is not None:
                solver.add(sym <= _z3_lit(decl.max_val, ctx, decl.var_type))
        if name in int_ranges:
            solver.add(_range_constraint(sym, int_ranges[name], ctx))
        pre[name] = sym
    env = dict(pre)
    env[RUNTIME_FAULT_KEY] = z3.BoolVal(False, ctx=ctx)
    post = _exec_stmts(active_stmts, env, var_types, ctx, int_ranges, value_iv)

    pre_lits: dict[tuple[str, str, int], Any] = {}
    neg_post_lits: dict[tuple[str, str, int], Any] = {}
    for c in cands:
        k_val = z3.IntVal(c[2], ctx=ctx)
        if c[1] == ">=":
            pre_lits[c] = pre[c[0]] >= k_val
            neg_post_lits[c] = z3.Not(post[c[0]] >= k_val)
        else:
            pre_lits[c] = pre[c[0]] <= k_val
            neg_post_lits[c] = z3.Not(post[c[0]] <= k_val)

    active = list(cands)
    while active:
        pre_assumps = [pre_lits[c] for c in active]
        disj = neg_post_lits[active[0]] if len(active) == 1 else z3.Or(*[neg_post_lits[c] for c in active])
        res = solver.check(*pre_assumps, disj)
        if res == z3.unsat:
            break
        if res != z3.sat:
            return []
        model = solver.model()
        next_active = [c for c in active if z3.is_false(model.eval(neg_post_lits[c], model_completion=True))]
        if len(next_active) == len(active):
            return []
        active = next_active
    return active


def _apply_lemmas_to_intervals(
    base_iv: dict[str, Interval],
    lemmas: list[tuple[str, str, int]],
) -> dict[str, Interval]:
    out = dict(base_iv)
    for name, op, k in lemmas:
        if name not in out:
            continue
        lo, hi = out[name]
        if op == ">=" and k > lo:
            lo = k
        elif op == "<=" and k < hi:
            hi = k
        if lo <= hi:
            out[name] = (lo, hi)
    return out


def _check_k_induction_up_to(
    program: PLCProgram,
    invariant: SafetyInvariant,
    max_k: int = 2,
    *,
    parsed_inv: _ParsedInvariant | None = None,
    vars_map: dict[str, VarDecl] | None = None,
    stmts: tuple[Stmt, ...] | None = None,
) -> tuple[bool, str]:
    """Attempt sound k-induction for k = 1..max_k in a single incremental solver.

    Computes Houdini inductive range lemmas once, tightens symbolic intervals
    with them to eliminate spurious wraparound ITEs, and checks k = 1, 2, ...
    incrementally in one fresh z3.Context for deterministic SMT-LIB2 witnesses.
    """
    if invariant.min_scan > 1 or invariant.sustained_scans > 1 or max_k < 1:
        return False, ""

    p_inv = parsed_inv if parsed_inv is not None else _parse_invariant_asts(invariant)
    vmap = vars_map if vars_map is not None else program.variables
    active_stmts = stmts if stmts is not None else program.statements

    var_types = {k: v.var_type for k, v in vmap.items()}
    int_ranges = _int_ranges(vmap)
    lemmas = _inductive_range_lemmas(program, vars_map=vmap, stmts=active_stmts)
    base_iv = _apply_lemmas_to_intervals(_value_intervals(vmap), lemmas)
    input_names = sorted(k for k, v in vmap.items() if v.is_input)
    state_names = sorted(k for k, v in vmap.items() if not v.is_input)

    ctx = _get_thread_ctx()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 5000)

    # Arbitrary symbolic pre-state (unconstrained except type range & proved range lemmas)
    arb_init_state: dict[str, Any] = {
        name: _make_z3_var(f"{name}__arb", vmap[name].var_type, ctx)
        for name in state_names
    }
    for name, sym in arb_init_state.items():
        if name in int_ranges:
            solver.add(_range_constraint(sym, int_ranges[name], ctx))
    for lem_name, lem_op, lem_k in lemmas:
        k_val = z3.IntVal(lem_k, ctx=ctx)
        sym = arb_init_state[lem_name]
        solver.add(sym >= k_val if lem_op == ">=" else sym <= k_val)

    prev_state: dict[str, Any] = dict(arb_init_state)
    inputs_by_scan: list[dict[str, Any]] = []
    states_by_scan: list[dict[str, Any]] = []
    inv_exprs: list[Any] = []

    def _unroll_step(t: int) -> None:
        nonlocal prev_state
        scan_inputs: dict[str, Any] = {}
        for name in input_names:
            decl = vmap[name]
            sym = _make_z3_var(f"{name}__in_{t}", decl.var_type, ctx)
            if decl.min_val is not None:
                solver.add(sym >= _z3_lit(decl.min_val, ctx, decl.var_type))
            if decl.max_val is not None:
                solver.add(sym <= _z3_lit(decl.max_val, ctx, decl.var_type))
            if name in int_ranges:
                solver.add(_range_constraint(sym, int_ranges[name], ctx))
            scan_inputs[name] = sym

        env = dict(prev_state)
        env.update(scan_inputs)
        env[RUNTIME_FAULT_KEY] = z3.BoolVal(False, ctx=ctx)
        # Re-use sound lemma-tightened intervals for each arbitrary step
        step_iv = dict(base_iv)
        after_env = _exec_stmts(active_stmts, env, var_types, ctx, int_ranges, step_iv, track_intervals=True)

        scan_state: dict[str, Any] = {}
        for name in state_names:
            decl = vmap[name]
            st_sym = _make_z3_var(f"{name}__s_{t}", decl.var_type, ctx)
            solver.add(st_sym == after_env[name])
            scan_state[name] = st_sym
        scan_state[RUNTIME_FAULT_KEY] = after_env[RUNTIME_FAULT_KEY]

        for lem_name, lem_op, lem_k in lemmas:
            k_val = z3.IntVal(lem_k, ctx=ctx)
            sym = scan_state[lem_name]
            solver.add(sym >= k_val if lem_op == ">=" else sym <= k_val)

        inputs_by_scan.append(scan_inputs)
        states_by_scan.append(scan_state)
        prev_state = scan_state
        inv_exprs.append(
            _invariant_expr_at_scan(invariant, t, inputs_by_scan, states_by_scan, ctx, init_state=arb_init_state, parsed=p_inv)
        )

    # Unroll scan 0
    _unroll_step(0)
    for k_depth in range(1, max_k + 1):
        # Add inductive hypothesis for scan k_depth - 1 (if >= min_scan)
        if k_depth - 1 >= invariant.min_scan:
            solver.add(inv_exprs[k_depth - 1])
        # Unroll scan k_depth
        _unroll_step(k_depth)
        neg_conc = z3.Not(inv_exprs[k_depth])
        if solver.check(neg_conc) == z3.unsat:
            solver.add(neg_conc)
            return True, _canonical_smt2(solver)

    return False, ""


def _check_k_induction(
    program: PLCProgram,
    invariant: SafetyInvariant,
    k_depth: int = 1,
) -> tuple[bool, str]:
    """Attempt a sound k-induction step proof for unbounded safety (all scans t >= 0)."""
    return _check_k_induction_up_to(program, invariant, max_k=k_depth)


def _eval_expr_concrete(
    e: Expr,
    env: dict[str, bool | int | float],
    prev_env: dict[str, bool | int | float] | None = None,
    faults: list[bool] | None = None,
) -> bool | int | float:
    """Solver-independent pure-Python evaluator for PLC expressions."""
    if isinstance(e, LitExpr):
        return e.value
    if isinstance(e, VarExpr):
        if e.name not in env:
            raise KeyError(f"undeclared variable in concrete replay: {e.name!r}")
        return env[e.name]
    if isinstance(e, UnaryExpr):
        sub = _eval_expr_concrete(e.operand, env, prev_env, faults)
        if e.op == "NOT":
            return not bool(sub)
        return -sub  # type: ignore[operator]
    if isinstance(e, BinExpr):
        lv = _eval_expr_concrete(e.left, env, prev_env, faults)
        rv = _eval_expr_concrete(e.right, env, prev_env, faults)
        op = e.op
        if op == "AND":
            return bool(lv) and bool(rv)
        if op == "OR":
            return bool(lv) or bool(rv)
        if op == "XOR":
            return bool(lv) != bool(rv)
        if op == "=":
            return lv == rv
        if op == "<>":
            return lv != rv
        if op == "<":
            return lv < rv  # type: ignore[operator]
        if op == "<=":
            return lv <= rv  # type: ignore[operator]
        if op == ">":
            return lv > rv  # type: ignore[operator]
        if op == ">=":
            return lv >= rv  # type: ignore[operator]
        if op == "+":
            return lv + rv  # type: ignore[operator]
        if op == "-":
            return lv - rv  # type: ignore[operator]
        if op == "*":
            return lv * rv  # type: ignore[operator]
        if op in ("/", "MOD"):
            both_int = (
                isinstance(lv, int) and not isinstance(lv, bool)
                and isinstance(rv, int) and not isinstance(rv, bool)
            )
            if op == "MOD" and not both_int:
                lv, rv = int(lv), int(rv)  # type: ignore[arg-type]
                both_int = True
            if rv == 0:
                if faults is not None:
                    faults.append(True)
                return 0 if both_int else 0.0
            if both_int:
                q = abs(lv) // abs(rv)  # type: ignore[arg-type]
                q = q if (lv >= 0) == (rv > 0) else -q  # type: ignore[operator]
                return q if op == "/" else lv - rv * q  # type: ignore[operator]
            return lv / rv  # type: ignore[operator]
        raise ValueError(f"unsupported binary operator: {op!r}")
    if isinstance(e, CallExpr):
        fn = e.func.upper()
        if fn == "PREV":
            target_var = e.args[0]
            assert isinstance(target_var, VarExpr)
            if prev_env is None or target_var.name not in prev_env:
                raise KeyError(f"PREV({target_var.name!r}) requires previous scan state")
            return prev_env[target_var.name]
        if fn == "ABS":
            return abs(_eval_expr_concrete(e.args[0], env, prev_env, faults))  # type: ignore[arg-type]
        if fn == "MIN":
            vals = [_eval_expr_concrete(a, env, prev_env, faults) for a in e.args]
            return min(vals)  # type: ignore[type-var]
        if fn == "MAX":
            vals = [_eval_expr_concrete(a, env, prev_env, faults) for a in e.args]
            return max(vals)  # type: ignore[type-var]
        if fn == "LIMIT":
            mn = _eval_expr_concrete(e.args[0], env, prev_env, faults)
            xv = _eval_expr_concrete(e.args[1], env, prev_env, faults)
            mx = _eval_expr_concrete(e.args[2], env, prev_env, faults)
            hi = mx if xv > mx else xv  # type: ignore[operator]
            return mn if hi < mn else hi  # type: ignore[operator]
        if fn == "SEL":
            gb = bool(_eval_expr_concrete(e.args[0], env, prev_env, faults))
            return _eval_expr_concrete(e.args[2], env, prev_env, faults) if gb else _eval_expr_concrete(e.args[1], env, prev_env, faults)
        raise ValueError(f"unsupported CallExpr function: {fn!r}")
    raise TypeError(f"unsupported expression node: {type(e).__name__}")


def _coerce_concrete(val: bool | int | float, vtype: str) -> bool | int | float:
    if vtype == "BOOL":
        return bool(val)
    if vtype == "REAL":
        return float(val)
    return int(val)


def _exec_stmts_concrete(
    stmts: tuple[Stmt, ...],
    env: dict[str, bool | int | float],
    var_types: dict[str, str],
    int_ranges: dict[str, tuple[int, int]] | None = None,
) -> dict[str, bool | int | float]:
    """Solver-independent concrete PLC scan-cycle executor.

    Mirrors IEC 61131-3 integer semantics: truncating '/', dividend-signed MOD,
    fixed-width wraparound on store, and RUNTIME_FAULT_KEY set on division by zero.
    """
    cur = dict(env)
    ranges = int_ranges or {}

    def evc(expr: Expr, target_env: dict[str, bool | int | float]) -> bool | int | float:
        fl: list[bool] = []
        v = _eval_expr_concrete(expr, target_env, faults=fl)
        if fl and RUNTIME_FAULT_KEY in target_env:
            target_env[RUNTIME_FAULT_KEY] = True
        return v

    for st in stmts:
        if isinstance(st, AssignStmt):
            val = evc(st.expr, cur)
            vtype = var_types.get(st.target, "BOOL" if isinstance(val, bool) else ("REAL" if isinstance(val, float) else "INT"))
            coerced = _coerce_concrete(val, vtype)
            if vtype == "INT" and st.target in ranges:
                lo, hi = ranges[st.target]
                coerced = ((int(coerced) - lo) % (hi - lo + 1)) + lo
            cur[st.target] = coerced
        elif isinstance(st, LatchStmt):
            if bool(evc(st.cond, cur)):
                cur[st.target] = st.latch_value
        elif isinstance(st, IfStmt):
            matched = False
            for cond_expr, body in st.branches:
                if bool(evc(cond_expr, cur)):
                    cur = _exec_stmts_concrete(body, cur, var_types, ranges)
                    matched = True
                    break
            if not matched and st.else_body:
                cur = _exec_stmts_concrete(st.else_body, cur, var_types, ranges)
        elif isinstance(st, TonStmt):
            in_b = bool(evc(st.in_expr, cur))
            acc_name = f"{st.name}_ACC"
            next_acc = (int(cur[acc_name]) + 1) if in_b else 0
            done = next_acc >= st.pt
            cur[acc_name] = next_acc
            cur[f"{st.name}_Q"] = done
            cur[f"{st.name}_DN"] = done
        elif isinstance(st, CtuStmt):
            cu_b = bool(evc(st.cu_expr, cur))
            rst_b = bool(evc(st.reset_expr, cur))
            cv_name = f"{st.name}_CV"
            acc_name = f"{st.name}_ACC"
            prev_cv = int(cur[cv_name])
            if rst_b:
                next_cv = 0
            elif cu_b:
                next_cv = prev_cv + 1
                if st.wrap_mod is not None and st.wrap_mod > 0:
                    next_cv = next_cv % st.wrap_mod
            else:
                next_cv = prev_cv
            done = next_cv >= st.pv
            cur[cv_name] = next_cv
            cur[acc_name] = next_cv
            cur[f"{st.name}_Q"] = done
            cur[f"{st.name}_DN"] = done
        elif isinstance(st, TofStmt):
            in_b = bool(evc(st.in_expr, cur))
            et_name = f"{st.name}_ET"
            q_name = f"{st.name}_Q"
            prev_et = int(cur[et_name])
            prev_q = bool(cur[q_name])
            if in_b:
                next_et = 0
                next_q = True
            elif prev_q:
                inc = prev_et + 1
                if inc >= st.pt:
                    next_et = st.pt
                    next_q = False
                else:
                    next_et = inc
                    next_q = True
            else:
                next_et = prev_et
                next_q = False
            cur[et_name] = next_et
            cur[f"{st.name}_ACC"] = next_et
            cur[q_name] = next_q
            cur[f"{st.name}_DN"] = next_q
        elif isinstance(st, TpStmt):
            in_b = bool(evc(st.in_expr, cur))
            et_name = f"{st.name}_ET"
            q_name = f"{st.name}_Q"
            prev_in_name = f"{st.name}_PREV_IN"
            prev_et = int(cur[et_name])
            prev_q = bool(cur[q_name])
            prev_in = bool(cur[prev_in_name])
            if prev_q:
                if prev_et < st.pt:
                    next_et = prev_et + 1
                    next_q = True
                else:
                    next_et = 0
                    next_q = False
            else:
                if in_b and not prev_in:
                    next_et = 1
                    next_q = True
                else:
                    next_et = 0
                    next_q = False
            cur[et_name] = next_et
            cur[f"{st.name}_ACC"] = next_et
            cur[q_name] = next_q
            cur[f"{st.name}_DN"] = next_q
            cur[prev_in_name] = in_b
        elif isinstance(st, RTrigStmt):
            clk_b = bool(evc(st.clk_expr, cur))
            m_name = f"{st.name}_M"
            prev_m = bool(cur[m_name])
            cur[f"{st.name}_Q"] = clk_b and (not prev_m)
            cur[m_name] = clk_b
        elif isinstance(st, FTrigStmt):
            clk_b = bool(evc(st.clk_expr, cur))
            m_name = f"{st.name}_M"
            prev_m = bool(cur[m_name])
            cur[f"{st.name}_Q"] = (not clk_b) and prev_m
            cur[m_name] = clk_b
        elif isinstance(st, SrStmt):
            s_b = bool(evc(st.s_expr, cur))
            r_b = bool(evc(st.r_expr, cur))
            prev_q = bool(cur[st.name])
            next_q = s_b or (prev_q and (not r_b))
            cur[st.name] = next_q
            cur[f"{st.name}_Q"] = next_q
        elif isinstance(st, RsStmt):
            s_b = bool(evc(st.s_expr, cur))
            r_b = bool(evc(st.r_expr, cur))
            prev_q = bool(cur[st.name])
            next_q = (not r_b) and (s_b or prev_q)
            cur[st.name] = next_q
            cur[f"{st.name}_Q"] = next_q
        elif isinstance(st, CtdStmt):
            cd_b = bool(evc(st.cd_expr, cur))
            ld_b = bool(evc(st.ld_expr, cur))
            cv_name = f"{st.name}_CV"
            prev_cv = int(cur[cv_name])
            if ld_b:
                next_cv = st.pv
            elif cd_b:
                next_cv = prev_cv - 1
            else:
                next_cv = prev_cv
            done = next_cv <= 0
            cur[cv_name] = next_cv
            cur[f"{st.name}_ACC"] = next_cv
            cur[f"{st.name}_Q"] = done
            cur[f"{st.name}_DN"] = done
        elif isinstance(st, CtudStmt):
            cu_b = bool(evc(st.cu_expr, cur))
            cd_b = bool(evc(st.cd_expr, cur))
            rst_b = bool(evc(st.reset_expr, cur))
            ld_b = bool(evc(st.ld_expr, cur))
            cv_name = f"{st.name}_CV"
            prev_cv = int(cur[cv_name])
            if rst_b:
                next_cv = 0
            elif ld_b:
                next_cv = st.pv
            elif cu_b and not cd_b:
                next_cv = prev_cv + 1
            elif cd_b and not cu_b:
                next_cv = prev_cv - 1
            else:
                next_cv = prev_cv
            qu = next_cv >= st.pv
            qd = next_cv <= 0
            cur[cv_name] = next_cv
            cur[f"{st.name}_ACC"] = next_cv
            cur[f"{st.name}_QU"] = qu
            cur[f"{st.name}_QD"] = qd
            cur[f"{st.name}_Q"] = qu
        else:
            raise TypeError(f"unsupported statement node: {type(st).__name__}")
    return cur


def replay_trace(
    program: PLCProgram,
    invariant: SafetyInvariant,
    trace: tuple[ScanStep, ...] | list[ScanStep],
) -> bool:
    """Independently replay a Z3 counterexample trace on a concrete Python PLC simulator.

    Confirms 100% witness soundness without relying on Z3:
      1. Every declared input satisfies declared min_val/max_val bounds and
         fits its declared fixed-width integer type.
      2. Every scan's concrete post-state matches ScanStep.state.
      3. The safety invariant concretely evaluates to FALSE at a scan >= min_scan
         (a division or MOD by zero executed in that scan counts as a violation).
    """
    if not trace:
        return False
    if verification_gaps(program):
        return False
    vars_map = program.variables
    var_types = {k: v.var_type for k, v in vars_map.items()}
    int_ranges = _int_ranges(vars_map)
    input_names = {k for k, v in vars_map.items() if v.is_input}
    state_names = {k for k, v in vars_map.items() if not v.is_input}

    init_state: dict[str, bool | int | float] = {
        name: _coerce_concrete(vars_map[name].initial, vars_map[name].var_type)
        for name in state_names
    }
    state: dict[str, bool | int | float] = dict(init_state)
    base_ast = parse_st_expr(invariant.expression)
    fault_ast = parse_st_expr(invariant.sustained_fault_expr) if invariant.sustained_fault_expr else None
    resp_ast = parse_st_expr(invariant.required_response_expr) if invariant.required_response_expr else None

    history_envs: list[dict[str, bool | int | float]] = []
    saw_violation = False

    for idx, step in enumerate(trace):
        if step.scan != idx:
            return False
        if not input_names.issubset(step.inputs.keys()):
            return False
        for name in input_names:
            decl = vars_map[name]
            val = step.inputs[name]
            if decl.min_val is not None and val < decl.min_val:  # type: ignore[operator]
                return False
            if decl.max_val is not None and val > decl.max_val:  # type: ignore[operator]
                return False
            if name in int_ranges:
                if isinstance(val, bool) or not isinstance(val, int):
                    return False
                if not (int_ranges[name][0] <= val <= int_ranges[name][1]):
                    return False

        env = dict(state)
        for name in input_names:
            env[name] = _coerce_concrete(step.inputs[name], vars_map[name].var_type)
        env[RUNTIME_FAULT_KEY] = False
        after = _exec_stmts_concrete(program.statements, env, var_types, int_ranges)
        faulted = bool(after.get(RUNTIME_FAULT_KEY, False))
        if faulted != bool(getattr(step, "runtime_fault", False)):
            return False
        state = {name: after[name] for name in state_names}

        for name in state_names:
            if name not in step.state:
                return False
            expected_v = step.state[name]
            actual_v = state[name]
            if vars_map[name].var_type == "REAL":
                if abs(float(actual_v) - float(expected_v)) > 1e-2:
                    return False
            else:
                if actual_v != expected_v:
                    return False

        eval_env = dict(state)
        for name in input_names:
            eval_env[name] = _coerce_concrete(step.inputs[name], vars_map[name].var_type)
        history_envs.append(eval_env)

        prev_eval_env = history_envs[idx - 1] if idx > 0 else init_state
        holds = bool(_eval_expr_concrete(base_ast, eval_env, prev_env=prev_eval_env))
        if fault_ast is not None and resp_ast is not None and invariant.sustained_scans > 1:
            if idx + 1 >= invariant.sustained_scans:
                win = history_envs[idx - invariant.sustained_scans + 1 : idx + 1]
                all_fault = all(bool(_eval_expr_concrete(fault_ast, e)) for e in win)
                resp_ok = bool(_eval_expr_concrete(resp_ast, eval_env))
                if all_fault and not resp_ok:
                    holds = False

        if faulted:
            holds = False
        if holds != step.invariant_holds:
            return False
        if idx >= invariant.min_scan and not holds:
            saw_violation = True

    return saw_violation


def _extract_sat_result(
    program: PLCProgram,
    invariant: SafetyInvariant,
    model: z3.ModelRef,
    k: int,
    effective_max_scans: int,
    inputs_by_scan: list[dict[str, Any]],
    states_by_scan: list[dict[str, Any]],
    vars_map: dict[str, VarDecl],
    ctx: z3.Context,
    smt2: str,
    t0: float,
    init_state: dict[str, Any] | None = None,
    parsed_inv: _ParsedInvariant | None = None,
) -> BMCResult:
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    full_vars = program.variables
    sliced = len(vars_map) < len(full_vars)
    p_inv = parsed_inv if parsed_inv is not None else _parse_invariant_asts(invariant)
    non_coi_inputs = {
        name: _default_input_val(decl)
        for name, decl in full_vars.items()
        if decl.is_input and name not in vars_map
    } if sliced else {}
    # If COI sliced out variables, run pure-Python concrete execution for non-COI state variables
    # so the returned trace is 100% complete for full-program witness replay.
    conc_state: dict[str, bool | int | float] | None = None
    conc_vtypes: dict[str, str] = {}
    conc_ranges: dict[str, tuple[int, int]] = {}
    if sliced:
        conc_state = {
            name: decl.initial
            for name, decl in full_vars.items()
            if not decl.is_input
        }
        conc_vtypes = {k: v.var_type for k, v in full_vars.items()}
        conc_ranges = _int_ranges(full_vars)

    trace: list[ScanStep] = []
    for t in range(k):
        in_vals = {
            name: _extract_model_value(model, sym, vars_map[name].var_type)
            for name, sym in inputs_by_scan[t].items()
        }
        if non_coi_inputs:
            in_vals.update(non_coi_inputs)
        st_vals = {
            name: _extract_model_value(model, sym, vars_map[name].var_type)
            for name, sym in states_by_scan[t].items()
            if name in vars_map
        }
        if conc_state is not None:
            c_env: dict[str, Any] = dict(conc_state)
            c_env.update(in_vals)
            c_env[RUNTIME_FAULT_KEY] = False
            after_c = _exec_stmts_concrete(program.statements, c_env, conc_vtypes, conc_ranges)
            conc_state = {name: after_c[name] for name in conc_state}
            for name, val in conc_state.items():
                if name not in st_vals:
                    st_vals[name] = val
        inv_t = _invariant_expr_at_scan(invariant, t, inputs_by_scan, states_by_scan, ctx, init_state=init_state, parsed=p_inv)
        holds = z3.is_true(model.eval(inv_t, model_completion=True))
        fault_t = states_by_scan[t].get(RUNTIME_FAULT_KEY)
        faulted = bool(fault_t is not None and z3.is_true(model.eval(fault_t, model_completion=True)))
        trace.append(ScanStep(scan=t, inputs=in_vals, state=st_vals, invariant_holds=holds, runtime_fault=faulted))
    return BMCResult(
        controller_id=program.controller_id,
        fmt=program.fmt,
        invariant_id=invariant.id,
        attack_class=invariant.attack_class,
        status="SAT",
        verdict="VULNERABLE",
        max_scans=effective_max_scans,
        violation_scan=k - 1,
        solve_time_ms=elapsed_ms,
        program_sha256=program.source_sha256,
        smt2_sha256=hashlib.sha256(smt2.encode("utf-8")).hexdigest(),
        smt2_query=smt2,
        trace=tuple(trace),
    )


def check_invariant(
    program: PLCProgram,
    invariant: SafetyInvariant,
    max_scans: int = 8,
    *,
    adaptive: bool = False,
    max_adaptive_scans: int = 24,
    k_induction: bool = False,
) -> BMCResult:
    """Run incremental Z3 Bounded Model Checking on a PLCProgram.

    Uses sound backward Cone-of-Influence (COI) slicing, flow-sensitive
    interval propagation (eliminating spurious wraparound ITE splits), and
    horizon-batched assumption checking (proving all scans in a horizon UNSAT
    in a single Z3 check while still guaranteeing exact minimum-scan
    counterexamples on SAT).

    When k_induction=True (or adaptive=True), attempts a sound k-induction step
    after proving the base horizon UNSAT; if the inductive step is UNSAT,
    certifies unbounded safety (verdict="SAFE_INDUCTIVE", status="UNSAT").

    When adaptive=True and the property is not inductive within max_scans,
    automatically deepens up to max_adaptive_scans to catch deep multi-cycle
    faults (e.g., delayed timers, slow ramps, modular counter wraparounds).
    """
    t0 = time.perf_counter()
    gaps = verification_gaps(program)
    if gaps:
        return BMCResult(
            controller_id=program.controller_id,
            fmt=program.fmt,
            invariant_id=invariant.id,
            attack_class=invariant.attack_class,
            status="UNKNOWN",
            verdict="UNKNOWN",
            max_scans=max_scans,
            violation_scan=None,
            solve_time_ms=(time.perf_counter() - t0) * 1000.0,
            program_sha256=program.source_sha256,
            smt2_sha256=hashlib.sha256(b"").hexdigest(),
            smt2_query="",
            unknown_reason="; ".join(gaps),
        )

    parsed_inv = _parse_invariant_asts(invariant)
    vars_map, active_stmts = _slice_program_coi(program, parsed_inv)
    has_div_mod = any(_stmt_rw_and_fault(st)[2] for st in active_stmts)
    has_real = any(v.var_type == "REAL" for v in vars_map.values()) or _stmts_have_float(active_stmts)
    var_types = {k: v.var_type for k, v in vars_map.items()}
    int_ranges = _int_ranges(vars_map)
    scan_iv = _init_intervals(vars_map)
    input_names = sorted(k for k, v in vars_map.items() if v.is_input)
    state_names = sorted(k for k, v in vars_map.items() if not v.is_input)

    ctx = _get_thread_ctx()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 10000)

    init_state: dict[str, Any] = {}
    for name in state_names:
        decl = vars_map[name]
        s0 = _make_z3_var(f"{name}__init", decl.var_type, ctx)
        solver.add(s0 == _z3_lit(decl.initial, ctx, decl.var_type))
        init_state[name] = s0
    prev_state: dict[str, Any] = dict(init_state)

    inputs_by_scan: list[dict[str, Any]] = []
    states_by_scan: list[dict[str, Any]] = []
    inv_by_scan: dict[int, Any] = {}

    def _unknown_result(target_scans: int, smt2: str) -> BMCResult:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return BMCResult(
            controller_id=program.controller_id,
            fmt=program.fmt,
            invariant_id=invariant.id,
            attack_class=invariant.attack_class,
            status="UNKNOWN",
            verdict="UNKNOWN",
            max_scans=target_scans,
            violation_scan=None,
            solve_time_ms=elapsed_ms,
            program_sha256=program.source_sha256,
            smt2_sha256=hashlib.sha256(smt2.encode("utf-8")).hexdigest(),
            smt2_query=smt2,
        )

    false_z3 = z3.BoolVal(False, ctx=ctx)

    def _unroll_chunk(chunk_end: int, effective_max: int) -> BMCResult | None:
        nonlocal prev_state
        start_t = len(inputs_by_scan)
        check_scans: list[int] = []
        for t in range(start_t, chunk_end):
            scan_inputs: dict[str, Any] = {}
            for name in input_names:
                decl = vars_map[name]
                sym = _make_z3_var(f"{name}__in_{t}", decl.var_type, ctx)
                if decl.min_val is not None:
                    solver.add(sym >= _z3_lit(decl.min_val, ctx, decl.var_type))
                if decl.max_val is not None:
                    solver.add(sym <= _z3_lit(decl.max_val, ctx, decl.var_type))
                if name in int_ranges:
                    solver.add(_range_constraint(sym, int_ranges[name], ctx))
                scan_inputs[name] = sym

            env = dict(prev_state)
            env.update(scan_inputs)
            if has_div_mod:
                env[RUNTIME_FAULT_KEY] = false_z3
            after_env = _exec_stmts(active_stmts, env, var_types, ctx, int_ranges, scan_iv, track_intervals=True, has_real=has_real)

            scan_state: dict[str, Any] = {}
            for name in state_names:
                after_val = after_env[name]
                if after_val is prev_state[name]:
                    scan_state[name] = after_val
                else:
                    decl = vars_map[name]
                    st_sym = _make_z3_var(f"{name}__s_{t}", decl.var_type, ctx)
                    solver.add(st_sym == after_val)
                    scan_state[name] = st_sym
            if has_div_mod:
                scan_state[RUNTIME_FAULT_KEY] = after_env[RUNTIME_FAULT_KEY]

            inputs_by_scan.append(scan_inputs)
            states_by_scan.append(scan_state)
            prev_state = scan_state

            if t >= invariant.min_scan:
                inv_by_scan[t] = _invariant_expr_at_scan(
                    invariant, t, inputs_by_scan, states_by_scan, ctx, init_state=init_state, parsed=parsed_inv
                )
                check_scans.append(t)

        if not check_scans:
            return None

        negs = [z3.Not(inv_by_scan[t]) for t in check_scans]
        disj = negs[0] if len(negs) == 1 else z3.Or(*negs)
        res = solver.check(disj)
        if res == z3.unsat:
            return None
        if res == z3.unknown:
            solver.add(disj)
            return _unknown_result(effective_max, _canonical_smt2(solver))

        # SAT: find earliest violated scan in model, then binary-search [lo, hi]
        # to certify the exact minimum violation scan in O(log k) solver calls.
        model = solver.model()
        hi_idx = len(check_scans) - 1
        for idx, t in enumerate(check_scans):
            if z3.is_false(model.eval(inv_by_scan[t], model_completion=True)):
                hi_idx = idx
                break

        lo_idx = 0
        while lo_idx < hi_idx:
            mid_idx = (lo_idx + hi_idx - 1) // 2
            sub_scans = check_scans[lo_idx : mid_idx + 1]
            e_negs = [z3.Not(inv_by_scan[t]) for t in sub_scans]
            e_disj = e_negs[0] if len(e_negs) == 1 else z3.Or(*e_negs)
            e_res = solver.check(e_disj)
            if e_res == z3.unsat:
                lo_idx = mid_idx + 1
            elif e_res == z3.unknown:
                solver.add(e_disj)
                return _unknown_result(effective_max, _canonical_smt2(solver))
            else:
                model = solver.model()
                hi_idx = mid_idx
                for idx in range(lo_idx, mid_idx + 1):
                    if z3.is_false(model.eval(inv_by_scan[check_scans[idx]], model_completion=True)):
                        hi_idx = idx
                        break

        t_hit = check_scans[hi_idx]

        solver.add(z3.Not(inv_by_scan[t_hit]))
        smt2 = _canonical_smt2(solver)
        return _extract_sat_result(
            program,
            invariant,
            model,
            t_hit + 1,
            effective_max,
            inputs_by_scan,
            states_by_scan,
            vars_map,
            ctx,
            smt2,
            t0,
            init_state=init_state,
            parsed_inv=parsed_inv,
        )

    def _unroll_and_check_until(target_scans: int) -> BMCResult | None:
        # Geometric chunking: check scan 0 immediately (catches shallow bugs in 1 scan),
        # then scans 1..3, 4..7, 8..15, 16..23, ... minimizing both over-unrolling and check() calls.
        cur = len(inputs_by_scan)
        step = 1 if cur == 0 else max(4, cur)
        while cur < target_scans:
            nxt = min(target_scans, cur + step)
            hit = _unroll_chunk(nxt, target_scans)
            if hit is not None:
                return hit
            cur = nxt
            step = 3 if cur == 1 else min(8, step * 2)
        return None

    # Phase A: Base horizon up to max_scans
    base_hit = _unroll_and_check_until(max_scans)
    if base_hit is not None:
        return base_hit

    # Phase B: Sound k-induction check (1-induction, then 2-induction if base >= 2)
    if (k_induction or adaptive) and max_scans >= 1:
        proved, ind_smt2 = _check_k_induction_up_to(
            program,
            invariant,
            max_k=min(2, max_scans),
            parsed_inv=parsed_inv,
            vars_map=vars_map,
            stmts=active_stmts,
        )
        if proved:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return BMCResult(
                controller_id=program.controller_id,
                fmt=program.fmt,
                invariant_id=invariant.id,
                attack_class=invariant.attack_class,
                status="UNSAT",
                verdict="SAFE_INDUCTIVE",
                max_scans=max_scans,
                violation_scan=None,
                solve_time_ms=elapsed_ms,
                program_sha256=program.source_sha256,
                smt2_sha256=hashlib.sha256(ind_smt2.encode("utf-8")).hexdigest(),
                smt2_query=ind_smt2,
            )

    # Phase C: Adaptive bound deepening for non-inductive deep-cycle systems
    final_horizon = max_scans
    if adaptive and max_adaptive_scans > max_scans:
        final_horizon = max_adaptive_scans
        deep_hit = _unroll_and_check_until(final_horizon)
        if deep_hit is not None:
            return deep_hit

    # All scans in invariant.min_scan..final_horizon-1 have already been proven UNSAT.
    # Emit deterministic full-horizon UNSAT SMT-LIB2 witness without a redundant re-solve.
    violations = [z3.Not(inv_by_scan[t]) for t in range(invariant.min_scan, final_horizon)]
    if violations:
        solver.add(violations[0] if len(violations) == 1 else z3.Or(*violations))
    smt2 = _canonical_smt2(solver)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return BMCResult(
        controller_id=program.controller_id,
        fmt=program.fmt,
        invariant_id=invariant.id,
        attack_class=invariant.attack_class,
        status="UNSAT",
        verdict="SAFE_BOUNDED",
        max_scans=final_horizon,
        violation_scan=None,
        solve_time_ms=elapsed_ms,
        program_sha256=program.source_sha256,
        smt2_sha256=hashlib.sha256(smt2.encode("utf-8")).hexdigest(),
        smt2_query=smt2,
    )


def verify_candidate_trace(
    program: PLCProgram,
    invariant: SafetyInvariant,
    candidate_inputs: list[dict[str, Any]],
    max_scans: int = 12,
) -> bool:
    """Deterministically verify via Z3 whether a proposed input trace violates invariant.

    Used by the RLVR reward oracle to grade model-synthesized counterexamples:
    every input key declared in the program must be pinned by the candidate trace
    (so a model cannot leave inputs unconstrained and cheat).
    """
    if not candidate_inputs or len(candidate_inputs) > max_scans:
        return False
    input_names = {k for k, v in program.variables.items() if v.is_input}
    for step in candidate_inputs:
        if not isinstance(step, dict):
            return False
        if not input_names.issubset(step.keys()):
            return False
        for name in input_names:
            val = step[name]
            vt = program.variables[name].var_type
            if vt == "BOOL" and not isinstance(val, bool):
                return False
            if vt == "INT" and (isinstance(val, bool) or not isinstance(val, int)):
                return False
            rng = program.variables[name].int_range()
            if rng is not None and not (rng[0] <= val <= rng[1]):
                return False
            if vt == "REAL" and (isinstance(val, bool) or not isinstance(val, (int, float))):
                return False

    if verification_gaps(program):
        return False
    k = len(candidate_inputs)
    ctx, solver, inputs_by_scan, states_by_scan, _ = _build_unrolled_system(
        program, k, pinned_inputs=candidate_inputs
    )
    violations = [
        z3.Not(_invariant_expr_at_scan(invariant, t, inputs_by_scan, states_by_scan, ctx))
        for t in range(invariant.min_scan, k)
    ]
    if not violations:
        return False
    solver.add(z3.Or(*violations))
    return solver.check() == z3.sat
