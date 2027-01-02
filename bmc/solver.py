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


def _wrap_z3(expr: Any, rng: tuple[int, int], ctx: z3.Context, interval: Interval | None = None) -> Any:
    """Two's-complement / unsigned wraparound of an Int term into rng (store semantics).

    Uses a static interval of the stored expression to avoid nonlinear mod terms:
    no-op when it already fits, a single +/- span correction when it can leave the
    range by less than one span, and the general modular form otherwise.
    """
    lo, hi = rng
    span = hi - lo + 1
    if interval is not None:
        ilo, ihi = interval
        if lo <= ilo and ihi <= hi:
            return expr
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
        if z3.is_bool(expr):
            return expr
        return expr != 0
    if vtype == "REAL":
        if z3.is_real(expr):
            return expr
        if z3.is_int(expr):
            return z3.ToReal(expr)
        if z3.is_bool(expr):
            return z3.If(expr, z3.RealVal("1.0", ctx=ctx), z3.RealVal("0.0", ctx=ctx))
    if vtype == "INT":
        if z3.is_int(expr):
            return expr
        if z3.is_real(expr):
            return z3.ToInt(expr)
        if z3.is_bool(expr):
            return z3.If(expr, z3.IntVal(1, ctx=ctx), z3.IntVal(0, ctx=ctx))
    return expr


def _eval_expr(
    e: Expr,
    env: dict[str, Any],
    ctx: z3.Context,
    prev_env: dict[str, Any] | None = None,
    faults: list[Any] | None = None,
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
        lv = _eval_expr(e.left, env, ctx, prev_env, faults)
        rv = _eval_expr(e.right, env, ctx, prev_env, faults)
        op = e.op
        if op == "AND":
            return z3.And(_coerce_to_type(lv, "BOOL", ctx), _coerce_to_type(rv, "BOOL", ctx))
        if op == "OR":
            return z3.Or(_coerce_to_type(lv, "BOOL", ctx), _coerce_to_type(rv, "BOOL", ctx))
        if op == "XOR":
            return z3.Xor(_coerce_to_type(lv, "BOOL", ctx), _coerce_to_type(rv, "BOOL", ctx))
        if op in ("=", "<>"):
            if z3.is_bool(lv) or z3.is_bool(rv):
                lv = _coerce_to_type(lv, "BOOL", ctx)
                rv = _coerce_to_type(rv, "BOOL", ctx)
            else:
                lv, rv = _coerce_numeric(lv, rv)
            return (lv == rv) if op == "=" else (lv != rv)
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
            both_int = z3.is_int(lv) and z3.is_int(rv)
            if not both_int and op == "MOD":
                return lv % rv
            zero = z3.IntVal(0, ctx=ctx) if both_int else z3.RealVal("0.0", ctx=ctx)
            is_zero = rv == zero
            if faults is not None:
                faults.append(is_zero)
            if both_int:
                q = _z3_tdiv(lv, rv) if op == "/" else _z3_imod(lv, rv)
            else:
                q = lv / rv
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
) -> dict[str, Any]:
    """Symbolically execute statements in PLC scan order using functional env updates.

    Stores into declared fixed-width integers wrap (two's complement / unsigned).
    When env carries RUNTIME_FAULT_KEY, every executed division or MOD by zero
    is OR-ed into it under the path condition of the statement that executes it.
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
        v = _eval_expr(expr, target_env, ctx, faults=fl)
        _note_faults(target_env, fl)
        return v

    for st in stmts:
        if isinstance(st, AssignStmt):
            val = ev(st.expr, cur)
            vtype = var_types.get(st.target, "BOOL" if z3.is_bool(val) else ("REAL" if z3.is_real(val) else "INT"))
            coerced = _coerce_to_type(val, vtype, ctx)
            if vtype == "INT" and st.target in ranges:
                src_iv = _expr_interval(st.expr, intervals) if z3.is_int(val) else None
                coerced = _wrap_z3(coerced, ranges[st.target], ctx, src_iv)
            cur[st.target] = coerced
        elif isinstance(st, LatchStmt):
            cond = _coerce_to_type(ev(st.cond, cur), "BOOL", ctx)
            prev = _coerce_to_type(cur[st.target], "BOOL", ctx)
            cur[st.target] = z3.If(cond, z3.BoolVal(st.latch_value, ctx=ctx), prev)
        elif isinstance(st, IfStmt):
            # Branch conditions are evaluated in order; condition i only runs
            # (and can only fault) when every earlier condition was FALSE.
            conds: list[Any] = []
            cond_faults: list[Any] = []
            for cond_expr, _body in st.branches:
                fl: list[Any] = []
                c = _coerce_to_type(_eval_expr(cond_expr, cur, ctx, faults=fl), "BOOL", ctx)
                if fl:
                    f = fl[0] if len(fl) == 1 else z3.Or(*fl)
                    if conds:
                        f = z3.And(*[z3.Not(pc) for pc in conds], f)
                    cond_faults.append(f)
                conds.append(c)
            if cond_faults and RUNTIME_FAULT_KEY in cur:
                cur = dict(cur)
                _note_faults(cur, cond_faults)
            else_env = _exec_stmts(st.else_body, cur, var_types, ctx, ranges, intervals) if st.else_body else dict(cur)
            merged = else_env
            for cond, (_cond_expr, body) in reversed(list(zip(conds, st.branches))):
                then_env = _exec_stmts(body, cur, var_types, ctx, ranges, intervals)
                new_merged: dict[str, Any] = {}
                for k in merged:
                    if then_env[k] is merged[k]:
                        new_merged[k] = merged[k]
                    else:
                        new_merged[k] = z3.If(cond, then_env[k], merged[k])
                merged = new_merged
            cur = merged
        elif isinstance(st, TonStmt):
            in_b = _coerce_to_type(ev(st.in_expr, cur), "BOOL", ctx)
            acc_name = f"{st.name}_ACC"
            prev_acc = cur[acc_name]
            next_acc = z3.If(in_b, prev_acc + z3.IntVal(1, ctx=ctx), z3.IntVal(0, ctx=ctx))
            done = next_acc >= z3.IntVal(st.pt, ctx=ctx)
            cur[acc_name] = next_acc
            cur[f"{st.name}_Q"] = done
            cur[f"{st.name}_DN"] = done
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
    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 10000)

    vars_map = program.variables
    var_types = {k: v.var_type for k, v in vars_map.items()}
    int_ranges = _int_ranges(vars_map)
    value_iv = _value_intervals(vars_map)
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
        after_env = _exec_stmts(program.statements, env, var_types, ctx, int_ranges, value_iv)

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


def _invariant_expr_at_scan(
    inv: SafetyInvariant,
    scan: int,
    inputs_by_scan: list[dict[str, Any]],
    states_by_scan: list[dict[str, Any]],
    ctx: z3.Context,
    init_state: dict[str, Any] | None = None,
) -> Any:
    env_t = dict(states_by_scan[scan])
    env_t.update(inputs_by_scan[scan])
    if scan > 0:
        prev_env: dict[str, Any] | None = dict(states_by_scan[scan - 1])
        prev_env.update(inputs_by_scan[scan - 1])
    else:
        prev_env = dict(init_state) if init_state is not None else None
    base_ast = parse_st_expr(inv.expression)
    base_z3 = _coerce_to_type(_eval_expr(base_ast, env_t, ctx, prev_env=prev_env), "BOOL", ctx)

    if inv.sustained_fault_expr and inv.required_response_expr and inv.sustained_scans > 1:
        if scan + 1 < inv.sustained_scans:
            return _without_runtime_fault(base_z3, states_by_scan[scan])
        fault_ast = parse_st_expr(inv.sustained_fault_expr)
        resp_ast = parse_st_expr(inv.required_response_expr)
        window_faults = []
        for j in range(scan - inv.sustained_scans + 1, scan + 1):
            ej = dict(states_by_scan[j])
            ej.update(inputs_by_scan[j])
            window_faults.append(_coerce_to_type(_eval_expr(fault_ast, ej, ctx), "BOOL", ctx))
        resp_t = _coerce_to_type(_eval_expr(resp_ast, env_t, ctx), "BOOL", ctx)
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


def _inductive_range_lemmas(program: PLCProgram) -> list[tuple[str, str, int]]:
    """Houdini-style range lemmas for fixed-width integer state variables.

    Candidates are bounds x >= k / x <= k (k from program literals, 0 and the
    initial value) that hold in the initial state. Candidates that are not
    preserved by one scan, assuming all remaining candidates on an arbitrary
    in-range pre-state and any in-range inputs, are dropped until a fixpoint.
    The surviving set holds initially and is jointly inductive, so it holds in
    every reachable state and may be assumed on k-induction pre-states. This
    recovers proofs lost by modelling wraparound (a variable that can only
    count up to 25 never reaches the negative values that would wrap).
    """
    vars_map = program.variables
    int_ranges = _int_ranges(vars_map)
    cand_vars = sorted(n for n in int_ranges if not vars_map[n].is_input)
    if not cand_vars:
        return []
    lits: set[int] = {0}
    _collect_int_literals(program.statements, lits)
    cands: list[tuple[str, str, int]] = []
    for name in cand_vars:
        init = int(vars_map[name].initial)
        lo, hi = int_ranges[name]
        for k in sorted(lits | {init}):
            if lo < k <= init:
                cands.append((name, ">=", k))
            if init <= k < hi:
                cands.append((name, "<=", k))
    if not cands:
        return []
    cands = cands[:_MAX_RANGE_LEMMA_CANDIDATES]

    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 2000)
    var_types = {k: v.var_type for k, v in vars_map.items()}
    value_iv = _value_intervals(vars_map)
    pre: dict[str, Any] = {}
    for name, decl in vars_map.items():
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
    post = _exec_stmts(program.statements, env, var_types, ctx, int_ranges, value_iv)

    def lit(state: dict[str, Any], c: tuple[str, str, int]) -> Any:
        v = state[c[0]]
        k = z3.IntVal(c[2], ctx=ctx)
        return v >= k if c[1] == ">=" else v <= k

    active = list(cands)
    while active:
        solver.push()
        for c in active:
            solver.add(lit(pre, c))
        dropped: list[tuple[str, str, int]] = []
        for c in active:
            solver.push()
            solver.add(z3.Not(lit(post, c)))
            if solver.check() != z3.unsat:
                dropped.append(c)
            solver.pop()
        solver.pop()
        if not dropped:
            break
        active = [c for c in active if c not in dropped]
    return active


def _check_k_induction(
    program: PLCProgram,
    invariant: SafetyInvariant,
    k_depth: int = 1,
) -> tuple[bool, str]:
    """Attempt a sound k-induction step proof for unbounded safety (all scans t >= 0).

    Starts from an arbitrary unconstrained state s_0 (no initial-state assumptions),
    assumes the invariant holds for scans 0..k_depth-1, and checks whether
    NOT(invariant) at scan k_depth is UNSAT. Combined with a verified base case
    for scans 0..k_depth-1 from init, UNSAT here proves the invariant holds for
    all scan cycles t in [0, infinity).
    """
    if invariant.min_scan > 1 or invariant.sustained_scans > 1:
        return False, ""

    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 5000)

    vars_map = program.variables
    var_types = {k: v.var_type for k, v in vars_map.items()}
    int_ranges = _int_ranges(vars_map)
    value_iv = _value_intervals(vars_map)
    input_names = sorted(k for k, v in vars_map.items() if v.is_input)
    state_names = sorted(k for k, v in vars_map.items() if not v.is_input)

    # Arbitrary symbolic pre-state (unconstrained)
    arb_init_state: dict[str, Any] = {
        name: _make_z3_var(f"{name}__arb", vars_map[name].var_type, ctx)
        for name in state_names
    }
    # A fixed-width integer can only hold values of its type.
    for name, sym in arb_init_state.items():
        if name in int_ranges:
            solver.add(_range_constraint(sym, int_ranges[name], ctx))
    prev_state: dict[str, Any] = dict(arb_init_state)

    inputs_by_scan: list[dict[str, Any]] = []
    states_by_scan: list[dict[str, Any]] = []

    for t in range(k_depth + 1):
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
        env[RUNTIME_FAULT_KEY] = z3.BoolVal(False, ctx=ctx)
        after_env = _exec_stmts(program.statements, env, var_types, ctx, int_ranges, value_iv)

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

    # Reachable-state range lemmas hold on every (pre- and post-scan) state.
    for lem_name, lem_op, lem_k in _inductive_range_lemmas(program):
        k_val = z3.IntVal(lem_k, ctx=ctx)
        for st_env in [arb_init_state, *states_by_scan]:
            sym = st_env[lem_name]
            solver.add(sym >= k_val if lem_op == ">=" else sym <= k_val)

    # Inductive hypothesis: invariant holds at scans min_scan..k_depth-1
    for t in range(invariant.min_scan, k_depth):
        solver.add(_invariant_expr_at_scan(invariant, t, inputs_by_scan, states_by_scan, ctx, init_state=arb_init_state))
    # Negated inductive conclusion at scan k_depth
    solver.add(z3.Not(_invariant_expr_at_scan(invariant, k_depth, inputs_by_scan, states_by_scan, ctx, init_state=arb_init_state)))
    smt2 = solver.to_smt2()
    return (solver.check() == z3.unsat), smt2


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
) -> BMCResult:
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    trace: list[ScanStep] = []
    for t in range(k):
        in_vals = {
            name: _extract_model_value(model, sym, vars_map[name].var_type)
            for name, sym in inputs_by_scan[t].items()
        }
        st_vals = {
            name: _extract_model_value(model, sym, vars_map[name].var_type)
            for name, sym in states_by_scan[t].items()
            if name in vars_map
        }
        inv_t = _invariant_expr_at_scan(invariant, t, inputs_by_scan, states_by_scan, ctx, init_state=init_state)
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

    Uses a single incremental z3.Solver with push/pop per scan cycle (O(k)
    unrolling instead of O(k^2) rebuilds).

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
    vars_map = program.variables
    var_types = {k: v.var_type for k, v in vars_map.items()}
    int_ranges = _int_ranges(vars_map)
    value_iv = _value_intervals(vars_map)
    input_names = sorted(k for k, v in vars_map.items() if v.is_input)
    state_names = sorted(k for k, v in vars_map.items() if not v.is_input)

    ctx = z3.Context()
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

    def _unroll_and_check_until(target_scans: int) -> BMCResult | None:
        nonlocal prev_state
        start_t = len(inputs_by_scan)
        for t in range(start_t, target_scans):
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
            env[RUNTIME_FAULT_KEY] = z3.BoolVal(False, ctx=ctx)
            after_env = _exec_stmts(program.statements, env, var_types, ctx, int_ranges, value_iv)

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

            if t < invariant.min_scan:
                continue

            inv_t = _invariant_expr_at_scan(invariant, t, inputs_by_scan, states_by_scan, ctx, init_state=init_state)
            solver.push()
            solver.add(z3.Not(inv_t))
            res = solver.check()
            if res == z3.sat:
                smt2 = solver.to_smt2()
                model = solver.model()
                solver.pop()
                return _extract_sat_result(
                    program,
                    invariant,
                    model,
                    t + 1,
                    target_scans,
                    inputs_by_scan,
                    states_by_scan,
                    vars_map,
                    ctx,
                    smt2,
                    t0,
                    init_state=init_state,
                )
            if res == z3.unknown:
                smt2 = solver.to_smt2()
                solver.pop()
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
            solver.pop()
        return None

    # Phase A: Base horizon up to max_scans
    base_hit = _unroll_and_check_until(max_scans)
    if base_hit is not None:
        return base_hit

    # Phase B: Sound k-induction check (1-induction, then 2-induction if base >= 2)
    if (k_induction or adaptive) and max_scans >= 1:
        for k_ind in (1, 2):
            if k_ind > max_scans:
                break
            proved, ind_smt2 = _check_k_induction(program, invariant, k_depth=k_ind)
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

    # Build deterministic full-horizon UNSAT SMT-LIB2 witness over 0..final_horizon-1
    violations = [
        z3.Not(_invariant_expr_at_scan(invariant, t, inputs_by_scan, states_by_scan, ctx, init_state=init_state))
        for t in range(invariant.min_scan, final_horizon)
    ]
    solver.push()
    solver.add(z3.Or(*violations))
    smt2 = solver.to_smt2()
    final_res = solver.check()
    solver.pop()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if final_res != z3.unsat:
        return BMCResult(
            controller_id=program.controller_id,
            fmt=program.fmt,
            invariant_id=invariant.id,
            attack_class=invariant.attack_class,
            status="UNKNOWN",
            verdict="UNKNOWN",
            max_scans=final_horizon,
            violation_scan=None,
            solve_time_ms=elapsed_ms,
            program_sha256=program.source_sha256,
            smt2_sha256=hashlib.sha256(smt2.encode("utf-8")).hexdigest(),
            smt2_query=smt2,
        )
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
