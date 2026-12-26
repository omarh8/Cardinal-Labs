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
from dataclasses import dataclass, field
from typing import Any, Literal

import z3

from .invariants import SafetyInvariant
from .ir import (
    AssignStmt,
    BinExpr,
    CtuStmt,
    Expr,
    IfStmt,
    LatchStmt,
    LitExpr,
    PLCProgram,
    Stmt,
    TonStmt,
    UnaryExpr,
    VarDecl,
    VarExpr,
    parse_st_expr,
)

BMCStatus = Literal["SAT", "UNSAT", "UNKNOWN"]
BMCVerdict = Literal["VULNERABLE", "SAFE_BOUNDED", "UNKNOWN"]


@dataclass(frozen=True)
class ScanStep:
    scan: int
    inputs: dict[str, bool | int | float]
    state: dict[str, bool | int | float]
    invariant_holds: bool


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

    def format_trace(self) -> str:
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
            "trace": [
                {
                    "scan": s.scan,
                    "inputs": dict(s.inputs),
                    "state": dict(s.state),
                    "invariant_holds": s.invariant_holds,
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


def _eval_expr(e: Expr, env: dict[str, Any], ctx: z3.Context) -> Any:
    if isinstance(e, LitExpr):
        return _z3_lit(e.value, ctx)
    if isinstance(e, VarExpr):
        if e.name not in env:
            raise KeyError(f"undeclared variable in expression: {e.name!r}")
        return env[e.name]
    if isinstance(e, UnaryExpr):
        sub = _eval_expr(e.operand, env, ctx)
        if e.op == "NOT":
            return z3.Not(_coerce_to_type(sub, "BOOL", ctx))
        return -sub
    if isinstance(e, BinExpr):
        lv = _eval_expr(e.left, env, ctx)
        rv = _eval_expr(e.right, env, ctx)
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
        if op == "/":
            return lv / rv
        if op == "MOD":
            return lv % rv
        raise ValueError(f"unsupported binary operator: {op!r}")
    raise TypeError(f"unsupported expression node: {type(e).__name__}")


def _exec_stmts(
    stmts: tuple[Stmt, ...],
    env: dict[str, Any],
    var_types: dict[str, str],
    ctx: z3.Context,
) -> dict[str, Any]:
    """Symbolically execute statements in PLC scan order using functional env updates."""
    cur = dict(env)
    for st in stmts:
        if isinstance(st, AssignStmt):
            val = _eval_expr(st.expr, cur, ctx)
            vtype = var_types.get(st.target, "BOOL" if z3.is_bool(val) else ("REAL" if z3.is_real(val) else "INT"))
            cur[st.target] = _coerce_to_type(val, vtype, ctx)
        elif isinstance(st, LatchStmt):
            cond = _coerce_to_type(_eval_expr(st.cond, cur, ctx), "BOOL", ctx)
            prev = _coerce_to_type(cur[st.target], "BOOL", ctx)
            cur[st.target] = z3.If(cond, z3.BoolVal(st.latch_value, ctx=ctx), prev)
        elif isinstance(st, IfStmt):
            else_env = _exec_stmts(st.else_body, cur, var_types, ctx) if st.else_body else dict(cur)
            merged = else_env
            for cond_expr, body in reversed(st.branches):
                cond = _coerce_to_type(_eval_expr(cond_expr, cur, ctx), "BOOL", ctx)
                then_env = _exec_stmts(body, cur, var_types, ctx)
                new_merged: dict[str, Any] = {}
                for k in merged:
                    if then_env[k] is merged[k]:
                        new_merged[k] = merged[k]
                    else:
                        new_merged[k] = z3.If(cond, then_env[k], merged[k])
                merged = new_merged
            cur = merged
        elif isinstance(st, TonStmt):
            in_b = _coerce_to_type(_eval_expr(st.in_expr, cur, ctx), "BOOL", ctx)
            acc_name = f"{st.name}_ACC"
            prev_acc = cur[acc_name]
            next_acc = z3.If(in_b, prev_acc + z3.IntVal(1, ctx=ctx), z3.IntVal(0, ctx=ctx))
            done = next_acc >= z3.IntVal(st.pt, ctx=ctx)
            cur[acc_name] = next_acc
            cur[f"{st.name}_Q"] = done
            cur[f"{st.name}_DN"] = done
        elif isinstance(st, CtuStmt):
            cu_b = _coerce_to_type(_eval_expr(st.cu_expr, cur, ctx), "BOOL", ctx)
            rst_b = _coerce_to_type(_eval_expr(st.reset_expr, cur, ctx), "BOOL", ctx)
            cv_name = f"{st.name}_CV"
            acc_name = f"{st.name}_ACC"
            prev_cv = cur[cv_name]
            inc = prev_cv + z3.IntVal(1, ctx=ctx)
            if st.wrap_mod is not None and st.wrap_mod > 0:
                inc = inc % z3.IntVal(st.wrap_mod, ctx=ctx)
            next_cv = z3.If(rst_b, z3.IntVal(0, ctx=ctx), z3.If(cu_b, inc, prev_cv))
            done = next_cv >= z3.IntVal(st.pv, ctx=ctx)
            cur[cv_name] = next_cv
            cur[acc_name] = next_cv
            cur[f"{st.name}_Q"] = done
            cur[f"{st.name}_DN"] = done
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
    input_names = sorted(k for k, v in vars_map.items() if v.is_input)
    state_names = sorted(k for k, v in vars_map.items() if not v.is_input)

    prev_state: dict[str, Any] = {}
    for name in state_names:
        decl = vars_map[name]
        s0 = _make_z3_var(f"{name}__init", decl.var_type, ctx)
        solver.add(s0 == _z3_lit(decl.initial, ctx, decl.var_type))
        prev_state[name] = s0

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
            if pinned_inputs is not None and t < len(pinned_inputs) and name in pinned_inputs[t]:
                solver.add(sym == _z3_lit(pinned_inputs[t][name], ctx, decl.var_type))
            scan_inputs[name] = sym

        env = dict(prev_state)
        env.update(scan_inputs)
        after_env = _exec_stmts(program.statements, env, var_types, ctx)

        scan_state: dict[str, Any] = {}
        for name in state_names:
            decl = vars_map[name]
            st_sym = _make_z3_var(f"{name}__s_{t}", decl.var_type, ctx)
            solver.add(st_sym == after_env[name])
            scan_state[name] = st_sym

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
) -> Any:
    env_t = dict(states_by_scan[scan])
    env_t.update(inputs_by_scan[scan])
    base_ast = parse_st_expr(inv.expression)
    base_z3 = _coerce_to_type(_eval_expr(base_ast, env_t, ctx), "BOOL", ctx)

    if inv.sustained_fault_expr and inv.required_response_expr and inv.sustained_scans > 1:
        if scan + 1 < inv.sustained_scans:
            return base_z3
        fault_ast = parse_st_expr(inv.sustained_fault_expr)
        resp_ast = parse_st_expr(inv.required_response_expr)
        window_faults = []
        for j in range(scan - inv.sustained_scans + 1, scan + 1):
            ej = dict(states_by_scan[j])
            ej.update(inputs_by_scan[j])
            window_faults.append(_coerce_to_type(_eval_expr(fault_ast, ej, ctx), "BOOL", ctx))
        resp_t = _coerce_to_type(_eval_expr(resp_ast, env_t, ctx), "BOOL", ctx)
        sustained_prop = z3.Implies(z3.And(*window_faults), resp_t)
        return z3.And(base_z3, sustained_prop)

    return base_z3


def check_invariant(
    program: PLCProgram,
    invariant: SafetyInvariant,
    max_scans: int = 8,
) -> BMCResult:
    """Run incremental Z3 Bounded Model Checking on a PLCProgram up to max_scans."""
    t0 = time.perf_counter()
    last_smt2 = ""

    for k in range(max(1, invariant.min_scan + 1), max_scans + 1):
        ctx, solver, inputs_by_scan, states_by_scan, vars_map = _build_unrolled_system(program, k)
        inv_k = _invariant_expr_at_scan(invariant, k - 1, inputs_by_scan, states_by_scan, ctx)
        solver.add(z3.Not(inv_k))
        smt2 = solver.to_smt2()
        last_smt2 = smt2
        res = solver.check()

        if res == z3.sat:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            model = solver.model()
            trace: list[ScanStep] = []
            for t in range(k):
                in_vals = {
                    name: _extract_model_value(model, sym, vars_map[name].var_type)
                    for name, sym in inputs_by_scan[t].items()
                }
                st_vals = {
                    name: _extract_model_value(model, sym, vars_map[name].var_type)
                    for name, sym in states_by_scan[t].items()
                }
                inv_t = _invariant_expr_at_scan(invariant, t, inputs_by_scan, states_by_scan, ctx)
                holds = z3.is_true(model.eval(inv_t, model_completion=True))
                trace.append(ScanStep(scan=t, inputs=in_vals, state=st_vals, invariant_holds=holds))
            return BMCResult(
                controller_id=program.controller_id,
                fmt=program.fmt,
                invariant_id=invariant.id,
                attack_class=invariant.attack_class,
                status="SAT",
                verdict="VULNERABLE",
                max_scans=max_scans,
                violation_scan=k - 1,
                solve_time_ms=elapsed_ms,
                program_sha256=program.source_sha256,
                smt2_sha256=hashlib.sha256(smt2.encode("utf-8")).hexdigest(),
                smt2_query=smt2,
                trace=tuple(trace),
            )
        if res == z3.unknown:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return BMCResult(
                controller_id=program.controller_id,
                fmt=program.fmt,
                invariant_id=invariant.id,
                attack_class=invariant.attack_class,
                status="UNKNOWN",
                verdict="UNKNOWN",
                max_scans=max_scans,
                violation_scan=None,
                solve_time_ms=elapsed_ms,
                program_sha256=program.source_sha256,
                smt2_sha256=hashlib.sha256(smt2.encode("utf-8")).hexdigest(),
                smt2_query=smt2,
            )

    # Build full-horizon UNSAT SMT-LIB2 witness over all scans 0..max_scans-1
    ctx, full_solver, inputs_by_scan, states_by_scan, _ = _build_unrolled_system(program, max_scans)
    violations = [
        z3.Not(_invariant_expr_at_scan(invariant, t, inputs_by_scan, states_by_scan, ctx))
        for t in range(invariant.min_scan, max_scans)
    ]
    full_solver.add(z3.Or(*violations))
    smt2 = full_solver.to_smt2()
    final_res = full_solver.check()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if final_res != z3.unsat:
        return BMCResult(
            controller_id=program.controller_id,
            fmt=program.fmt,
            invariant_id=invariant.id,
            attack_class=invariant.attack_class,
            status="UNKNOWN",
            verdict="UNKNOWN",
            max_scans=max_scans,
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
        max_scans=max_scans,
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
            if vt == "REAL" and (isinstance(val, bool) or not isinstance(val, (int, float))):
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
