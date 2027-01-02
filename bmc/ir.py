"""Canonical PLC Intermediate Representation and read-only XML/ST/RLL front-end.

Compiles Rockwell Studio 5000 L5X (Structured Text & RLL Ladder Logic, including
multi-routine JSR call graphs, UDT dotted member paths, and Add-On Instructions)
and PLCopen XML (IEC 61131-10 Structured Text) exports into a deterministic
scan-cycle transition IR suitable for Z3 Bounded Model Checking (BMC).

Defense-only, read-only. Reuses parsers.common.safe_parse_xml to reject
DOCTYPE/ENTITY declarations (XXE protection).
"""
from __future__ import annotations

import hashlib
import itertools
import math
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from parsers.common import ParseError, local_name, parse_based_int, parse_rockwell_ascii_int, parse_scalar, safe_parse_xml

from .ast_nodes import (
    AoiCallStmt,
    AssignStmt,
    BinExpr,
    CallExpr,
    CtdStmt,
    CtuStmt,
    CtudStmt,
    Expr,
    FTrigStmt,
    IfStmt,
    JsrStmt,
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
    VarType,
    INT_TYPE_WIDTHS,
    wrap_integer,
)
from .st_parser import STParser, parse_st_expr, parse_st_program, tokenize_st
from .coverage import l5x_aoi_issues, l5x_coverage_issues, plcopen_coverage_issues

__all__ = [
    "AoiCallStmt",
    "AssignStmt",
    "BinExpr",
    "CallExpr",
    "CtdStmt",
    "CtuStmt",
    "CtudStmt",
    "Expr",
    "FTrigStmt",
    "IfStmt",
    "JsrStmt",
    "LatchStmt",
    "LitExpr",
    "PLCProgram",
    "RsStmt",
    "RTrigStmt",
    "SrStmt",
    "STParser",
    "Stmt",
    "TofStmt",
    "TonStmt",
    "TpStmt",
    "UnaryExpr",
    "VarDecl",
    "VarExpr",
    "VarType",
    "compile_l5x",
    "compile_plc",
    "compile_plcopen",
    "parse_rll_rung",
    "parse_st_expr",
    "parse_st_program",
    "tokenize_st",
]


@dataclass(frozen=True)
class _UDTMember:
    name: str
    raw_type: str
    desc: str = ""
    default: Any = None


@dataclass(frozen=True)
class _AOIParam:
    name: str
    usage: str  # "input", "output", "inout"
    raw_type: str
    default: Any = None
    is_safety: bool = False


@dataclass(frozen=True)
class _AOIDef:
    name: str
    params: tuple[_AOIParam, ...]
    local_tags: tuple[tuple[str, VarType, Any, bool, str], ...]
    statements: tuple[Stmt, ...]
    unmodeled_locals: tuple[tuple[str, str], ...] = ()
    local_array_bases: tuple[str, ...] = ()


_BASED_PREFIX_RE = re.compile(r"^[+-]?(?:2|8|10|16)#")
_SUBSCRIPT_RE = re.compile(r"\[([^\[\]]*)\]")


def _validate_tag_ref(raw: str) -> str:
    """Validate and normalize a PLC tag reference (including constant array subscripts).

    Raises ParseError on dynamic/variable or negative array indices so the
    verifier fails closed rather than treating Arr[i] as an independent scalar.
    """
    s = raw.strip()
    if "[" not in s and "]" not in s:
        return s
    # Verify balanced brackets with no nesting
    depth = 0
    for ch in s:
        if ch == "[":
            depth += 1
            if depth > 1:
                raise ParseError(f"nested array subscript is not supported: {s!r}")
        elif ch == "]":
            depth -= 1
            if depth < 0:
                raise ParseError(f"unbalanced array subscript in tag reference: {s!r}")
    if depth != 0:
        raise ParseError(f"unbalanced array subscript in tag reference: {s!r}")

    def _norm_sub(m: re.Match[str]) -> str:
        inner = m.group(1).strip()
        if not inner:
            raise ParseError(f"empty array subscript in tag reference: {s!r}")
        parts = [p.strip() for p in inner.split(",")]
        norm_indices: list[str] = []
        for p in parts:
            bval = parse_based_int(p)
            if bval is not None:
                idx = bval
            else:
                try:
                    idx = int(p)
                except ValueError:
                    raise ParseError(
                        f"dynamic or non-constant array index is not supported: {s!r}"
                    ) from None
            if idx < 0:
                raise ParseError(f"negative array index is not supported: {s!r}")
            norm_indices.append(str(idx))
        return "[" + ",".join(norm_indices) + "]"

    return _SUBSCRIPT_RE.sub(_norm_sub, s)


def _parse_rll_atom(arg: str) -> Expr:
    s = arg.strip()
    low = s.lower()
    if low == "true":
        return LitExpr(True)
    if low == "false":
        return LitExpr(False)
    based = parse_based_int(s)
    if based is not None:
        return LitExpr(based)
    if _BASED_PREFIX_RE.match(s):
        raise ParseError(f"invalid based integer literal: {s!r}")
    try:
        if "." in s:
            return LitExpr(float(s))
        return LitExpr(int(s))
    except ValueError:
        return VarExpr(_validate_tag_ref(s))


def _split_top_level(s: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    depth_p = 0
    depth_b = 0
    cur: list[str] = []
    for ch in s:
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            depth_p -= 1
        elif ch == "[":
            depth_b += 1
        elif ch == "]":
            depth_b -= 1
        if ch == sep and depth_p == 0 and depth_b == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return parts


def _parse_rll_elements(text: str) -> list[tuple[str, Any]]:
    s = text.strip().rstrip(";").strip()
    elems: list[tuple[str, Any]] = []
    i = 0
    n = len(s)
    while i < n:
        if s[i].isspace():
            i += 1
            continue
        if s[i] == "[":
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                if s[j] == "[":
                    depth += 1
                elif s[j] == "]":
                    depth -= 1
                j += 1
            inner = s[i + 1:j - 1]
            branches = [_parse_rll_elements(b) for b in _split_top_level(inner, ",")]
            elems.append(("BRANCH", branches))
            i = j
        else:
            m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", s[i:])
            if not m:
                raise ParseError(f"cannot parse RLL instruction near {s[i:i+30]!r}")
            op = m.group(1).upper()
            j = i + m.end()
            depth = 1
            while j < n and depth > 0:
                if s[j] == "(":
                    depth += 1
                elif s[j] == ")":
                    depth -= 1
                j += 1
            if depth != 0:
                raise ParseError(f"unbalanced parentheses in RLL instruction {op}")
            inner = s[i + m.end():j - 1]
            args = [a for a in _split_top_level(inner, ",") if a]
            elems.append((op, args))
            i = j
    return elems


def _and_exprs(exprs: list[Expr]) -> Expr:
    if not exprs:
        return LitExpr(True)
    acc = exprs[0]
    for e in exprs[1:]:
        acc = BinExpr("AND", acc, e)
    return acc


def _or_exprs(exprs: list[Expr]) -> Expr:
    if not exprs:
        return LitExpr(False)
    acc = exprs[0]
    for e in exprs[1:]:
        acc = BinExpr("OR", acc, e)
    return acc


_CMP_MAP = {"GRT": ">", "GT": ">", "GEQ": ">=", "LES": "<", "LEQ": "<=", "EQU": "=", "NEQ": "<>"}


def _rll_arity(op: str, payload: list[str], n: int) -> None:
    if len(payload) != n:
        raise ParseError(f"RLL instruction {op} expects {n} operands, got {len(payload)}")


def _compile_rll_sequence(
    elems: list[tuple[str, Any]],
    incoming: Expr,
    known_aois: dict[str, _AOIDef] | None = None,
) -> tuple[Expr, list[Stmt]]:
    cond = incoming
    stmts: list[Stmt] = []
    for op, payload in elems:
        if op == "BRANCH":
            branch_conds: list[Expr] = []
            for branch in payload:
                bc, bs = _compile_rll_sequence(branch, cond, known_aois)
                if bs:
                    stmts.extend(bs)
                else:
                    branch_conds.append(bc)
            if branch_conds:
                cond = _or_exprs(branch_conds)
        elif op == "NOP":
            _rll_arity(op, payload, 0)
        elif op == "XIC":
            cond = _and_exprs([cond, VarExpr(_validate_tag_ref(payload[0]))])
        elif op == "XIO":
            cond = _and_exprs([cond, UnaryExpr("NOT", VarExpr(_validate_tag_ref(payload[0])))])
        elif op in _CMP_MAP:
            _rll_arity(op, payload, 2)
            cond = _and_exprs([cond, BinExpr(_CMP_MAP[op], _parse_rll_atom(payload[0]), _parse_rll_atom(payload[1]))])
        elif op == "LIM":
            # Logix LIM(Low, Test, High): Low <= Test <= High when Low <= High,
            # otherwise true outside the band (Test >= Low OR Test <= High).
            _rll_arity(op, payload, 3)
            lo_e, t_e, hi_e = (_parse_rll_atom(a) for a in payload)
            inside = _and_exprs([BinExpr("<=", lo_e, t_e), BinExpr("<=", t_e, hi_e)])
            outside = _or_exprs([BinExpr(">=", t_e, lo_e), BinExpr("<=", t_e, hi_e)])
            lim = _or_exprs([
                _and_exprs([BinExpr("<=", lo_e, hi_e), inside]),
                _and_exprs([BinExpr(">", lo_e, hi_e), outside]),
            ])
            cond = _and_exprs([cond, lim])
        elif op == "OTE":
            stmts.append(AssignStmt(target=_validate_tag_ref(payload[0]), expr=cond))
        elif op == "OTL":
            stmts.append(LatchStmt(target=_validate_tag_ref(payload[0]), cond=cond, latch_value=True))
        elif op == "OTU":
            stmts.append(LatchStmt(target=_validate_tag_ref(payload[0]), cond=cond, latch_value=False))
        elif op == "MOV":
            stmts.append(IfStmt(branches=((cond, (AssignStmt(_validate_tag_ref(payload[1]), _parse_rll_atom(payload[0])),)),)))
        elif op in ("ADD", "SUB", "MUL", "DIV", "MOD"):
            _rll_arity(op, payload, 3)
            sym = {"ADD": "+", "SUB": "-", "MUL": "*", "DIV": "/", "MOD": "MOD"}[op]
            expr = BinExpr(sym, _parse_rll_atom(payload[0]), _parse_rll_atom(payload[1]))
            stmts.append(IfStmt(branches=((cond, (AssignStmt(_validate_tag_ref(payload[2]), expr),)),)))
        elif op == "CPT":
            # CPT(Dest, Expression): expression uses ST operator syntax.
            _rll_arity(op, payload, 2)
            stmts.append(IfStmt(branches=((cond, (AssignStmt(_validate_tag_ref(payload[0]), parse_st_expr(payload[1])),)),)))
        elif op == "TON":
            name = payload[0]
            pt = int(payload[1])
            stmts.append(TonStmt(name=name, in_expr=cond, pt=pt))
        elif op == "TOF":
            name = payload[0]
            pt = int(payload[1])
            if pt < 1:
                raise ParseError("TOF PT must be >= 1")
            stmts.append(TofStmt(name=name, in_expr=cond, pt=pt))
        elif op == "TP":
            name = payload[0]
            pt = int(payload[1])
            if pt < 1:
                raise ParseError("TP PT must be >= 1")
            stmts.append(TpStmt(name=name, in_expr=cond, pt=pt))
        elif op == "R_TRIG":
            stmts.append(RTrigStmt(name=payload[0], clk_expr=cond))
        elif op == "F_TRIG":
            stmts.append(FTrigStmt(name=payload[0], clk_expr=cond))
        elif op == "SR":
            if len(payload) >= 3:
                stmts.append(SrStmt(name=payload[0], s_expr=_parse_rll_atom(payload[1]), r_expr=_parse_rll_atom(payload[2])))
            elif len(payload) == 2:
                stmts.append(SrStmt(name=payload[0], s_expr=cond, r_expr=_parse_rll_atom(payload[1])))
            else:
                raise ParseError("SR instruction requires (name, set, reset)")
        elif op == "RS":
            if len(payload) >= 3:
                stmts.append(RsStmt(name=payload[0], s_expr=_parse_rll_atom(payload[1]), r_expr=_parse_rll_atom(payload[2])))
            elif len(payload) == 2:
                stmts.append(RsStmt(name=payload[0], s_expr=cond, r_expr=_parse_rll_atom(payload[1])))
            else:
                raise ParseError("RS instruction requires (name, set, reset)")
        elif op == "CTU":
            name = payload[0]
            pv = int(payload[1])
            wrap = int(payload[2]) if len(payload) > 2 else None
            stmts.append(CtuStmt(name=name, cu_expr=cond, reset_expr=LitExpr(False), pv=pv, wrap_mod=wrap))
        elif op == "CTD":
            name = payload[0]
            pv = int(payload[1])
            ld_expr = _parse_rll_atom(payload[2]) if len(payload) > 2 else LitExpr(False)
            stmts.append(CtdStmt(name=name, cd_expr=cond, ld_expr=ld_expr, pv=pv))
        elif op == "CTUD":
            if len(payload) < 2:
                raise ParseError("CTUD instruction requires at least (name, pv)")
            name = payload[0]
            pv = int(payload[1])
            cd_expr = _parse_rll_atom(payload[2]) if len(payload) > 2 else LitExpr(False)
            r_expr = _parse_rll_atom(payload[3]) if len(payload) > 3 else LitExpr(False)
            ld_expr = _parse_rll_atom(payload[4]) if len(payload) > 4 else LitExpr(False)
            stmts.append(CtudStmt(name=name, cu_expr=cond, cd_expr=cd_expr, reset_expr=r_expr, ld_expr=ld_expr, pv=pv))
        elif op == "RES":
            name = payload[0]
            stmts.append(
                IfStmt(
                    branches=(
                        (
                            cond,
                            (
                                AssignStmt(f"{name}_ACC", LitExpr(0)),
                                AssignStmt(f"{name}_DN", LitExpr(False)),
                                AssignStmt(f"{name}_Q", LitExpr(False)),
                            ),
                        ),
                    )
                )
            )
        elif op == "JSR":
            if not payload:
                raise ParseError("JSR instruction requires a target routine name")
            stmts.append(JsrStmt(routine_name=payload[0], cond=cond))
        elif known_aois and op in known_aois:
            if not payload:
                raise ParseError(f"AOI call {op!r} requires an instance name")
            aoi_def = known_aois[op]
            stmts.append(
                AoiCallStmt(
                    aoi_name=aoi_def.name,
                    instance_name=payload[0],
                    args=tuple(_parse_rll_atom(a) for a in payload[1:]),
                    cond=cond,
                )
            )
        else:
            raise ParseError(f"unsupported RLL instruction: {op}")
    return cond, stmts


def parse_rll_rung(rung_text: str, known_aois: dict[str, _AOIDef] | None = None) -> list[Stmt]:
    elems = _parse_rll_elements(rung_text)
    _, stmts = _compile_rll_sequence(elems, LitExpr(True), known_aois)
    return stmts


def _map_plc_type(raw_type: str) -> VarType:
    t = raw_type.strip().upper()
    if t in ("BOOL", "BIT"):
        return "BOOL"
    if t in ("REAL", "LREAL", "FLOAT", "DOUBLE"):
        return "REAL"
    return "INT"


def _default_for_type(vtype: VarType) -> bool | int | float:
    if vtype == "BOOL":
        return False
    if vtype == "REAL":
        return 0.0
    return 0


_SCALAR_PLC_TYPES = {
    "BOOL", "BIT",
    "SINT", "INT", "DINT", "LINT",
    "USINT", "UINT", "UDINT", "ULINT",
    "REAL", "LREAL", "FLOAT", "DOUBLE",
}
_BUILTIN_FB_TYPES = {"TIMER", "COUNTER"}
_MAX_EAGER_ARRAY_ELEMS = 128


def _coerce_initial(val: Any, vtype: VarType) -> bool | int | float:
    if val is None:
        return _default_for_type(vtype)
    if isinstance(val, str):
        parsed = parse_scalar(val)
        if not isinstance(parsed, str):
            val = parsed
        elif vtype == "INT":
            ascii_val = parse_rockwell_ascii_int(val)
            if ascii_val is not None:
                val = ascii_val
    try:
        if vtype == "BOOL":
            return bool(val)
        if vtype == "REAL":
            return float(val)
        return int(val)
    except (ValueError, TypeError) as exc:
        raise ParseError(f"cannot coerce scalar initial value {val!r} to {vtype}: {exc}") from None


def _int_meta(raw_type: str | None) -> dict[str, Any]:
    """VarDecl keyword arguments for a declared fixed-width integer type."""
    if not raw_type:
        return {}
    w = INT_TYPE_WIDTHS.get(raw_type.strip().upper())
    if w is None:
        return {}
    return {"int_bits": w[0], "int_signed": w[1]}


def _wrap_initial(val: bool | int | float, raw_type: str | None) -> bool | int | float:
    meta = _int_meta(raw_type)
    if meta and isinstance(val, int) and not isinstance(val, bool):
        return wrap_integer(val, meta["int_bits"], meta["int_signed"])
    return val


def _parse_bounds_from_desc(desc: str) -> tuple[int | float | None, int | float | None, bool]:
    lo: int | float | None = None
    hi: int | float | None = None
    is_in = "[INPUT]" in desc.upper()
    m = re.search(r"\[\s*(-?\d+(?:\.\d+)?)\s*\.\.\s*(-?\d+(?:\.\d+)?)\s*\]", desc)
    if m:
        s_lo, s_hi = m.group(1), m.group(2)
        lo = float(s_lo) if "." in s_lo else int(s_lo)
        hi = float(s_hi) if "." in s_hi else int(s_hi)
    return lo, hi, is_in


def _collect_written_and_read(stmts: list[Stmt]) -> tuple[set[str], set[str], dict[str, VarType]]:
    written: set[str] = set()
    read: set[str] = set()
    inferred_types: dict[str, VarType] = {}

    def walk_expr(e: Expr, hint: VarType | None = None) -> None:
        if isinstance(e, VarExpr):
            read.add(e.name)
            if hint and e.name not in inferred_types:
                inferred_types[e.name] = hint
        elif isinstance(e, UnaryExpr):
            walk_expr(e.operand, "BOOL" if e.op == "NOT" else "INT")
        elif isinstance(e, CallExpr):
            if e.func == "SEL":
                walk_expr(e.args[0], "BOOL")
                walk_expr(e.args[1], hint)
                walk_expr(e.args[2], hint)
            elif e.func in ("ABS", "MIN", "MAX", "LIMIT"):
                for a in e.args:
                    walk_expr(a, "INT")
            else:
                for a in e.args:
                    walk_expr(a, hint)
        elif isinstance(e, BinExpr):
            if e.op in ("AND", "OR", "XOR"):
                walk_expr(e.left, "BOOL")
                walk_expr(e.right, "BOOL")
            elif e.op in ("+", "-", "*", "/", "MOD"):
                walk_expr(e.left, "INT")
                walk_expr(e.right, "INT")
            elif e.op in ("<", "<=", ">", ">="):
                if isinstance(e.left, LitExpr) and isinstance(e.left.value, float):
                    walk_expr(e.right, "REAL")
                elif isinstance(e.right, LitExpr) and isinstance(e.right.value, float):
                    walk_expr(e.left, "REAL")
                else:
                    walk_expr(e.left, "INT")
                    walk_expr(e.right, "INT")
            else:
                if isinstance(e.left, LitExpr) and isinstance(e.left.value, bool):
                    walk_expr(e.right, "BOOL")
                elif isinstance(e.right, LitExpr) and isinstance(e.right.value, bool):
                    walk_expr(e.left, "BOOL")
                elif isinstance(e.left, LitExpr) and isinstance(e.left.value, float):
                    walk_expr(e.right, "REAL")
                elif isinstance(e.right, LitExpr) and isinstance(e.right.value, float):
                    walk_expr(e.left, "REAL")
                else:
                    walk_expr(e.left)
                    walk_expr(e.right)

    def walk_stmt(s: Stmt) -> None:
        if isinstance(s, AssignStmt):
            written.add(s.target)
            walk_expr(s.expr)
            if isinstance(s.expr, LitExpr):
                if isinstance(s.expr.value, bool):
                    inferred_types.setdefault(s.target, "BOOL")
                elif isinstance(s.expr.value, float):
                    inferred_types.setdefault(s.target, "REAL")
                else:
                    inferred_types.setdefault(s.target, "INT")
            elif isinstance(s.expr, BinExpr) and s.expr.op in ("AND", "OR", "XOR", "=", "<>", "<", "<=", ">", ">="):
                inferred_types.setdefault(s.target, "BOOL")
            elif isinstance(s.expr, UnaryExpr) and s.expr.op == "NOT":
                inferred_types.setdefault(s.target, "BOOL")
            elif isinstance(s.expr, CallExpr) and s.expr.func in ("ABS", "MIN", "MAX", "LIMIT"):
                inferred_types.setdefault(s.target, "INT")
        elif isinstance(s, LatchStmt):
            written.add(s.target)
            inferred_types.setdefault(s.target, "BOOL")
            walk_expr(s.cond, "BOOL")
        elif isinstance(s, IfStmt):
            for cond, body in s.branches:
                walk_expr(cond, "BOOL")
                for b in body:
                    walk_stmt(b)
            for b in s.else_body:
                walk_stmt(b)
        elif isinstance(s, TonStmt):
            written.update({f"{s.name}_ACC", f"{s.name}_Q", f"{s.name}_DN"})
            inferred_types[f"{s.name}_ACC"] = "INT"
            inferred_types[f"{s.name}_Q"] = "BOOL"
            inferred_types[f"{s.name}_DN"] = "BOOL"
            walk_expr(s.in_expr, "BOOL")
        elif isinstance(s, TofStmt):
            written.update({f"{s.name}_ET", f"{s.name}_ACC", f"{s.name}_Q", f"{s.name}_DN"})
            inferred_types[f"{s.name}_ET"] = "INT"
            inferred_types[f"{s.name}_ACC"] = "INT"
            inferred_types[f"{s.name}_Q"] = "BOOL"
            inferred_types[f"{s.name}_DN"] = "BOOL"
            walk_expr(s.in_expr, "BOOL")
        elif isinstance(s, TpStmt):
            written.update({f"{s.name}_ET", f"{s.name}_ACC", f"{s.name}_Q", f"{s.name}_DN", f"{s.name}_PREV_IN"})
            inferred_types[f"{s.name}_ET"] = "INT"
            inferred_types[f"{s.name}_ACC"] = "INT"
            inferred_types[f"{s.name}_Q"] = "BOOL"
            inferred_types[f"{s.name}_DN"] = "BOOL"
            inferred_types[f"{s.name}_PREV_IN"] = "BOOL"
            walk_expr(s.in_expr, "BOOL")
        elif isinstance(s, (RTrigStmt, FTrigStmt)):
            written.update({f"{s.name}_Q", f"{s.name}_M"})
            inferred_types[f"{s.name}_Q"] = "BOOL"
            inferred_types[f"{s.name}_M"] = "BOOL"
            walk_expr(s.clk_expr, "BOOL")
        elif isinstance(s, (SrStmt, RsStmt)):
            written.update({s.name, f"{s.name}_Q"})
            inferred_types[s.name] = "BOOL"
            inferred_types[f"{s.name}_Q"] = "BOOL"
            walk_expr(s.s_expr, "BOOL")
            walk_expr(s.r_expr, "BOOL")
        elif isinstance(s, CtuStmt):
            written.update({f"{s.name}_CV", f"{s.name}_ACC", f"{s.name}_Q", f"{s.name}_DN"})
            inferred_types[f"{s.name}_CV"] = "INT"
            inferred_types[f"{s.name}_ACC"] = "INT"
            inferred_types[f"{s.name}_Q"] = "BOOL"
            inferred_types[f"{s.name}_DN"] = "BOOL"
            walk_expr(s.cu_expr, "BOOL")
            walk_expr(s.reset_expr, "BOOL")
        elif isinstance(s, CtdStmt):
            written.update({f"{s.name}_CV", f"{s.name}_ACC", f"{s.name}_Q", f"{s.name}_DN"})
            inferred_types[f"{s.name}_CV"] = "INT"
            inferred_types[f"{s.name}_ACC"] = "INT"
            inferred_types[f"{s.name}_Q"] = "BOOL"
            inferred_types[f"{s.name}_DN"] = "BOOL"
            walk_expr(s.cd_expr, "BOOL")
            walk_expr(s.ld_expr, "BOOL")
        elif isinstance(s, CtudStmt):
            written.update({f"{s.name}_CV", f"{s.name}_ACC", f"{s.name}_QU", f"{s.name}_QD", f"{s.name}_Q"})
            inferred_types[f"{s.name}_CV"] = "INT"
            inferred_types[f"{s.name}_ACC"] = "INT"
            inferred_types[f"{s.name}_QU"] = "BOOL"
            inferred_types[f"{s.name}_QD"] = "BOOL"
            inferred_types[f"{s.name}_Q"] = "BOOL"
            walk_expr(s.cu_expr, "BOOL")
            walk_expr(s.cd_expr, "BOOL")
            walk_expr(s.reset_expr, "BOOL")
            walk_expr(s.ld_expr, "BOOL")
        elif isinstance(s, JsrStmt):
            walk_expr(s.cond, "BOOL")
        elif isinstance(s, AoiCallStmt):
            walk_expr(s.cond, "BOOL")
            for a in s.args:
                walk_expr(a)
            for _, a in s.named_args:
                walk_expr(a)

    for st in stmts:
        walk_stmt(st)
    return written, read, inferred_types


def _raw_bytes(source: str | bytes | Path) -> bytes:
    if isinstance(source, Path):
        return source.read_bytes()
    if isinstance(source, bytes):
        return source
    return source.encode("utf-8")


def _match_alias(name: str, aliases: dict[str, str]) -> str | None:
    """Return the exact alias or the longest aliased prefix of a member/array path."""
    if name in aliases:
        return name
    for idx in range(len(name) - 1, 0, -1):
        if name[idx] in (".", "["):
            prefix = name[:idx]
            if prefix in aliases:
                return prefix
    return None


def _resolve_aliases(raw_aliases: dict[str, str]) -> dict[str, str]:
    """Transitively resolve L5X AliasFor chains, rejecting cycles with ParseError."""
    resolved: dict[str, str] = {}
    for alias in raw_aliases:
        seen: list[str] = [alias]
        cur = raw_aliases[alias]
        while (matched := _match_alias(cur, raw_aliases)) is not None:
            if matched in seen:
                chain = " -> ".join(seen + [matched])
                raise ParseError(f"circular L5X AliasFor chain detected: {chain}")
            seen.append(matched)
            cur = raw_aliases[matched] + cur[len(matched):]
        resolved[alias] = cur
    return resolved


class _StructuredAliasMap(dict[str, str]):
    """Rewrite alias members without enumerating every structure member."""

    def __init__(self, aliases: dict[str, str], local: dict[str, str] | None = None,
                 shadowed: set[str] | None = None):
        super().__init__(aliases)
        self.local = local or {}
        self.shadowed = shadowed or set()

    def __bool__(self) -> bool:
        return bool(len(self) or self.local)

    def get(self, name: str, default: Any = None) -> Any:
        matched_local = _match_alias(name, self.local)
        if matched_local is not None:
            return self.local[matched_local] + name[len(matched_local):]
        root_ident = name.split(".", 1)[0].split("[", 1)[0]
        if root_ident in self.shadowed:
            return default
        matched = _match_alias(name, self)
        if matched is not None:
            return self[matched] + name[len(matched):]
        return default


def _rewrite_expr_aliases(e: Expr, aliases: dict[str, str]) -> Expr:
    if not aliases:
        return e
    if isinstance(e, VarExpr):
        return VarExpr(aliases.get(e.name, e.name))
    if isinstance(e, UnaryExpr):
        return UnaryExpr(e.op, _rewrite_expr_aliases(e.operand, aliases))
    if isinstance(e, BinExpr):
        return BinExpr(
            e.op,
            _rewrite_expr_aliases(e.left, aliases),
            _rewrite_expr_aliases(e.right, aliases),
        )
    if isinstance(e, CallExpr):
        return CallExpr(
            e.func,
            tuple(_rewrite_expr_aliases(a, aliases) for a in e.args),
        )
    return e


def _rewrite_stmt_aliases(s: Stmt, aliases: dict[str, str]) -> Stmt:
    if not aliases:
        return s
    if isinstance(s, AssignStmt):
        return AssignStmt(
            target=aliases.get(s.target, s.target),
            expr=_rewrite_expr_aliases(s.expr, aliases),
        )
    if isinstance(s, LatchStmt):
        return LatchStmt(
            target=aliases.get(s.target, s.target),
            cond=_rewrite_expr_aliases(s.cond, aliases),
            latch_value=s.latch_value,
        )
    if isinstance(s, IfStmt):
        branches = tuple(
            (_rewrite_expr_aliases(c, aliases), tuple(_rewrite_stmt_aliases(st, aliases) for st in body))
            for c, body in s.branches
        )
        else_body = tuple(_rewrite_stmt_aliases(st, aliases) for st in s.else_body)
        return IfStmt(branches=branches, else_body=else_body)
    if isinstance(s, TonStmt):
        return TonStmt(
            name=aliases.get(s.name, s.name),
            in_expr=_rewrite_expr_aliases(s.in_expr, aliases),
            pt=s.pt,
        )
    if isinstance(s, TofStmt):
        return TofStmt(
            name=aliases.get(s.name, s.name),
            in_expr=_rewrite_expr_aliases(s.in_expr, aliases),
            pt=s.pt,
        )
    if isinstance(s, TpStmt):
        return TpStmt(
            name=aliases.get(s.name, s.name),
            in_expr=_rewrite_expr_aliases(s.in_expr, aliases),
            pt=s.pt,
        )
    if isinstance(s, RTrigStmt):
        return RTrigStmt(
            name=aliases.get(s.name, s.name),
            clk_expr=_rewrite_expr_aliases(s.clk_expr, aliases),
        )
    if isinstance(s, FTrigStmt):
        return FTrigStmt(
            name=aliases.get(s.name, s.name),
            clk_expr=_rewrite_expr_aliases(s.clk_expr, aliases),
        )
    if isinstance(s, SrStmt):
        return SrStmt(
            name=aliases.get(s.name, s.name),
            s_expr=_rewrite_expr_aliases(s.s_expr, aliases),
            r_expr=_rewrite_expr_aliases(s.r_expr, aliases),
        )
    if isinstance(s, RsStmt):
        return RsStmt(
            name=aliases.get(s.name, s.name),
            s_expr=_rewrite_expr_aliases(s.s_expr, aliases),
            r_expr=_rewrite_expr_aliases(s.r_expr, aliases),
        )
    if isinstance(s, CtuStmt):
        return CtuStmt(
            name=aliases.get(s.name, s.name),
            cu_expr=_rewrite_expr_aliases(s.cu_expr, aliases),
            reset_expr=_rewrite_expr_aliases(s.reset_expr, aliases),
            pv=s.pv,
            wrap_mod=s.wrap_mod,
        )
    if isinstance(s, CtdStmt):
        return CtdStmt(
            name=aliases.get(s.name, s.name),
            cd_expr=_rewrite_expr_aliases(s.cd_expr, aliases),
            ld_expr=_rewrite_expr_aliases(s.ld_expr, aliases),
            pv=s.pv,
        )
    if isinstance(s, CtudStmt):
        return CtudStmt(
            name=aliases.get(s.name, s.name),
            cu_expr=_rewrite_expr_aliases(s.cu_expr, aliases),
            cd_expr=_rewrite_expr_aliases(s.cd_expr, aliases),
            reset_expr=_rewrite_expr_aliases(s.reset_expr, aliases),
            ld_expr=_rewrite_expr_aliases(s.ld_expr, aliases),
            pv=s.pv,
        )
    if isinstance(s, JsrStmt):
        return JsrStmt(
            routine_name=s.routine_name,
            cond=_rewrite_expr_aliases(s.cond, aliases),
        )
    if isinstance(s, AoiCallStmt):
        return AoiCallStmt(
            aoi_name=s.aoi_name,
            instance_name=aliases.get(s.instance_name, s.instance_name),
            args=tuple(_rewrite_expr_aliases(a, aliases) for a in s.args),
            named_args=tuple((k, _rewrite_expr_aliases(v, aliases)) for k, v in s.named_args),
            cond=_rewrite_expr_aliases(s.cond, aliases),
        )
    return s


def _stmts_contain_jsr(stmts: list[Stmt] | tuple[Stmt, ...]) -> bool:
    for s in stmts:
        if isinstance(s, JsrStmt):
            return True
        if isinstance(s, IfStmt):
            for _, body in s.branches:
                if _stmts_contain_jsr(body):
                    return True
            if _stmts_contain_jsr(s.else_body):
                return True
    return False


def _stmts_contain_aoi(stmts: list[Stmt] | tuple[Stmt, ...]) -> bool:
    for s in stmts:
        if isinstance(s, AoiCallStmt):
            return True
        if isinstance(s, IfStmt):
            for _, body in s.branches:
                if _stmts_contain_aoi(body):
                    return True
            if _stmts_contain_aoi(s.else_body):
                return True
    return False


def _inline_jsr_stmts(
    stmts: list[Stmt] | tuple[Stmt, ...],
    routines: dict[str, list[Stmt]],
    call_stack: list[str],
) -> list[Stmt]:
    """Recursively inline JSR(SubRoutine) statements with deterministic cycle detection."""
    out: list[Stmt] = []
    for s in stmts:
        if isinstance(s, JsrStmt):
            target = s.routine_name
            if target in call_stack:
                chain = " -> ".join(call_stack + [target])
                raise ParseError(f"circular JSR call graph detected: {chain}")
            if target not in routines:
                raise ParseError(f"unresolved JSR target routine: {target!r}")
            inlined = tuple(_inline_jsr_stmts(routines[target], routines, call_stack + [target]))
            if isinstance(s.cond, LitExpr) and s.cond.value is True:
                out.extend(inlined)
            else:
                out.append(IfStmt(branches=((s.cond, inlined),)))
        elif isinstance(s, IfStmt):
            new_branches = tuple(
                (cond, tuple(_inline_jsr_stmts(body, routines, call_stack)))
                for cond, body in s.branches
            )
            new_else = tuple(_inline_jsr_stmts(s.else_body, routines, call_stack))
            out.append(IfStmt(branches=new_branches, else_body=new_else))
        else:
            out.append(s)
    return out


def _extract_st_content(routine_el: Any) -> str:
    """Extract ST source from an L5X <Routine Type='ST'>, respecting <Line Number='...'> ordering."""
    numbered: list[tuple[int, int, str]] = []
    idx = 0
    for el in routine_el.iter():
        if local_name(el.tag) == "Line" and el.text is not None:
            num_attr = el.attrib.get("Number")
            try:
                num = int(num_attr) if num_attr is not None else idx
            except ValueError:
                num = idx
            numbered.append((num, idx, el.text))
            idx += 1
    if numbered:
        numbered.sort(key=lambda item: (item[0], item[1]))
        return "\n".join(text for _, _, text in numbered).strip()
    for el in routine_el.iter():
        if local_name(el.tag) == "STContent":
            raw_txt = "".join(el.itertext()).strip()
            if raw_txt:
                return raw_txt
    return ""


def _parse_l5x_datatypes(dt_container: Any) -> dict[str, list[_UDTMember]]:
    """Parse L5X <DataTypes> UDT definitions."""
    udts: dict[str, list[_UDTMember]] = {}
    for dt_el in dt_container:
        if local_name(dt_el.tag) != "DataType":
            continue
        dt_name = dt_el.attrib.get("Name")
        if not dt_name:
            continue
        members: list[_UDTMember] = []
        for sub in dt_el:
            if local_name(sub.tag) != "Members":
                continue
            for m_el in sub:
                if local_name(m_el.tag) != "Member":
                    continue
                if m_el.attrib.get("Hidden", "").lower() == "true":
                    continue
                mname = m_el.attrib.get("Name")
                mtype = m_el.attrib.get("DataType", "INT")
                if not mname:
                    continue
                mdesc = ""
                for mc in m_el:
                    if local_name(mc.tag) == "Description" and mc.text:
                        mdesc = mc.text.strip()
                members.append(_UDTMember(name=mname, raw_type=mtype, desc=mdesc))
        udts[dt_name] = members
    return udts


def _parse_dimensions(dim_attr: str | None) -> tuple[int, ...]:
    if not dim_attr or not dim_attr.strip():
        return ()
    parts = [p for p in re.split(r"[,\s]+", dim_attr.strip()) if p]
    dims: list[int] = []
    for p in parts:
        try:
            d = int(p)
        except ValueError:
            raise ParseError(f"invalid L5X array Dimensions attribute: {dim_attr!r}") from None
        if d <= 0:
            raise ParseError(f"non-positive L5X array dimension in {dim_attr!r}")
        dims.append(d)
    return tuple(dims)


def _normalize_index_attr(raw_idx: str) -> str:
    s = raw_idx.strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    parts = [str(int(p.strip())) for p in s.split(",") if p.strip()]
    return "[" + ",".join(parts) + "]"


def _parse_l5k_flat_array(text: str) -> list[str] | None:
    s = text.strip()
    if not (s.startswith("[") and s.endswith("]")):
        return None
    inner = s[1:-1].strip()
    if not inner:
        return []
    # Bail out on nested structures/arrays or string literals
    if "[" in inner or "]" in inner or "'" in inner or '"' in inner:
        return None
    return [p.strip() for p in inner.split(",") if p.strip()]


def _extract_decorated_struct_values(tag_el: Any, data_tag: str = "Data") -> dict[str, Any]:
    """Extract dotted member -> scalar value from L5X Decorated <Structure> data."""
    vals: dict[str, Any] = {}

    def walk_struct(struct_el: Any, prefix: str) -> None:
        for ch in struct_el:
            cname = local_name(ch.tag)
            if cname == "DataValueMember" and "Name" in ch.attrib and "Value" in ch.attrib:
                key = f"{prefix}.{ch.attrib['Name']}" if prefix else ch.attrib["Name"]
                vals[key] = parse_scalar(ch.attrib["Value"])
            elif cname == "StructureMember" and "Name" in ch.attrib:
                sub_prefix = f"{prefix}.{ch.attrib['Name']}" if prefix else ch.attrib["Name"]
                walk_struct(ch, sub_prefix)

    for sub in tag_el:
        if local_name(sub.tag) == data_tag:
            for ch in sub:
                if local_name(ch.tag) == "Structure":
                    walk_struct(ch, "")
    return vals


def _extract_scalar_data_value(tag_el: Any, vtype: VarType, data_tag: str = "Data") -> Any:
    """Extract scalar initial value preferring Decorated <DataValue>, falling back to L5K."""
    decorated_val: Any = None
    has_decorated = False
    l5k_val: Any = None
    has_l5k = False
    for sub in tag_el:
        if local_name(sub.tag) != data_tag:
            continue
        fmt = sub.attrib.get("Format", "").strip().lower()
        for dv in sub.iter():
            if local_name(dv.tag) == "DataValue" and "Value" in dv.attrib:
                decorated_val = _coerce_initial(parse_scalar(dv.attrib["Value"]), vtype)
                has_decorated = True
        if not has_decorated and fmt in ("", "l5k") and sub.text and sub.text.strip():
            raw_txt = sub.text.strip()
            if not raw_txt.startswith("[") and not raw_txt.startswith("'"):
                l5k_val = _coerce_initial(parse_scalar(raw_txt), vtype)
                has_l5k = True
    if has_decorated:
        return decorated_val
    if has_l5k:
        return l5k_val
    return _default_for_type(vtype)


def _extract_scalar_array_values(
    tag_el: Any,
    vtype: VarType,
    dims: tuple[int, ...],
    data_tag: str = "Data",
) -> dict[str, Any]:
    """Extract index-keyed ('[0]', '[1,2]') scalar values from Decorated <Array> or L5K."""
    vals: dict[str, Any] = {}
    has_decorated = False
    for sub in tag_el:
        if local_name(sub.tag) != data_tag:
            continue
        for arr_el in sub:
            if local_name(arr_el.tag) != "Array":
                continue
            has_decorated = True
            for elem in arr_el:
                if local_name(elem.tag) == "Element" and "Index" in elem.attrib and "Value" in elem.attrib:
                    idx_key = _normalize_index_attr(elem.attrib["Index"])
                    vals[idx_key] = _coerce_initial(parse_scalar(elem.attrib["Value"]), vtype)
    if has_decorated:
        return vals
    for sub in tag_el:
        if local_name(sub.tag) != data_tag:
            continue
        if sub.attrib.get("Format", "").strip().lower() in ("", "l5k") and sub.text:
            flat = _parse_l5k_flat_array(sub.text)
            if flat is not None:
                all_indices = list(itertools.product(*(range(d) for d in dims)))
                for coords, raw_v in zip(all_indices, flat):
                    idx_key = "[" + ",".join(str(c) for c in coords) + "]"
                    vals[idx_key] = _coerce_initial(parse_scalar(raw_v), vtype)
                break
    return vals


def _expand_udt_tag(
    base_name: str,
    dt_name: str,
    udt_defs: dict[str, list[_UDTMember]],
    struct_vals: dict[str, Any],
    variables: dict[str, VarDecl],
    parent_is_input: bool,
    parent_is_safety: bool,
    seen_types: list[str],
    member_prefix: str = "",
    unmodeled_tags: dict[str, str] | None = None,
) -> None:
    if dt_name in seen_types:
        chain = " -> ".join(seen_types + [dt_name])
        raise ParseError(f"circular L5X UDT DataType definition detected: {chain}")
    for m in udt_defs[dt_name]:
        full_name = f"{base_name}.{m.name}"
        rel_path = f"{member_prefix}.{m.name}" if member_prefix else m.name
        lo, hi, desc_in = _parse_bounds_from_desc(m.desc)
        is_input = parent_is_input or desc_in
        is_safety = parent_is_safety or ("[SAFETY]" in m.desc.upper())
        if m.raw_type in udt_defs:
            _expand_udt_tag(
                full_name,
                m.raw_type,
                udt_defs,
                struct_vals,
                variables,
                is_input,
                is_safety,
                seen_types + [dt_name],
                rel_path,
                unmodeled_tags=unmodeled_tags,
            )
        elif m.raw_type.upper() not in _SCALAR_PLC_TYPES:
            if m.raw_type.upper() not in _BUILTIN_FB_TYPES and unmodeled_tags is not None:
                unmodeled_tags[full_name] = m.raw_type
        else:
            vtype = _map_plc_type(m.raw_type)
            init = _wrap_initial(_coerce_initial(struct_vals.get(rel_path, m.default), vtype), m.raw_type)
            variables[full_name] = VarDecl(
                name=full_name,
                var_type=vtype,
                initial=init,
                is_input=is_input,
                is_safety=is_safety,
                min_val=lo,
                max_val=hi,
                **_int_meta(m.raw_type),
            )


def _parse_l5x_aois(
    aoi_container: Any,
    udt_defs: dict[str, list[_UDTMember]] | None = None,
) -> dict[str, _AOIDef]:
    """Parse L5X <AddOnInstructionDefinitions> in two passes (headers first, then bodies)."""
    raw_els: list[tuple[str, Any, tuple[_AOIParam, ...], tuple[tuple[str, VarType, Any, bool, str], ...], tuple[tuple[str, str], ...], tuple[str, ...]]] = []
    stubs: dict[str, _AOIDef] = {}

    for aoi_el in aoi_container:
        if local_name(aoi_el.tag) != "AddOnInstructionDefinition":
            continue
        aoi_name = aoi_el.attrib.get("Name")
        if not aoi_name:
            continue
        params: list[_AOIParam] = []
        local_tags: list[tuple[str, VarType, Any, bool, str]] = []
        unmodeled_locals: list[tuple[str, str]] = []
        local_array_bases: list[str] = []
        for sub in aoi_el:
            sname = local_name(sub.tag)
            if sname == "Parameters":
                for p_el in sub:
                    if local_name(p_el.tag) != "Parameter":
                        continue
                    pname = p_el.attrib.get("Name")
                    if not pname:
                        continue
                    usage = p_el.attrib.get("Usage", "Input").strip().lower()
                    raw_type = p_el.attrib.get("DataType", "BOOL")
                    pdesc = ""
                    for pc in p_el:
                        if local_name(pc.tag) == "Description" and pc.text:
                            pdesc = pc.text.strip()
                    pdefault: Any = None
                    if raw_type.upper() in _SCALAR_PLC_TYPES and not p_el.attrib.get("Dimensions"):
                        vtype = _map_plc_type(raw_type)
                        pdefault = _extract_scalar_data_value(p_el, vtype, data_tag="DefaultData")
                    is_safety = "[SAFETY]" in pdesc.upper()
                    params.append(_AOIParam(name=pname, usage=usage, raw_type=raw_type, default=pdefault, is_safety=is_safety))
            elif sname == "LocalTags":
                for lt_el in sub:
                    if local_name(lt_el.tag) != "LocalTag":
                        continue
                    ltname = lt_el.attrib.get("Name")
                    if not ltname:
                        continue
                    lt_raw = lt_el.attrib.get("DataType", "INT")
                    ltdesc = ""
                    for ltc in lt_el:
                        if local_name(ltc.tag) == "Description" and ltc.text:
                            ltdesc = ltc.text.strip()
                    lt_safety = "[SAFETY]" in ltdesc.upper()
                    dims = _parse_dimensions(lt_el.attrib.get("Dimensions"))
                    if dims:
                        if lt_raw.upper() in _SCALAR_PLC_TYPES and math.prod(dims) <= _MAX_EAGER_ARRAY_ELEMS:
                            vtype = _map_plc_type(lt_raw)
                            elem_vals = _extract_scalar_array_values(lt_el, vtype, dims, data_tag="DefaultData")
                            local_array_bases.append(ltname)
                            for coords in itertools.product(*(range(d) for d in dims)):
                                idx_key = "[" + ",".join(str(c) for c in coords) + "]"
                                iv = elem_vals.get(idx_key, _default_for_type(vtype))
                                local_tags.append((f"{ltname}{idx_key}", vtype, _wrap_initial(iv, lt_raw), lt_safety, lt_raw))
                        else:
                            unmodeled_locals.append((ltname, f"{lt_raw}[{','.join(map(str, dims))}]"))
                    elif lt_raw.upper() in _SCALAR_PLC_TYPES:
                        vtype = _map_plc_type(lt_raw)
                        ltdefault = _extract_scalar_data_value(lt_el, vtype, data_tag="DefaultData")
                        local_tags.append((ltname, vtype, _wrap_initial(ltdefault, lt_raw), lt_safety, lt_raw))
                    elif udt_defs and lt_raw in udt_defs:
                        struct_vals = _extract_decorated_struct_values(lt_el, data_tag="DefaultData")
                        expanded_udt: dict[str, VarDecl] = {}
                        udt_unm: dict[str, str] = {}
                        _expand_udt_tag(
                            ltname, lt_raw, udt_defs, struct_vals,
                            expanded_udt, False, lt_safety, [],
                            unmodeled_tags=udt_unm,
                        )
                        local_array_bases.append(ltname)
                        for ename, decl in expanded_udt.items():
                            # Map back raw_type for int_meta via bit width or default
                            local_tags.append((ename, decl.var_type, decl.initial, decl.is_safety, ""))
                        for unm_k, unm_t in udt_unm.items():
                            unmodeled_locals.append((unm_k, unm_t))
                    elif lt_raw.upper() in _BUILTIN_FB_TYPES:
                        continue
                    else:
                        unmodeled_locals.append((ltname, lt_raw))

        stub = _AOIDef(
            name=aoi_name,
            params=tuple(params),
            local_tags=tuple(local_tags),
            statements=(),
            unmodeled_locals=tuple(unmodeled_locals),
            local_array_bases=tuple(local_array_bases),
        )
        stubs[aoi_name.upper()] = stub
        raw_els.append((aoi_name, aoi_el, tuple(params), tuple(local_tags), tuple(unmodeled_locals), tuple(local_array_bases)))

    aois: dict[str, _AOIDef] = {}
    for aoi_name, aoi_el, params_t, locals_t, unm_t, arr_bases_t in raw_els:
        stmts: list[Stmt] = []
        for sub in aoi_el:
            if local_name(sub.tag) != "Routines":
                continue
            chosen = None
            for r_el in sub:
                if local_name(r_el.tag) != "Routine":
                    continue
                if chosen is None or r_el.attrib.get("Name", "").lower() == "logic":
                    chosen = r_el
            if chosen is not None:
                rtype = chosen.attrib.get("Type", "RLL").upper()
                if rtype == "RLL":
                    for el in chosen.iter():
                        if local_name(el.tag) == "Text" and el.text and el.text.strip():
                            stmts.extend(parse_rll_rung(el.text.strip(), stubs))
                elif rtype == "ST":
                    st_src = _extract_st_content(chosen)
                    if st_src:
                        stmts.extend(parse_st_program(st_src))
        aois[aoi_name.upper()] = _AOIDef(
            name=aoi_name,
            params=params_t,
            local_tags=locals_t,
            statements=tuple(stmts),
            unmodeled_locals=unm_t,
            local_array_bases=arr_bases_t,
        )
    return aois


def _collect_fb_names(stmts: tuple[Stmt, ...] | list[Stmt]) -> set[str]:
    names: set[str] = set()
    for s in stmts:
        if isinstance(s, (TonStmt, TofStmt, TpStmt, RTrigStmt, FTrigStmt, SrStmt, RsStmt, CtuStmt, CtdStmt, CtudStmt)):
            names.add(s.name)
        elif isinstance(s, IfStmt):
            for _, body in s.branches:
                names.update(_collect_fb_names(body))
            names.update(_collect_fb_names(s.else_body))
    return names


def _inline_aoi_stmts(
    stmts: list[Stmt] | tuple[Stmt, ...],
    aoi_defs: dict[str, _AOIDef],
    variables: dict[str, VarDecl],
    call_stack: list[str],
    instance_prefix: str = "",
    global_aliases: dict[str, str] | None = None,
    unmodeled_tags: dict[str, str] | None = None,
) -> list[Stmt]:
    """Deterministically inline L5X AOI invocations with instance scoping & cycle detection."""
    out: list[Stmt] = []
    for s in stmts:
        if isinstance(s, AoiCallStmt):
            key = s.aoi_name.upper()
            if key not in aoi_defs:
                raise ParseError(f"unresolved AOI definition: {s.aoi_name!r}")
            aoi = aoi_defs[key]
            if aoi.name in call_stack:
                chain = " -> ".join(call_stack + [aoi.name])
                raise ParseError(f"circular/recursive AOI call detected: {chain}")

            inst_scope = f"{instance_prefix}{s.instance_name}"
            visible_params = [p for p in aoi.params if p.name not in ("EnableIn", "EnableOut")]

            # Map positional and named args to parameters
            bound_args: dict[str, Expr] = {}
            if len(s.args) > len(visible_params):
                raise ParseError(
                    f"AOI {aoi.name!r} expects at most {len(visible_params)} argument(s), got {len(s.args)}"
                )
            for p, expr in zip(visible_params, s.args):
                bound_args[p.name] = expr
            param_by_upper = {p.name.upper(): p.name for p in aoi.params}
            for k, expr in s.named_args:
                canonical = param_by_upper.get(k.upper())
                if canonical is None:
                    raise ParseError(f"unknown parameter {k!r} on AOI {aoi.name!r}")
                bound_args[canonical] = expr

            # Build rename map for parameters, local tags, and internal FB instances
            rename_map: dict[str, str] = {}
            for p in aoi.params:
                scoped = f"{inst_scope}.{p.name}"
                rename_map[p.name] = scoped
                if scoped not in variables:
                    vtype = _map_plc_type(p.raw_type)
                    variables[scoped] = VarDecl(
                        name=scoped,
                        var_type=vtype,
                        initial=_wrap_initial(_coerce_initial(p.default, vtype), p.raw_type),
                        is_input=False,
                        is_safety=p.is_safety,
                        **_int_meta(p.raw_type),
                    )
            for arr_base in aoi.local_array_bases:
                rename_map[arr_base] = f"{inst_scope}.{arr_base}"
            for unm_name, unm_dtype in aoi.unmodeled_locals:
                scoped_unm = f"{inst_scope}.{unm_name}"
                rename_map[unm_name] = scoped_unm
                if unmodeled_tags is not None:
                    unmodeled_tags[scoped_unm] = unm_dtype
            for lt_name, lt_type, lt_init, lt_safety, lt_raw in aoi.local_tags:
                scoped = f"{inst_scope}.{lt_name}"
                rename_map[lt_name] = scoped
                if scoped not in variables:
                    variables[scoped] = VarDecl(
                        name=scoped,
                        var_type=lt_type,
                        initial=lt_init,
                        is_input=False,
                        is_safety=lt_safety,
                        **_int_meta(lt_raw),
                    )
            fb_names = _collect_fb_names(aoi.statements)
            for fb in fb_names:
                scoped_fb = f"{inst_scope}.{fb}"
                rename_map[fb] = scoped_fb
                for suffix in ("_Q", "_DN", "_ACC", "_ET", "_CV", "_QU", "_QD", "_M", "_PREV_IN"):
                    rename_map[f"{fb}{suffix}"] = f"{scoped_fb}{suffix}"

            # Copy-in inputs & inout parameters
            expanded: list[Stmt] = []
            if "EnableIn" in rename_map:
                expanded.append(AssignStmt(target=rename_map["EnableIn"], expr=s.cond))
            for p in visible_params:
                if p.usage in ("input", "inout") and p.name in bound_args:
                    expanded.append(AssignStmt(target=rename_map[p.name], expr=bound_args[p.name]))

            # Rewrite body references and recursively inline nested AOIs.
            # AOI parameters, locals, and function blocks shadow global aliases.
            shadowed = {p.name for p in aoi.params}
            shadowed.update(lt[0].split("[", 1)[0] for lt in aoi.local_tags)
            shadowed.update(aoi.local_array_bases)
            shadowed.update(u[0] for u in aoi.unmodeled_locals)
            shadowed.update(fb_names)
            body_map: dict[str, str] = _StructuredAliasMap(
                global_aliases or {}, local=rename_map, shadowed=shadowed
            )
            rewritten_body = [_rewrite_stmt_aliases(st, body_map) for st in aoi.statements]
            inlined_body = _inline_aoi_stmts(
                rewritten_body,
                aoi_defs,
                variables,
                call_stack + [aoi.name],
                instance_prefix=f"{inst_scope}.",
                global_aliases=global_aliases,
                unmodeled_tags=unmodeled_tags,
            )
            expanded.extend(inlined_body)

            # Copy-out output & inout parameters
            for p in visible_params:
                if p.usage in ("output", "inout") and p.name in bound_args:
                    arg_expr = bound_args[p.name]
                    if not isinstance(arg_expr, VarExpr):
                        raise ParseError(
                            f"AOI {aoi.name!r} {p.usage} parameter {p.name!r} must be bound to a variable"
                        )
                    expanded.append(AssignStmt(target=arg_expr.name, expr=VarExpr(rename_map[p.name])))

            if isinstance(s.cond, LitExpr) and s.cond.value is True:
                out.extend(expanded)
            else:
                out.append(IfStmt(branches=((s.cond, tuple(expanded)),)))
        elif isinstance(s, IfStmt):
            new_branches = tuple(
                (cond, tuple(_inline_aoi_stmts(body, aoi_defs, variables, call_stack, instance_prefix, global_aliases, unmodeled_tags)))
                for cond, body in s.branches
            )
            new_else = tuple(_inline_aoi_stmts(s.else_body, aoi_defs, variables, call_stack, instance_prefix, global_aliases, unmodeled_tags))
            out.append(IfStmt(branches=new_branches, else_body=new_else))
        else:
            out.append(s)
    return out


def _parse_l5x_tags_container(
    tags_el: Any,
    variables: dict[str, VarDecl],
    raw_aliases: dict[str, str],
    udt_defs: dict[str, list[_UDTMember]] | None = None,
    *,
    array_dims: dict[str, tuple[int, ...]] | None = None,
    large_arrays: dict[str, tuple[str, tuple[int, ...], dict[str, Any], bool, bool, int | float | None, int | float | None]] | None = None,
    unmodeled_tags: dict[str, str] | None = None,
) -> None:
    """Parse an L5X <Tags> container (controller-scoped or program-scoped)."""
    for tag_el in tags_el:
        if local_name(tag_el.tag) != "Tag":
            continue
        name = tag_el.attrib.get("Name")
        if not name:
            continue
        alias_for = tag_el.attrib.get("AliasFor")
        if alias_for:
            raw_aliases[name] = alias_for.strip()
            continue

        raw_dtype = tag_el.attrib.get("DataType", "INT")
        desc = ""
        for sub in tag_el:
            if local_name(sub.tag) == "Description" and sub.text:
                desc = sub.text.strip()

        lo, hi, desc_in = _parse_bounds_from_desc(desc)
        usage = tag_el.attrib.get("Usage", "").lower()
        is_input = desc_in or usage == "input"
        is_safety = (
            tag_el.attrib.get("Safety", "").lower() == "true"
            or "[SAFETY]" in desc.upper()
        )

        dims = _parse_dimensions(tag_el.attrib.get("Dimensions"))
        if dims:
            if array_dims is not None:
                array_dims[name] = dims
            if raw_dtype.upper() in _SCALAR_PLC_TYPES:
                vtype = _map_plc_type(raw_dtype)
                elem_vals = _extract_scalar_array_values(tag_el, vtype, dims, data_tag="Data")
                if math.prod(dims) <= _MAX_EAGER_ARRAY_ELEMS:
                    for coords in itertools.product(*(range(d) for d in dims)):
                        idx_key = "[" + ",".join(str(c) for c in coords) + "]"
                        iv = elem_vals.get(idx_key, _default_for_type(vtype))
                        elem_name = f"{name}{idx_key}"
                        variables[elem_name] = VarDecl(
                            name=elem_name,
                            var_type=vtype,
                            initial=_wrap_initial(iv, raw_dtype),
                            is_input=is_input,
                            is_safety=is_safety,
                            min_val=lo,
                            max_val=hi,
                            **_int_meta(raw_dtype),
                        )
                elif large_arrays is not None:
                    large_arrays[name] = (raw_dtype, dims, elem_vals, is_input, is_safety, lo, hi)
                continue
            if unmodeled_tags is not None:
                unmodeled_tags[name] = f"{raw_dtype}[{','.join(map(str, dims))}]"
            continue

        if udt_defs and raw_dtype in udt_defs:
            struct_vals = _extract_decorated_struct_values(tag_el)
            _expand_udt_tag(
                name,
                raw_dtype,
                udt_defs,
                struct_vals,
                variables,
                is_input,
                is_safety,
                [],
                unmodeled_tags=unmodeled_tags,
            )
            continue

        if raw_dtype.upper() in _SCALAR_PLC_TYPES:
            vtype = _map_plc_type(raw_dtype)
            val = _extract_scalar_data_value(tag_el, vtype, data_tag="Data")
            variables[name] = VarDecl(
                name=name,
                var_type=vtype,
                initial=_wrap_initial(val, raw_dtype),
                is_input=is_input,
                is_safety=is_safety,
                min_val=lo,
                max_val=hi,
                **_int_meta(raw_dtype),
            )
            continue

        if raw_dtype.upper() in _BUILTIN_FB_TYPES:
            continue

        if unmodeled_tags is not None:
            unmodeled_tags[name] = raw_dtype


def compile_l5x(
    source: str | bytes | Path,
    *,
    resolve_aliases: bool = True,
    include_program_tags: bool = True,
    resolve_jsr: bool = True,
) -> PLCProgram:
    """Compile a Rockwell Studio 5000 L5X XML export into a PLCProgram IR."""
    raw = _raw_bytes(source)
    src_hash = hashlib.sha256(raw).hexdigest()
    root = safe_parse_xml(raw)
    if local_name(root.tag) != "RSLogix5000Content":
        raise ParseError(f"expected RSLogix5000Content root, got {local_name(root.tag)!r}")

    ctrl = next((c for c in root if local_name(c.tag) == "Controller"), None)
    if ctrl is None:
        raise ParseError("L5X export is missing <Controller>")

    controller_id = ctrl.attrib.get("Name") or root.attrib.get("TargetName") or "L5X-CONTROLLER"
    variables: dict[str, VarDecl] = {}
    raw_aliases: dict[str, str] = {}
    array_dims: dict[str, tuple[int, ...]] = {}
    large_arrays: dict[str, tuple[str, tuple[int, ...], dict[str, Any], bool, bool, int | float | None, int | float | None]] = {}
    unmodeled_tags: dict[str, str] = {}
    statements: list[Stmt] = []
    raw_logic: list[str] = []

    # First pass: collect UDT <DataTypes> first, then <AddOnInstructionDefinitions>
    udt_defs: dict[str, list[_UDTMember]] = {}
    aoi_defs: dict[str, _AOIDef] = {}
    for child in ctrl:
        if local_name(child.tag) == "DataTypes":
            udt_defs.update(_parse_l5x_datatypes(child))
    for child in ctrl:
        if local_name(child.tag) == "AddOnInstructionDefinitions":
            aoi_defs.update(_parse_l5x_aois(child, udt_defs))

    # Second pass: parse controller <Tags> and <Programs>
    for child in ctrl:
        cname = local_name(child.tag)
        if cname == "Tags":
            _parse_l5x_tags_container(
                child, variables, raw_aliases, udt_defs,
                array_dims=array_dims, large_arrays=large_arrays, unmodeled_tags=unmodeled_tags,
            )
        elif cname == "Programs":
            for prog in child:
                if local_name(prog.tag) != "Program":
                    continue
                main_routine_attr = prog.attrib.get("MainRoutineName")
                routines_map: dict[str, list[Stmt]] = {}
                routine_order: list[str] = []

                for sub in prog:
                    sname = local_name(sub.tag)
                    if sname == "Tags" and include_program_tags:
                        _parse_l5x_tags_container(
                            sub, variables, raw_aliases, udt_defs,
                            array_dims=array_dims, large_arrays=large_arrays, unmodeled_tags=unmodeled_tags,
                        )
                    elif sname == "Routines":
                        for idx_r, routine in enumerate(sub):
                            if local_name(routine.tag) != "Routine":
                                continue
                            rname = routine.attrib.get("Name") or f"__Routine_{idx_r}"
                            rtype = routine.attrib.get("Type", "RLL").upper()
                            r_stmts: list[Stmt] = []
                            if rtype == "RLL":
                                for el in routine.iter():
                                    if local_name(el.tag) == "Text" and el.text and el.text.strip():
                                        txt = el.text.strip()
                                        raw_logic.append(txt)
                                        r_stmts.extend(parse_rll_rung(txt, aoi_defs))
                            elif rtype == "ST":
                                st_src = _extract_st_content(routine)
                                if st_src:
                                    raw_logic.append(st_src)
                                    r_stmts.extend(parse_st_program(st_src))
                            routines_map[rname] = r_stmts
                            routine_order.append(rname)

                if not routine_order:
                    continue

                has_jsr = any(_stmts_contain_jsr(rs) for rs in routines_map.values())
                if resolve_jsr and (main_routine_attr is not None or has_jsr):
                    if main_routine_attr is not None:
                        if main_routine_attr not in routines_map:
                            raise ParseError(f"MainRoutineName {main_routine_attr!r} not found in <Routines>")
                        entry = main_routine_attr
                    elif "MainRoutine" in routines_map:
                        entry = "MainRoutine"
                    else:
                        entry = routine_order[0]
                    statements.extend(_inline_jsr_stmts(routines_map[entry], routines_map, [entry]))
                else:
                    for rname in routine_order:
                        statements.extend(routines_map[rname])

    resolved_aliases: dict[str, str] = {}
    if resolve_aliases and raw_aliases:
        resolved_aliases = _resolve_aliases(raw_aliases)
        rewrite_aliases = _StructuredAliasMap(resolved_aliases)
        statements = [_rewrite_stmt_aliases(st, rewrite_aliases) for st in statements]

    coverage_issues = list(l5x_coverage_issues(root))
    if _stmts_contain_aoi(statements):
        coverage_issues.extend(l5x_aoi_issues(root, statements, aoi_defs))
        statements = _inline_aoi_stmts(
            statements, aoi_defs, variables, [], global_aliases=resolved_aliases, unmodeled_tags=unmodeled_tags
        )

    written, read, inferred = _collect_written_and_read(statements)
    for name in sorted(written | read):
        # Fail closed if executable logic references an unmodeled tag type (e.g., STRING, DT, non-scalar struct)
        matched_unm = _match_alias(name, unmodeled_tags)
        if matched_unm is not None:
            coverage_issues.append(
                f"L5X tag {matched_unm!r}: unsupported DataType {unmodeled_tags[matched_unm]!r} is referenced in logic"
            )
        # Validate constant array subscripts against declared Dimensions (and lazily materialize large arrays)
        if "[" in name:
            base_arr = name.split("[", 1)[0]
            if base_arr in array_dims:
                m_sub = _SUBSCRIPT_RE.search(name)
                if m_sub:
                    coords = tuple(int(c.strip()) for c in m_sub.group(1).split(","))
                    dims = array_dims[base_arr]
                    if len(coords) != len(dims) or any(c < 0 or c >= d for c, d in zip(coords, dims)):
                        raise ParseError(
                            f"array index out of bounds for {base_arr} (dimensions {dims}): {name!r}"
                        )
                    if name not in variables and base_arr in large_arrays:
                        la_raw, _, la_vals, la_in, la_saf, la_lo, la_hi = large_arrays[base_arr]
                        la_vt = _map_plc_type(la_raw)
                        idx_key = "[" + ",".join(str(c) for c in coords) + "]"
                        iv = la_vals.get(idx_key, _default_for_type(la_vt))
                        variables[name] = VarDecl(
                            name=name,
                            var_type=la_vt,
                            initial=_wrap_initial(iv, la_raw),
                            is_input=la_in,
                            is_safety=la_saf,
                            min_val=la_lo,
                            max_val=la_hi,
                            **_int_meta(la_raw),
                        )
        if name not in variables:
            vt = inferred.get(name, "BOOL")
            variables[name] = VarDecl(
                name=name,
                var_type=vt,
                initial=_default_for_type(vt),
                is_input=(name not in written),
            )

    # Propagate safety markings only after AOI and inferred variables exist.
    if resolved_aliases:
        safety_alias_targets: set[str] = set()
        containers = []
        for child in ctrl:
            if local_name(child.tag) == "Tags":
                containers.append(child)
            elif local_name(child.tag) == "Programs" and include_program_tags:
                for prog in child:
                    if local_name(prog.tag) == "Program":
                        containers.extend(sub for sub in prog if local_name(sub.tag) == "Tags")
        for container in containers:
            for tag_el in container:
                if local_name(tag_el.tag) != "Tag":
                    continue
                alias = tag_el.attrib.get("Name")
                if not tag_el.attrib.get("AliasFor") or alias not in resolved_aliases:
                    continue
                marked = tag_el.attrib.get("Safety", "").lower() == "true"
                for sub_el in tag_el:
                    if local_name(sub_el.tag) == "Description" and sub_el.text:
                        marked = marked or "[SAFETY]" in sub_el.text.upper()
                if marked:
                    safety_alias_targets.add(resolved_aliases[alias])
        if safety_alias_targets:
            represented: set[str] = set()
            for vname in variables:
                parts = vname.split(".")
                represented.update(".".join(parts[:i]) for i in range(1, len(parts) + 1))
            for target in sorted(safety_alias_targets - represented):
                # Retain protection even when no routine references this target.
                variables[target] = VarDecl(
                    name=target, var_type="BOOL", initial=False,
                    is_input=False, is_safety=True,
                )
            for vname, decl in list(variables.items()):
                if decl.is_safety:
                    continue
                parts = vname.split(".")
                if any(
                    ".".join(parts[:i]) in safety_alias_targets
                    for i in range(1, len(parts) + 1)
                ):
                    variables[vname] = replace(decl, is_safety=True)

    return PLCProgram(
        controller_id=controller_id,
        fmt="l5x",
        variables=variables,
        statements=tuple(statements),
        source_sha256=src_hash,
        raw_logic=tuple(raw_logic),
        aliases=resolved_aliases,
        incomplete_logic=tuple(dict.fromkeys(coverage_issues)),
    )


def compile_plcopen(source: str | bytes | Path) -> PLCProgram:
    """Compile a PLCopen XML (IEC 61131-10) export into a PLCProgram IR."""
    raw = _raw_bytes(source)
    src_hash = hashlib.sha256(raw).hexdigest()
    root = safe_parse_xml(raw)
    if local_name(root.tag) != "project":
        raise ParseError(f"expected PLCopen <project> root, got {local_name(root.tag)!r}")

    controller_id = "PLCOPEN-CONTROLLER"
    for child in root:
        if local_name(child.tag) == "contentHeader":
            controller_id = child.attrib.get("name", controller_id)

    variables: dict[str, VarDecl] = {}
    statements: list[Stmt] = []
    raw_logic: list[str] = []

    for el in root.iter():
        ename = local_name(el.tag)
        if ename == "variable":
            vname = el.attrib.get("name")
            if not vname:
                continue
            vtype: VarType = "INT"
            raw_t = ""
            val: Any = 0
            doc = ""
            for sub in el:
                sname = local_name(sub.tag)
                if sname == "type":
                    for tchild in sub:
                        raw_t = local_name(tchild.tag)
                        vtype = _map_plc_type(raw_t)
                elif sname == "initialValue":
                    for iv in sub.iter():
                        if local_name(iv.tag) == "simpleValue" and "value" in iv.attrib:
                            val = parse_scalar(iv.attrib["value"])
                elif sname == "documentation":
                    doc = "".join(sub.itertext()).strip()
            val = _wrap_initial(_coerce_initial(val, vtype), raw_t)
            lo, hi, desc_in = _parse_bounds_from_desc(doc)
            is_safety = "[SAFETY]" in doc.upper()
            variables[vname] = VarDecl(
                name=vname,
                var_type=vtype,
                initial=val,
                is_input=desc_in,
                is_safety=is_safety,
                min_val=lo,
                max_val=hi,
                **_int_meta(raw_t),
            )
        elif ename == "ST":
            for sub in el.iter():
                if local_name(sub.tag) == "xhtml":
                    st_src = "".join(sub.itertext()).strip()
                    if st_src:
                        raw_logic.append(st_src)
                        statements.extend(parse_st_program(st_src))

    if _stmts_contain_aoi(statements):
        raise ParseError("unsupported ST statement call in PLCopen program")

    written, read, inferred = _collect_written_and_read(statements)
    for name in sorted(written | read):
        if name not in variables:
            vt = inferred.get(name, "BOOL")
            variables[name] = VarDecl(
                name=name,
                var_type=vt,
                initial=_default_for_type(vt),
                is_input=(name not in written),
            )

    return PLCProgram(
        controller_id=controller_id,
        fmt="plcopen",
        variables=variables,
        statements=tuple(statements),
        source_sha256=src_hash,
        raw_logic=tuple(raw_logic),
        incomplete_logic=plcopen_coverage_issues(root),
    )


def compile_plc(
    source: str | bytes | Path,
    *,
    resolve_aliases: bool = True,
    include_program_tags: bool = True,
    resolve_jsr: bool = True,
) -> PLCProgram:
    """Auto-detect L5X vs PLCopen XML and compile into PLCProgram IR."""
    raw = _raw_bytes(source)
    root = safe_parse_xml(raw)
    tag = local_name(root.tag)
    if tag == "RSLogix5000Content":
        return compile_l5x(
            raw,
            resolve_aliases=resolve_aliases,
            include_program_tags=include_program_tags,
            resolve_jsr=resolve_jsr,
        )
    if tag == "project":
        return compile_plcopen(raw)
    raise ParseError(f"unsupported PLC XML root element: {tag!r}")
