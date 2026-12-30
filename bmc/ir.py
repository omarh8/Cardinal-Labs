"""Canonical PLC Intermediate Representation and read-only XML/ST/RLL front-end.

Compiles Rockwell Studio 5000 L5X (Structured Text & RLL Ladder Logic, including
multi-routine JSR call graphs) and PLCopen XML (IEC 61131-10 Structured Text)
exports into a deterministic scan-cycle transition IR suitable for Z3 Bounded
Model Checking (BMC).

Defense-only, read-only. Reuses parsers.common.safe_parse_xml to reject
DOCTYPE/ENTITY declarations (XXE protection).
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from parsers.common import ParseError, local_name, parse_scalar, safe_parse_xml

from .ast_nodes import (
    AssignStmt,
    BinExpr,
    CallExpr,
    CtuStmt,
    Expr,
    IfStmt,
    JsrStmt,
    LatchStmt,
    LitExpr,
    PLCProgram,
    Stmt,
    TonStmt,
    UnaryExpr,
    VarDecl,
    VarExpr,
    VarType,
)
from .st_parser import STParser, parse_st_expr, parse_st_program, tokenize_st

__all__ = [
    "AssignStmt",
    "BinExpr",
    "CallExpr",
    "CtuStmt",
    "Expr",
    "IfStmt",
    "JsrStmt",
    "LatchStmt",
    "LitExpr",
    "PLCProgram",
    "STParser",
    "Stmt",
    "TonStmt",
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


def _parse_rll_atom(arg: str) -> Expr:
    s = arg.strip()
    low = s.lower()
    if low == "true":
        return LitExpr(True)
    if low == "false":
        return LitExpr(False)
    try:
        if "." in s:
            return LitExpr(float(s))
        return LitExpr(int(s))
    except ValueError:
        return VarExpr(s)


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
            m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)", s[i:])
            if not m:
                raise ParseError(f"cannot parse RLL instruction near {s[i:i+30]!r}")
            op = m.group(1).upper()
            args = [a.strip() for a in m.group(2).split(",") if a.strip()]
            elems.append((op, args))
            i += m.end()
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


_CMP_MAP = {"GRT": ">", "GEQ": ">=", "LES": "<", "LEQ": "<=", "EQU": "=", "NEQ": "<>"}


def _compile_rll_sequence(elems: list[tuple[str, Any]], incoming: Expr) -> tuple[Expr, list[Stmt]]:
    cond = incoming
    stmts: list[Stmt] = []
    for op, payload in elems:
        if op == "BRANCH":
            branch_conds: list[Expr] = []
            for branch in payload:
                bc, bs = _compile_rll_sequence(branch, cond)
                if bs:
                    stmts.extend(bs)
                else:
                    branch_conds.append(bc)
            if branch_conds:
                cond = _or_exprs(branch_conds)
        elif op == "XIC":
            cond = _and_exprs([cond, VarExpr(payload[0])])
        elif op == "XIO":
            cond = _and_exprs([cond, UnaryExpr("NOT", VarExpr(payload[0]))])
        elif op in _CMP_MAP:
            cond = _and_exprs([cond, BinExpr(_CMP_MAP[op], _parse_rll_atom(payload[0]), _parse_rll_atom(payload[1]))])
        elif op == "OTE":
            stmts.append(AssignStmt(target=payload[0], expr=cond))
        elif op == "OTL":
            stmts.append(LatchStmt(target=payload[0], cond=cond, latch_value=True))
        elif op == "OTU":
            stmts.append(LatchStmt(target=payload[0], cond=cond, latch_value=False))
        elif op == "MOV":
            stmts.append(IfStmt(branches=((cond, (AssignStmt(payload[1], _parse_rll_atom(payload[0])),)),)))
        elif op in ("ADD", "SUB", "MUL"):
            sym = {"ADD": "+", "SUB": "-", "MUL": "*"}[op]
            expr = BinExpr(sym, _parse_rll_atom(payload[0]), _parse_rll_atom(payload[1]))
            stmts.append(IfStmt(branches=((cond, (AssignStmt(payload[2], expr),)),)))
        elif op == "TON":
            name = payload[0]
            pt = int(payload[1])
            stmts.append(TonStmt(name=name, in_expr=cond, pt=pt))
        elif op == "CTU":
            name = payload[0]
            pv = int(payload[1])
            wrap = int(payload[2]) if len(payload) > 2 else None
            stmts.append(CtuStmt(name=name, cu_expr=cond, reset_expr=LitExpr(False), pv=pv, wrap_mod=wrap))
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
        else:
            raise ParseError(f"unsupported RLL instruction: {op}")
    return cond, stmts


def parse_rll_rung(rung_text: str) -> list[Stmt]:
    elems = _parse_rll_elements(rung_text)
    _, stmts = _compile_rll_sequence(elems, LitExpr(True))
    return stmts


def _map_plc_type(raw_type: str) -> VarType:
    t = raw_type.strip().upper()
    if t in ("BOOL", "BIT"):
        return "BOOL"
    if t in ("REAL", "LREAL", "FLOAT", "DOUBLE"):
        return "REAL"
    return "INT"


def _parse_bounds_from_desc(desc: str) -> tuple[int | float | None, int | float | None, bool]:
    is_input = "[INPUT]" in desc.upper()
    m = re.search(
        r"\[(?:RANGE:\s*)?(-?\d+(?:\.\d+)?)\s*\.\.\s*(-?\d+(?:\.\d+)?)\s*\]",
        desc,
        re.IGNORECASE,
    )
    if m:
        lo_s, hi_s = m.group(1), m.group(2)
        lo: int | float = float(lo_s) if "." in lo_s else int(lo_s)
        hi: int | float = float(hi_s) if "." in hi_s else int(hi_s)
        return lo, hi, is_input
    return None, None, is_input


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
        elif isinstance(s, CtuStmt):
            written.update({f"{s.name}_CV", f"{s.name}_ACC", f"{s.name}_Q", f"{s.name}_DN"})
            inferred_types[f"{s.name}_CV"] = "INT"
            inferred_types[f"{s.name}_ACC"] = "INT"
            inferred_types[f"{s.name}_Q"] = "BOOL"
            inferred_types[f"{s.name}_DN"] = "BOOL"
            walk_expr(s.cu_expr, "BOOL")
            walk_expr(s.reset_expr, "BOOL")
        elif isinstance(s, JsrStmt):
            walk_expr(s.cond, "BOOL")

    for st in stmts:
        walk_stmt(st)
    return written, read, inferred_types


def _raw_bytes(source: str | bytes | Path) -> bytes:
    if isinstance(source, Path):
        return source.read_bytes()
    if isinstance(source, str):
        return source.encode("utf-8")
    return source


def _resolve_aliases(raw_aliases: dict[str, str]) -> dict[str, str]:
    """Resolve transitive L5X AliasFor chains (A -> B -> C) with cycle detection."""
    resolved: dict[str, str] = {}
    for alias in raw_aliases:
        cur = alias
        seen: set[str] = {cur}
        while cur in raw_aliases:
            nxt = raw_aliases[cur]
            if nxt in seen:
                raise ParseError(f"circular AliasFor chain detected involving {alias!r} -> {nxt!r}")
            seen.add(nxt)
            cur = nxt
        resolved[alias] = cur
    return resolved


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
    if isinstance(s, CtuStmt):
        return CtuStmt(
            name=aliases.get(s.name, s.name),
            cu_expr=_rewrite_expr_aliases(s.cu_expr, aliases),
            reset_expr=_rewrite_expr_aliases(s.reset_expr, aliases),
            pv=s.pv,
            wrap_mod=s.wrap_mod,
        )
    if isinstance(s, JsrStmt):
        return JsrStmt(
            routine_name=s.routine_name,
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


def _parse_l5x_tags_container(
    tags_el: Any,
    variables: dict[str, VarDecl],
    raw_aliases: dict[str, str],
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
        vtype = _map_plc_type(tag_el.attrib.get("DataType", "INT"))
        desc = ""
        val: Any = False if vtype == "BOOL" else (0.0 if vtype == "REAL" else 0)
        for sub in tag_el:
            sname = local_name(sub.tag)
            if sname == "Description" and sub.text:
                desc = sub.text.strip()
            elif sname == "Data":
                for dv in sub.iter():
                    if local_name(dv.tag) == "DataValue" and "Value" in dv.attrib:
                        parsed = parse_scalar(dv.attrib["Value"])
                        if vtype == "BOOL":
                            val = bool(parsed)
                        elif vtype == "REAL":
                            val = float(parsed)
                        else:
                            val = int(parsed)
        lo, hi, desc_in = _parse_bounds_from_desc(desc)
        usage = tag_el.attrib.get("Usage", "").lower()
        is_input = desc_in or usage == "input"
        is_safety = (
            tag_el.attrib.get("Safety", "").lower() == "true"
            or "[SAFETY]" in desc.upper()
        )
        variables[name] = VarDecl(
            name=name,
            var_type=vtype,
            initial=val,
            is_input=is_input,
            is_safety=is_safety,
            min_val=lo,
            max_val=hi,
        )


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
    statements: list[Stmt] = []
    raw_logic: list[str] = []

    for child in ctrl:
        cname = local_name(child.tag)
        if cname == "Tags":
            _parse_l5x_tags_container(child, variables, raw_aliases)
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
                        _parse_l5x_tags_container(sub, variables, raw_aliases)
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
                                        r_stmts.extend(parse_rll_rung(txt))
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
        statements = [_rewrite_stmt_aliases(st, resolved_aliases) for st in statements]

    written, read, inferred = _collect_written_and_read(statements)
    for name in sorted(written | read):
        if name not in variables:
            vt = inferred.get(name, "BOOL")
            init: bool | int | float = False if vt == "BOOL" else (0.0 if vt == "REAL" else 0)
            variables[name] = VarDecl(
                name=name,
                var_type=vt,
                initial=init,
                is_input=(name not in written),
            )

    return PLCProgram(
        controller_id=controller_id,
        fmt="l5x",
        variables=variables,
        statements=tuple(statements),
        source_sha256=src_hash,
        raw_logic=tuple(raw_logic),
        aliases=resolved_aliases,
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
            val: Any = 0
            doc = ""
            for sub in el:
                sname = local_name(sub.tag)
                if sname == "type":
                    for tchild in sub:
                        vtype = _map_plc_type(local_name(tchild.tag))
                elif sname == "initialValue":
                    for iv in sub.iter():
                        if local_name(iv.tag) == "simpleValue" and "value" in iv.attrib:
                            parsed = parse_scalar(iv.attrib["value"])
                            val = parsed
                elif sname == "documentation":
                    doc = "".join(sub.itertext()).strip()
            if vtype == "BOOL":
                val = bool(val)
            elif vtype == "REAL":
                val = float(val)
            else:
                val = int(val) if not isinstance(val, bool) else int(val)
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
            )
        elif ename == "ST":
            for sub in el.iter():
                if local_name(sub.tag) == "xhtml":
                    st_src = "".join(sub.itertext()).strip()
                    if st_src:
                        raw_logic.append(st_src)
                        statements.extend(parse_st_program(st_src))

    written, read, inferred = _collect_written_and_read(statements)
    for name in sorted(written | read):
        if name not in variables:
            vt = inferred.get(name, "BOOL")
            init: bool | int | float = False if vt == "BOOL" else (0.0 if vt == "REAL" else 0)
            variables[name] = VarDecl(
                name=name,
                var_type=vt,
                initial=init,
                is_input=(name not in written),
            )

    return PLCProgram(
        controller_id=controller_id,
        fmt="plcopen",
        variables=variables,
        statements=tuple(statements),
        source_sha256=src_hash,
        raw_logic=tuple(raw_logic),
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
