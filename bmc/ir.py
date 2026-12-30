"""Canonical PLC Intermediate Representation and read-only XML/ST/RLL front-end.

Compiles Rockwell Studio 5000 L5X (Structured Text & RLL Ladder Logic) and
PLCopen XML (IEC 61131-10 Structured Text) exports into a deterministic
scan-cycle transition IR suitable for Z3 Bounded Model Checking (BMC).

Defense-only, read-only. Reuses parsers.common.safe_parse_xml to reject
DOCTYPE/ENTITY declarations (XXE protection).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from parsers.common import ParseError, local_name, parse_scalar, safe_parse_xml

VarType = Literal["BOOL", "INT", "REAL"]


@dataclass(frozen=True)
class VarDecl:
    name: str
    var_type: VarType
    initial: bool | int | float = 0
    is_input: bool = False
    is_safety: bool = False
    min_val: int | float | None = None
    max_val: int | float | None = None


@dataclass(frozen=True)
class Expr:
    pass


@dataclass(frozen=True)
class VarExpr(Expr):
    name: str


@dataclass(frozen=True)
class LitExpr(Expr):
    value: bool | int | float


@dataclass(frozen=True)
class UnaryExpr(Expr):
    op: Literal["NOT", "NEG"]
    operand: Expr


@dataclass(frozen=True)
class BinExpr(Expr):
    op: str
    left: Expr
    right: Expr


@dataclass(frozen=True)
class Stmt:
    pass


@dataclass(frozen=True)
class AssignStmt(Stmt):
    target: str
    expr: Expr


@dataclass(frozen=True)
class IfStmt(Stmt):
    branches: tuple[tuple[Expr, tuple[Stmt, ...]], ...]
    else_body: tuple[Stmt, ...] = ()


@dataclass(frozen=True)
class TonStmt(Stmt):
    """IEC 61131-3 / Rockwell TON (On-Delay Timer) in scan-cycle ticks."""
    name: str
    in_expr: Expr
    pt: int


@dataclass(frozen=True)
class CtuStmt(Stmt):
    """IEC 61131-3 / Rockwell CTU (Count Up) with optional modular wraparound."""
    name: str
    cu_expr: Expr
    reset_expr: Expr
    pv: int
    wrap_mod: int | None = None


@dataclass(frozen=True)
class LatchStmt(Stmt):
    """Rockwell OTL (latch TRUE) or OTU (unlatch FALSE) conditional on rung."""
    target: str
    cond: Expr
    latch_value: bool


@dataclass(frozen=True)
class PLCProgram:
    controller_id: str
    fmt: Literal["l5x", "plcopen"]
    variables: dict[str, VarDecl]
    statements: tuple[Stmt, ...]
    source_sha256: str
    raw_logic: tuple[str, ...] = field(default_factory=tuple)
    aliases: dict[str, str] = field(default_factory=dict)


_ST_TOKEN_RE = re.compile(
    r"""
    (?P<WS>\s+)
    | (?P<COMMENT>\(\*.*?\*\)|//[^\n]*)
    | (?P<ASSIGN>:=)
    | (?P<NEQ><>|!=)
    | (?P<LEQ><=)
    | (?P<GEQ>>=)
    | (?P<LT><)
    | (?P<GT>>)
    | (?P<EQ>=)
    | (?P<PLUS>\+)
    | (?P<MINUS>-)
    | (?P<STAR>\*)
    | (?P<SLASH>/)
    | (?P<LPAREN>\()
    | (?P<RPAREN>\))
    | (?P<COMMA>,)
    | (?P<SEMI>;)
    | (?P<FLOAT>\d+\.\d+)
    | (?P<INT>\d+)
    | (?P<IDENT>[A-Za-z_][A-Za-z0-9_.]*)
    """,
    re.VERBOSE | re.DOTALL,
)

_KEYWORDS = {
    "IF", "THEN", "ELSIF", "ELSE", "END_IF",
    "AND", "OR", "XOR", "NOT", "MOD",
    "TRUE", "FALSE", "TON", "CTU", "SR", "RS",
}


def tokenize_st(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _ST_TOKEN_RE.match(text, pos)
        if not m:
            snippet = text[pos:pos + 24]
            raise ParseError(f"unexpected character in ST near {snippet!r}")
        pos = m.end()
        kind = m.lastgroup
        val = m.group()
        if kind in ("WS", "COMMENT"):
            continue
        if kind == "IDENT":
            up = val.upper()
            if up in _KEYWORDS:
                tokens.append((up, up))
            else:
                tokens.append(("IDENT", val))
        else:
            tokens.append((kind, val))
    tokens.append(("EOF", ""))
    return tokens


class STParser:
    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self, offset: int = 0) -> tuple[str, str]:
        idx = min(self.pos + offset, len(self.tokens) - 1)
        return self.tokens[idx]

    def consume(self, expected_kind: str | None = None) -> tuple[str, str]:
        tok = self.peek()
        if expected_kind is not None and tok[0] != expected_kind:
            raise ParseError(f"expected {expected_kind}, got {tok!r}")
        self.pos += 1
        return tok

    def parse_program(self) -> list[Stmt]:
        return self.parse_stmts(stop_kinds={"EOF"})

    def parse_stmts(self, stop_kinds: set[str]) -> list[Stmt]:
        stmts: list[Stmt] = []
        while self.peek()[0] not in stop_kinds:
            if self.peek()[0] == "SEMI":
                self.consume("SEMI")
                continue
            stmts.append(self.parse_stmt())
        return stmts

    def parse_stmt(self) -> Stmt:
        kind, val = self.peek()
        if kind == "IF":
            return self.parse_if()
        if kind == "TON":
            return self.parse_ton()
        if kind == "CTU":
            return self.parse_ctu()
        if kind in ("SR", "RS"):
            return self.parse_sr_rs(kind)
        if kind == "IDENT":
            target = self.consume("IDENT")[1]
            self.consume("ASSIGN")
            expr = self.parse_expr()
            if self.peek()[0] == "SEMI":
                self.consume("SEMI")
            return AssignStmt(target=target, expr=expr)
        raise ParseError(f"unexpected token in statement: {(kind, val)!r}")

    def parse_if(self) -> IfStmt:
        self.consume("IF")
        branches: list[tuple[Expr, tuple[Stmt, ...]]] = []
        cond = self.parse_expr()
        self.consume("THEN")
        body = tuple(self.parse_stmts({"ELSIF", "ELSE", "END_IF"}))
        branches.append((cond, body))
        while self.peek()[0] == "ELSIF":
            self.consume("ELSIF")
            ec = self.parse_expr()
            self.consume("THEN")
            eb = tuple(self.parse_stmts({"ELSIF", "ELSE", "END_IF"}))
            branches.append((ec, eb))
        else_body: tuple[Stmt, ...] = ()
        if self.peek()[0] == "ELSE":
            self.consume("ELSE")
            else_body = tuple(self.parse_stmts({"END_IF"}))
        self.consume("END_IF")
        if self.peek()[0] == "SEMI":
            self.consume("SEMI")
        return IfStmt(branches=tuple(branches), else_body=else_body)

    def _parse_fb_args(self) -> tuple[str, dict[str, Expr]]:
        self.consume("LPAREN")
        name = self.consume("IDENT")[1]
        args: dict[str, Expr] = {}
        while self.peek()[0] == "COMMA":
            self.consume("COMMA")
            k = self.consume()[1].upper()
            self.consume("ASSIGN")
            args[k] = self.parse_expr()
        self.consume("RPAREN")
        if self.peek()[0] == "SEMI":
            self.consume("SEMI")
        return name, args

    def parse_ton(self) -> TonStmt:
        self.consume("TON")
        name, args = self._parse_fb_args()
        in_expr = args.get("IN", LitExpr(False))
        pt_expr = args.get("PT", LitExpr(1))
        if not isinstance(pt_expr, LitExpr) or not isinstance(pt_expr.value, int):
            raise ParseError("TON PT must be an integer scan preset")
        return TonStmt(name=name, in_expr=in_expr, pt=int(pt_expr.value))

    def parse_ctu(self) -> CtuStmt:
        self.consume("CTU")
        name, args = self._parse_fb_args()
        cu_expr = args.get("CU", LitExpr(False))
        reset_expr = args.get("R", LitExpr(False))
        pv_expr = args.get("PV", LitExpr(1))
        if not isinstance(pv_expr, LitExpr) or not isinstance(pv_expr.value, int):
            raise ParseError("CTU PV must be an integer preset")
        wrap_mod: int | None = None
        if "WRAP" in args:
            w = args["WRAP"]
            if not isinstance(w, LitExpr) or not isinstance(w.value, int):
                raise ParseError("CTU WRAP must be an integer modulus")
            wrap_mod = int(w.value)
        return CtuStmt(name=name, cu_expr=cu_expr, reset_expr=reset_expr, pv=int(pv_expr.value), wrap_mod=wrap_mod)

    def parse_sr_rs(self, kind: str) -> Stmt:
        self.consume(kind)
        name, args = self._parse_fb_args()
        s_expr = args.get("S1", args.get("S", LitExpr(False)))
        r_expr = args.get("R1", args.get("R", LitExpr(False)))
        if kind == "SR":
            expr: Expr = BinExpr("OR", s_expr, BinExpr("AND", VarExpr(name), UnaryExpr("NOT", r_expr)))
        else:
            expr = BinExpr("AND", UnaryExpr("NOT", r_expr), BinExpr("OR", s_expr, VarExpr(name)))
        return AssignStmt(target=name, expr=expr)

    def parse_expr(self) -> Expr:
        return self.parse_or()

    def parse_or(self) -> Expr:
        node = self.parse_xor()
        while self.peek()[0] == "OR":
            self.consume("OR")
            node = BinExpr("OR", node, self.parse_xor())
        return node

    def parse_xor(self) -> Expr:
        node = self.parse_and()
        while self.peek()[0] == "XOR":
            self.consume("XOR")
            node = BinExpr("XOR", node, self.parse_and())
        return node

    def parse_and(self) -> Expr:
        node = self.parse_not()
        while self.peek()[0] == "AND":
            self.consume("AND")
            node = BinExpr("AND", node, self.parse_not())
        return node

    def parse_not(self) -> Expr:
        if self.peek()[0] == "NOT":
            self.consume("NOT")
            return UnaryExpr("NOT", self.parse_not())
        return self.parse_cmp()

    def parse_cmp(self) -> Expr:
        node = self.parse_add()
        if self.peek()[0] in ("EQ", "NEQ", "LT", "LEQ", "GT", "GEQ"):
            op_kind, op_val = self.consume()
            norm = "<>" if op_kind == "NEQ" else op_val
            return BinExpr(norm, node, self.parse_add())
        return node

    def parse_add(self) -> Expr:
        node = self.parse_mul()
        while self.peek()[0] in ("PLUS", "MINUS"):
            _, op = self.consume()
            node = BinExpr(op, node, self.parse_mul())
        return node

    def parse_mul(self) -> Expr:
        node = self.parse_unary()
        while self.peek()[0] in ("STAR", "SLASH", "MOD"):
            _, op = self.consume()
            node = BinExpr(op, node, self.parse_unary())
        return node

    def parse_unary(self) -> Expr:
        if self.peek()[0] == "MINUS":
            self.consume("MINUS")
            return UnaryExpr("NEG", self.parse_unary())
        return self.parse_atom()

    def parse_atom(self) -> Expr:
        kind, val = self.peek()
        if kind == "LPAREN":
            self.consume("LPAREN")
            node = self.parse_expr()
            self.consume("RPAREN")
            return node
        if kind == "TRUE":
            self.consume("TRUE")
            return LitExpr(True)
        if kind == "FALSE":
            self.consume("FALSE")
            return LitExpr(False)
        if kind == "INT":
            self.consume("INT")
            return LitExpr(int(val))
        if kind == "FLOAT":
            self.consume("FLOAT")
            return LitExpr(float(val))
        if kind == "IDENT":
            self.consume("IDENT")
            return VarExpr(val)
        raise ParseError(f"unexpected token in expression: {(kind, val)!r}")


def parse_st_expr(text: str) -> Expr:
    parser = STParser(tokenize_st(text))
    expr = parser.parse_expr()
    if parser.peek()[0] != "EOF":
        raise ParseError(f"trailing tokens in expression: {parser.peek()!r}")
    return expr


def parse_st_program(text: str) -> list[Stmt]:
    return STParser(tokenize_st(text)).parse_program()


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
    m = re.search(r"\[RANGE:\s*(-?\d+(?:\.\d+)?)\s*\.\.\s*(-?\d+(?:\.\d+)?)\s*\]", desc, re.IGNORECASE)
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
    return s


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
                for sub in prog:
                    sname = local_name(sub.tag)
                    if sname == "Tags" and include_program_tags:
                        _parse_l5x_tags_container(sub, variables, raw_aliases)
                    elif sname == "Routines":
                        for routine in sub:
                            if local_name(routine.tag) != "Routine":
                                continue
                            rtype = routine.attrib.get("Type", "RLL").upper()
                            if rtype == "RLL":
                                for el in routine.iter():
                                    if local_name(el.tag) == "Text" and el.text and el.text.strip():
                                        txt = el.text.strip()
                                        raw_logic.append(txt)
                                        statements.extend(parse_rll_rung(txt))
                            elif rtype == "ST":
                                lines: list[str] = []
                                for el in routine.iter():
                                    if local_name(el.tag) == "Line" and el.text is not None:
                                        lines.append(el.text)
                                st_src = "\n".join(lines).strip()
                                if st_src:
                                    raw_logic.append(st_src)
                                    statements.extend(parse_st_program(st_src))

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
            val: Any = None
            doc = ""
            for sub in el.iter():
                sname = local_name(sub.tag)
                if sname in ("BOOL", "INT", "DINT", "SINT", "UINT", "REAL", "LREAL"):
                    vtype = _map_plc_type(sname)
                elif sname == "simpleValue" and "value" in sub.attrib:
                    val = parse_scalar(sub.attrib["value"])
                elif sname in ("xhtml", "documentation"):
                    txt = "".join(sub.itertext()).strip()
                    if txt:
                        doc = txt
            if val is None:
                val = False if vtype == "BOOL" else (0.0 if vtype == "REAL" else 0)
            elif vtype == "BOOL":
                val = bool(val)
            elif vtype == "REAL":
                val = float(val)
            else:
                val = int(val)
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
        )
    if tag == "project":
        return compile_plcopen(raw)
    raise ParseError(f"unsupported PLC XML root element: {tag!r}")
