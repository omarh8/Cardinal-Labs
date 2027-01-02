"""IEC 61131-3 / Rockwell Studio 5000 Structured Text (ST) Front-End.

Parses Structured Text into the canonical Cardinal Labs PLC IR nodes:
  - Assignments (:=), IF / ELSIF / ELSE / END_IF
  - CASE <expr> OF <val>, <lo>..<hi>: <stmts> ELSE <stmts> END_CASE;
  - Subroutine calls: JSR(SubRoutineName);
  - Add-On Instruction calls: MyAOI(Inst, arg1, arg2, ...);
  - Function blocks: TON, TOF, TP, R_TRIG, F_TRIG, SR, RS, CTU, CTD, CTUD
  - Built-in IEC 61131-3 / safety expressions:
      ABS(x), MIN(a, b, ...), MAX(a, b, ...), LIMIT(mn, x, mx),
      SEL(g, in0, in1), PREV(var)

Defense-only, read-only, deterministic.
"""
from __future__ import annotations

import re

from parsers.common import ParseError, parse_based_int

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
    LitExpr,
    RsStmt,
    RTrigStmt,
    SrStmt,
    Stmt,
    TofStmt,
    TonStmt,
    TpStmt,
    UnaryExpr,
    VarExpr,
)

_ST_TOKEN_RE = re.compile(
    r"""
    (?P<WS>\s+)
    | (?P<COMMENT>\(\*.*?\*\)|//[^\n]*)
    | (?P<RANGE>\.\.)
    | (?P<ASSIGN>:=)
    | (?P<COLON>:)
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
    | (?P<LBRACKET>\[)
    | (?P<RBRACKET>\])
    | (?P<COMMA>,)
    | (?P<SEMI>;)
    | (?P<BASED_INT>(?:2|8|10|16)\#[0-9A-Za-z_]+)
    | (?P<FLOAT>\d+\.\d+)
    | (?P<INT>\d+)
    | (?P<IDENT>[A-Za-z_][A-Za-z0-9_.]*)
    | (?P<DOT>\.)
    """,
    re.VERBOSE | re.DOTALL,
)

_KEYWORDS = {
    "IF", "THEN", "ELSIF", "ELSE", "END_IF",
    "CASE", "OF", "END_CASE",
    "AND", "OR", "XOR", "NOT", "MOD",
    "TRUE", "FALSE",
    "TON", "TOF", "TP", "R_TRIG", "F_TRIG",
    "CTU", "CTD", "CTUD",
    "SR", "RS", "JSR",
}

_BUILTIN_FUNCS = {
    "ABS": (1, 1),
    "MIN": (2, None),
    "MAX": (2, None),
    "LIMIT": (3, 3),
    "SEL": (3, 3),
    "PREV": (1, 1),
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
        if kind == "CASE":
            return self.parse_case()
        if kind == "JSR":
            return self.parse_jsr()
        if kind == "TON":
            return self.parse_ton()
        if kind == "TOF":
            return self.parse_tof()
        if kind == "TP":
            return self.parse_tp()
        if kind in ("R_TRIG", "F_TRIG"):
            return self.parse_edge_trig(kind)
        if kind == "CTU":
            return self.parse_ctu()
        if kind == "CTD":
            return self.parse_ctd()
        if kind == "CTUD":
            return self.parse_ctud()
        if kind in ("SR", "RS"):
            return self.parse_sr_rs(kind)
        if kind == "IDENT":
            target = self.consume("IDENT")[1]
            if self.peek()[0] == "LPAREN":
                return self.parse_aoi_call(target)
            target = self._parse_var_ref(target)
            self.consume("ASSIGN")
            expr = self.parse_expr()
            if self.peek()[0] == "SEMI":
                self.consume("SEMI")
            return AssignStmt(target=target, expr=expr)
        raise ParseError(f"unexpected token in statement: {(kind, val)!r}")

    def parse_aoi_call(self, aoi_name: str) -> AoiCallStmt:
        self.consume("LPAREN")
        if self.peek()[0] == "RPAREN":
            raise ParseError(f"AOI call {aoi_name!r} requires an instance name")
        inst_tok = self.consume("IDENT")
        pos_args: list[Expr] = []
        named_args: list[tuple[str, Expr]] = []
        while self.peek()[0] == "COMMA":
            self.consume("COMMA")
            if self.peek()[0] == "IDENT" and self.peek(1)[0] == "ASSIGN":
                k = self.consume("IDENT")[1]
                self.consume("ASSIGN")
                named_args.append((k, self.parse_expr()))
            else:
                pos_args.append(self.parse_expr())
        self.consume("RPAREN")
        if self.peek()[0] == "SEMI":
            self.consume("SEMI")
        return AoiCallStmt(
            aoi_name=aoi_name,
            instance_name=inst_tok[1],
            args=tuple(pos_args),
            named_args=tuple(named_args),
        )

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

    def _looks_like_case_label(self) -> bool:
        """Look ahead to determine if the current position starts a CASE branch label."""
        i = 0
        while True:
            k, _ = self.peek(i)
            if k == "MINUS":
                i += 1
                k, _ = self.peek(i)
            if k != "INT":
                return False
            i += 1
            if self.peek(i)[0] == "RANGE":
                i += 1
                if self.peek(i)[0] == "MINUS":
                    i += 1
                if self.peek(i)[0] != "INT":
                    return False
                i += 1
            nxt = self.peek(i)[0]
            if nxt == "COMMA":
                i += 1
                continue
            return nxt == "COLON"

    def _parse_int_literal(self) -> int:
        kind, val = self.peek()
        if kind == "INT":
            self.consume("INT")
            return int(val)
        if kind == "BASED_INT":
            self.consume("BASED_INT")
            parsed = parse_based_int(val)
            if parsed is None:
                raise ParseError(f"invalid based integer literal: {val!r}")
            return parsed
        raise ParseError(f"expected integer literal, got {(kind, val)!r}")

    def _parse_signed_int(self) -> int:
        neg = False
        if self.peek()[0] == "MINUS":
            self.consume("MINUS")
            neg = True
        v = self._parse_int_literal()
        return -v if neg else v

    def _parse_var_ref(self, base: str) -> str:
        """Parse optional constant integer array subscripts and dotted member suffixes."""
        ref = base
        while self.peek()[0] in ("LBRACKET", "DOT"):
            if self.peek()[0] == "LBRACKET":
                self.consume("LBRACKET")
                indices: list[str] = []
                while True:
                    tok = self.peek()
                    if tok[0] not in ("INT", "BASED_INT"):
                        raise ParseError(
                            f"dynamic or non-constant array index is not supported in {ref}[...]: got {tok!r}"
                        )
                    idx_val = self._parse_int_literal()
                    if self.peek()[0] not in ("COMMA", "RBRACKET"):
                        raise ParseError(
                            f"dynamic or non-constant array index expression is not supported in {ref}[...]: got {self.peek()!r}"
                        )
                    indices.append(str(idx_val))
                    if self.peek()[0] == "COMMA":
                        self.consume("COMMA")
                        continue
                    break
                self.consume("RBRACKET")
                ref = f"{ref}[{','.join(indices)}]"
            else:
                self.consume("DOT")
                tok = self.peek()
                if tok[0] in ("IDENT", "INT"):
                    ref = f"{ref}.{self.consume()[1]}"
                else:
                    raise ParseError(f"expected member name after '.' in {ref}, got {tok!r}")
        return ref

    def parse_case(self) -> IfStmt:
        """Compile IEC 61131-3 CASE selector OF ... END_CASE; into an equivalent IfStmt."""
        self.consume("CASE")
        selector = self.parse_expr()
        self.consume("OF")
        branches: list[tuple[Expr, tuple[Stmt, ...]]] = []
        else_body: tuple[Stmt, ...] = ()

        while self.peek()[0] not in ("ELSE", "END_CASE", "EOF"):
            if self.peek()[0] == "SEMI":
                self.consume("SEMI")
                continue
            label_conds: list[Expr] = []
            while True:
                lo = self._parse_signed_int()
                if self.peek()[0] == "RANGE":
                    self.consume("RANGE")
                    hi = self._parse_signed_int()
                    label_conds.append(
                        BinExpr(
                            "AND",
                            BinExpr(">=", selector, LitExpr(lo)),
                            BinExpr("<=", selector, LitExpr(hi)),
                        )
                    )
                else:
                    label_conds.append(BinExpr("=", selector, LitExpr(lo)))
                if self.peek()[0] == "COMMA":
                    self.consume("COMMA")
                    continue
                break
            self.consume("COLON")

            body: list[Stmt] = []
            while self.peek()[0] not in ("ELSE", "END_CASE", "EOF"):
                if self.peek()[0] == "SEMI":
                    self.consume("SEMI")
                    continue
                if self._looks_like_case_label():
                    break
                body.append(self.parse_stmt())

            cond = label_conds[0]
            for lc in label_conds[1:]:
                cond = BinExpr("OR", cond, lc)
            branches.append((cond, tuple(body)))

        if self.peek()[0] == "ELSE":
            self.consume("ELSE")
            else_body = tuple(self.parse_stmts({"END_CASE"}))
        self.consume("END_CASE")
        if self.peek()[0] == "SEMI":
            self.consume("SEMI")
        return IfStmt(branches=tuple(branches), else_body=else_body)

    def parse_jsr(self) -> JsrStmt:
        self.consume("JSR")
        self.consume("LPAREN")
        routine_name = self.consume("IDENT")[1]
        while self.peek()[0] == "COMMA":
            self.consume("COMMA")
            self.parse_expr()
        self.consume("RPAREN")
        if self.peek()[0] == "SEMI":
            self.consume("SEMI")
        return JsrStmt(routine_name=routine_name, cond=LitExpr(True))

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
        if not isinstance(pt_expr, LitExpr) or not isinstance(pt_expr.value, int) or isinstance(pt_expr.value, bool):
            raise ParseError("TON PT must be an integer scan preset")
        return TonStmt(name=name, in_expr=in_expr, pt=int(pt_expr.value))

    def parse_tof(self) -> TofStmt:
        self.consume("TOF")
        name, args = self._parse_fb_args()
        in_expr = args.get("IN", LitExpr(False))
        pt_expr = args.get("PT", LitExpr(1))
        if not isinstance(pt_expr, LitExpr) or not isinstance(pt_expr.value, int) or isinstance(pt_expr.value, bool) or pt_expr.value < 1:
            raise ParseError("TOF PT must be a positive integer scan preset")
        return TofStmt(name=name, in_expr=in_expr, pt=int(pt_expr.value))

    def parse_tp(self) -> TpStmt:
        self.consume("TP")
        name, args = self._parse_fb_args()
        in_expr = args.get("IN", LitExpr(False))
        pt_expr = args.get("PT", LitExpr(1))
        if not isinstance(pt_expr, LitExpr) or not isinstance(pt_expr.value, int) or isinstance(pt_expr.value, bool) or pt_expr.value < 1:
            raise ParseError("TP PT must be a positive integer scan preset")
        return TpStmt(name=name, in_expr=in_expr, pt=int(pt_expr.value))

    def parse_edge_trig(self, kind: str) -> Stmt:
        self.consume(kind)
        name, args = self._parse_fb_args()
        clk_expr = args.get("CLK", args.get("IN", LitExpr(False)))
        if kind == "R_TRIG":
            return RTrigStmt(name=name, clk_expr=clk_expr)
        return FTrigStmt(name=name, clk_expr=clk_expr)

    def parse_ctu(self) -> CtuStmt:
        self.consume("CTU")
        name, args = self._parse_fb_args()
        cu_expr = args.get("CU", LitExpr(False))
        reset_expr = args.get("R", LitExpr(False))
        pv_expr = args.get("PV", LitExpr(1))
        if not isinstance(pv_expr, LitExpr) or not isinstance(pv_expr.value, int) or isinstance(pv_expr.value, bool):
            raise ParseError("CTU PV must be an integer preset")
        wrap_mod: int | None = None
        if "WRAP" in args:
            w = args["WRAP"]
            if not isinstance(w, LitExpr) or not isinstance(w.value, int) or isinstance(w.value, bool):
                raise ParseError("CTU WRAP must be an integer modulus")
            wrap_mod = int(w.value)
        return CtuStmt(name=name, cu_expr=cu_expr, reset_expr=reset_expr, pv=int(pv_expr.value), wrap_mod=wrap_mod)

    def parse_ctd(self) -> CtdStmt:
        self.consume("CTD")
        name, args = self._parse_fb_args()
        cd_expr = args.get("CD", LitExpr(False))
        ld_expr = args.get("LD", LitExpr(False))
        pv_expr = args.get("PV", LitExpr(1))
        if not isinstance(pv_expr, LitExpr) or not isinstance(pv_expr.value, int) or isinstance(pv_expr.value, bool):
            raise ParseError("CTD PV must be an integer preset")
        return CtdStmt(name=name, cd_expr=cd_expr, ld_expr=ld_expr, pv=int(pv_expr.value))

    def parse_ctud(self) -> CtudStmt:
        self.consume("CTUD")
        name, args = self._parse_fb_args()
        cu_expr = args.get("CU", LitExpr(False))
        cd_expr = args.get("CD", LitExpr(False))
        reset_expr = args.get("R", LitExpr(False))
        ld_expr = args.get("LD", LitExpr(False))
        pv_expr = args.get("PV", LitExpr(1))
        if not isinstance(pv_expr, LitExpr) or not isinstance(pv_expr.value, int) or isinstance(pv_expr.value, bool):
            raise ParseError("CTUD PV must be an integer preset")
        return CtudStmt(
            name=name,
            cu_expr=cu_expr,
            cd_expr=cd_expr,
            reset_expr=reset_expr,
            ld_expr=ld_expr,
            pv=int(pv_expr.value),
        )

    def parse_sr_rs(self, kind: str) -> Stmt:
        self.consume(kind)
        name, args = self._parse_fb_args()
        s_expr = args.get("S1", args.get("S", LitExpr(False)))
        r_expr = args.get("R1", args.get("R", LitExpr(False)))
        if kind == "SR":
            return SrStmt(name=name, s_expr=s_expr, r_expr=r_expr)
        return RsStmt(name=name, s_expr=s_expr, r_expr=r_expr)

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
            op_map = {"EQ": "=", "NEQ": "<>", "LT": "<", "LEQ": "<=", "GT": ">", "GEQ": ">="}
            op = op_map[self.consume()[0]]
            node = BinExpr(op, node, self.parse_add())
        return node

    def parse_add(self) -> Expr:
        node = self.parse_mul()
        while self.peek()[0] in ("PLUS", "MINUS"):
            op = self.consume()[1]
            node = BinExpr(op, node, self.parse_mul())
        return node

    def parse_mul(self) -> Expr:
        node = self.parse_unary()
        while self.peek()[0] in ("STAR", "SLASH", "MOD"):
            op = self.consume()[1]
            node = BinExpr(op, node, self.parse_unary())
        return node

    def parse_unary(self) -> Expr:
        if self.peek()[0] == "MINUS":
            self.consume("MINUS")
            inner = self.parse_unary()
            if isinstance(inner, LitExpr) and isinstance(inner.value, (int, float)) and not isinstance(inner.value, bool):
                return LitExpr(-inner.value)
            return UnaryExpr("NEG", inner)
        if self.peek()[0] == "PLUS":
            self.consume("PLUS")
            return self.parse_unary()
        return self.parse_primary()

    def parse_primary(self) -> Expr:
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
        if kind in ("INT", "BASED_INT"):
            return LitExpr(self._parse_int_literal())
        if kind == "FLOAT":
            self.consume("FLOAT")
            return LitExpr(float(val))
        if kind == "IDENT":
            self.consume("IDENT")
            if self.peek()[0] == "LPAREN":
                func = val.upper()
                if func not in _BUILTIN_FUNCS:
                    raise ParseError(f"unsupported ST function call: {val!r}")
                self.consume("LPAREN")
                args: list[Expr] = []
                if self.peek()[0] != "RPAREN":
                    args.append(self.parse_expr())
                    while self.peek()[0] == "COMMA":
                        self.consume("COMMA")
                        args.append(self.parse_expr())
                self.consume("RPAREN")
                min_a, max_a = _BUILTIN_FUNCS[func]
                if len(args) < min_a or (max_a is not None and len(args) > max_a):
                    raise ParseError(f"ST function {func}() got {len(args)} argument(s)")
                if func == "PREV" and not isinstance(args[0], VarExpr):
                    raise ParseError("PREV() argument must be a variable name")
                return CallExpr(func=func, args=tuple(args))
            return VarExpr(self._parse_var_ref(val))
        raise ParseError(f"unexpected token in expression: {(kind, val)!r}")


def parse_st_expr(text: str) -> Expr:
    parser = STParser(tokenize_st(text))
    expr = parser.parse_expr()
    if parser.peek()[0] != "EOF":
        raise ParseError(f"trailing tokens in expression: {parser.peek()!r}")
    return expr


def parse_st_program(text: str) -> list[Stmt]:
    return STParser(tokenize_st(text)).parse_program()
