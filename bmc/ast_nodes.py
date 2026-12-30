"""Canonical PLC IR AST dataclasses shared by bmc.ir, bmc.st_parser, and bmc.solver."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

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
class CallExpr(Expr):
    """Built-in IEC 61131-3 / safety function call (ABS, MIN, MAX, LIMIT, SEL, PREV)."""
    func: str
    args: tuple[Expr, ...]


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
class JsrStmt(Stmt):
    """Rockwell JSR (Jump to Subroutine) statement, optionally guarded by cond."""
    routine_name: str
    cond: Expr = field(default_factory=lambda: LitExpr(True))


@dataclass(frozen=True)
class PLCProgram:
    controller_id: str
    fmt: Literal["l5x", "plcopen"]
    variables: dict[str, VarDecl]
    statements: tuple[Stmt, ...]
    source_sha256: str
    raw_logic: tuple[str, ...] = field(default_factory=tuple)
    aliases: dict[str, str] = field(default_factory=dict)
