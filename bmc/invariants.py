"""OT/ICS Safety Invariant definitions for Z3 Bounded Model Checking."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

AttackClass = Literal[
    "INTERLOCK_BYPASS",
    "SETPOINT_TAMPERING",
    "TIMER_COUNTER_RACE",
    "LATCHED_DEADLOCK",
    "MODE_ESCALATION",
]

ALL_ATTACK_CLASSES: tuple[AttackClass, ...] = (
    "INTERLOCK_BYPASS",
    "SETPOINT_TAMPERING",
    "TIMER_COUNTER_RACE",
    "LATCHED_DEADLOCK",
    "MODE_ESCALATION",
)


@dataclass(frozen=True)
class SafetyInvariant:
    """A formal safety property that must hold on every scan cycle.

    expression is a Structured-Text boolean expression that MUST evaluate to
    TRUE on every scan cycle t >= min_scan (Z3 searches for a trace where
    NOT(expression) is SAT).

    If sustained_fault_expr and required_response_expr are set with
    sustained_scans > 1, the invariant asserts that whenever sustained_fault_expr
    holds for sustained_scans consecutive cycles (t - sustained_scans + 1 .. t),
    required_response_expr must hold at scan t.
    """
    id: str
    attack_class: AttackClass
    description: str
    expression: str
    min_scan: int = 0
    sustained_fault_expr: str | None = None
    required_response_expr: str | None = None
    sustained_scans: int = 1
