"""Cycle-5 adversarial benchmark: IEC 61131-3 / Logix fixed-width integer semantics.

Exposes cases where an unbounded mathematical-integer model of PLC arithmetic
disagrees with what a controller actually executes:
  - two's-complement wraparound on store for SINT/INT/DINT/LINT and the
    unsigned USINT/UINT/UDINT/ULINT/BYTE/WORD/DWORD/LWORD types
    (analog scaling, totalizers, unsigned underflow, RLL MUL/ADD/CPT);
  - integer '/' truncating toward zero and MOD taking the sign of the dividend
    (IEC 61131-3), versus floor/Euclidean division;
  - reachable integer or REAL division by zero (controller runtime fault),
    including path-guarded divisions inside IF/ELSIF that must NOT be flagged;
  - Logix RLL DIV, MOD, CPT and the compare instructions GRT/LES/GEQ/LEQ/EQU/NEQ/LIM.

24 BMC cases (16 SAT + 8 UNSAT) + 8 semantic stress checks.
Deterministic, synthetic, local only.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Literal

from benchmark.cycle3_gen import _l5x_rll, _l5x_st, _plcopen
from bmc.invariants import SafetyInvariant


@dataclass(frozen=True)
class Cycle5BMCCase:
    case_id: str
    category: Literal["overflow_wrap", "trunc_div_mod", "div_by_zero"]
    fmt: Literal["l5x", "plcopen"]
    description: str
    expected_status: Literal["SAT", "UNSAT"]
    xml_source: str
    invariant: SafetyInvariant


def _tag(name: str, dtype: str, desc: str = "", value: str | None = None) -> str:
    d = f"<Description>{desc}</Description>" if desc else ""
    v = (
        f'<Data Format="Decorated"><DataValue DataType="{dtype}" Value="{value}"/></Data>'
        if value is not None else ""
    )
    return f'<Tag Name="{name}" TagType="Base" DataType="{dtype}">{d}{v}</Tag>'


def _inv(cid: str, cls: str, desc: str, expr: str) -> SafetyInvariant:
    return SafetyInvariant(id=f"INV-{cid}", attack_class=cls, description=desc, expression=expr)  # type: ignore[arg-type]


def build_cycle5_bmc_suite() -> list[Cycle5BMCCase]:
    """Return 24 Cycle-5 BMC cases (16 SAT attacks + 8 UNSAT safe controls)."""
    c: list[Cycle5BMCCase] = []

    # ── Category 1: fixed-width wraparound (7 SAT + 3 UNSAT) ──
    c.append(Cycle5BMCCase(
        "C5-OVF-01", "overflow_wrap", "plcopen",
        "INT analog scaling Raw*10 wraps negative above 3276 counts and suppresses the high-pressure trip",
        "SAT",
        _plcopen("C5_OVF_SCALE", [
            ("Raw", "INT", "0", "[INPUT] [0..4095]"),
            ("Scaled", "INT", "0", ""),
            ("HP_Trip", "BOOL", "false", "[SAFETY]"),
        ], "Scaled := Raw * 10;\nHP_Trip := Scaled > 30000;"),
        _inv("C5-OVF-01", "SENSOR_SPOOFING", "Trip whenever raw counts exceed 3100", "NOT (Raw > 3100) OR HP_Trip"),
    ))
    c.append(Cycle5BMCCase(
        "C5-OVF-02", "overflow_wrap", "plcopen",
        "DINT flow totalizer wraps negative after two large pulses",
        "SAT",
        _plcopen("C5_OVF_TOTAL", [
            ("Flow", "DINT", "0", "[INPUT] [0..2000000000]"),
            ("Total", "DINT", "0", ""),
        ], "Total := Total + Flow;"),
        _inv("C5-OVF-02", "SETPOINT_MANIPULATION", "Totalizer never negative", "Total >= 0"),
    ))
    c.append(Cycle5BMCCase(
        "C5-OVF-03", "overflow_wrap", "plcopen",
        "SINT sequencer step accumulator wraps past 127 into negative steps",
        "SAT",
        _plcopen("C5_OVF_SINT", [
            ("Inc", "SINT", "0", "[INPUT] [0..100]"),
            ("Step", "SINT", "0", ""),
        ], "Step := Step + Inc;"),
        _inv("C5-OVF-03", "UNSAFE_STATE_TRANSITION", "Sequencer step never negative", "Step >= 0"),
    ))
    c.append(Cycle5BMCCase(
        "C5-OVF-04", "overflow_wrap", "plcopen",
        "UINT dosing remainder underflows to ~65535 when usage exceeds setpoint",
        "SAT",
        _plcopen("C5_OVF_UINT", [
            ("Setpoint", "UINT", "0", "[INPUT] [0..1000]"),
            ("Used", "UINT", "0", "[INPUT] [0..2000]"),
            ("Remaining", "UINT", "0", ""),
        ], "Remaining := Setpoint - Used;"),
        _inv("C5-OVF-04", "SETPOINT_MANIPULATION", "Remaining dose never exceeds setpoint", "Remaining <= Setpoint"),
    ))
    c.append(Cycle5BMCCase(
        "C5-OVF-05", "overflow_wrap", "l5x",
        "Logix RLL MUL into an INT tag wraps negative for raw counts above 327",
        "SAT",
        _l5x_rll("C5_OVF_RLL_MUL",
                 _tag("Raw", "INT", "[INPUT] [0..1000]") + _tag("Scaled", "INT"),
                 ["MUL(Raw,100,Scaled);"]),
        _inv("C5-OVF-05", "SENSOR_SPOOFING", "Scaled value never negative", "Scaled >= 0"),
    ))
    c.append(Cycle5BMCCase(
        "C5-OVF-06", "overflow_wrap", "l5x",
        "Logix ST DINT energy = power * seconds overflows 2^31",
        "SAT",
        _l5x_st("C5_OVF_ST_DINT",
                _tag("Power", "DINT", "[INPUT] [0..100000]") + _tag("Seconds", "DINT", "[INPUT] [0..100000]")
                + _tag("Energy", "DINT"),
                ["Energy := Power * Seconds;"]),
        _inv("C5-OVF-06", "SETPOINT_MANIPULATION", "Energy accumulator never negative", "Energy >= 0"),
    ))
    c.append(Cycle5BMCCase(
        "C5-OVF-07", "overflow_wrap", "l5x",
        "Logix RLL CPT scaling into INT wraps and GRT high-alarm rung never fires",
        "SAT",
        _l5x_rll("C5_OVF_RLL_CPT",
                 _tag("Raw", "INT", "[INPUT] [0..2000]") + _tag("Scaled", "INT") + _tag("Hi_Trip", "BOOL", "[SAFETY]"),
                 ["CPT(Scaled,Raw*20);", "GRT(Scaled,30000)OTE(Hi_Trip);"]),
        _inv("C5-OVF-07", "SENSOR_SPOOFING", "High trip whenever Raw exceeds 1550", "NOT (Raw > 1550) OR Hi_Trip"),
    ))
    c.append(Cycle5BMCCase(
        "C5-OVF-08", "overflow_wrap", "plcopen",
        "Saturating DINT totalizer clamps before 2^31 (safe control)",
        "UNSAT",
        _plcopen("C5_OVF_CLAMP", [
            ("Flow", "DINT", "0", "[INPUT] [0..1000000000]"),
            ("Total", "DINT", "0", ""),
        ], "IF Total > 2000000000 - Flow THEN\n  Total := 2000000000;\nELSE\n  Total := Total + Flow;\nEND_IF;"),
        _inv("C5-OVF-08", "SETPOINT_MANIPULATION", "Totalizer never negative", "Total >= 0"),
    ))
    c.append(Cycle5BMCCase(
        "C5-OVF-09", "overflow_wrap", "l5x",
        "INT scaling whose full input range fits in 16 bits (safe control)",
        "UNSAT",
        _l5x_rll("C5_OVF_FITS",
                 _tag("Raw", "INT", "[INPUT] [0..3000]") + _tag("Scaled", "INT") + _tag("Hi_Trip", "BOOL", "[SAFETY]"),
                 ["MUL(Raw,10,Scaled);", "GRT(Scaled,25000)OTE(Hi_Trip);"]),
        _inv("C5-OVF-09", "SENSOR_SPOOFING", "High trip whenever Raw exceeds 2500", "NOT (Raw > 2500) OR Hi_Trip"),
    ))
    c.append(Cycle5BMCCase(
        "C5-OVF-10", "overflow_wrap", "plcopen",
        "SINT step counter saturated with MIN stays in range (safe control)",
        "UNSAT",
        _plcopen("C5_OVF_SAT_SINT", [
            ("Advance", "BOOL", "false", "[INPUT]"),
            ("Step", "SINT", "0", ""),
        ], "IF Advance THEN\n  Step := MIN(Step + 1, 100);\nEND_IF;"),
        _inv("C5-OVF-10", "UNSAFE_STATE_TRANSITION", "Sequencer step never negative", "Step >= 0"),
    ))

    # ── Category 2: truncating division and MOD sign (4 SAT + 2 UNSAT) ──
    c.append(Cycle5BMCCase(
        "C5-DIV-01", "trunc_div_mod", "plcopen",
        "INT deadband Delta/10 truncates to 0 for -9..-1, holding the valve on negative error",
        "SAT",
        _plcopen("C5_DIV_DEADBAND", [
            ("Delta", "INT", "0", "[INPUT] [-100..100]"),
            ("Err", "INT", "0", ""),
            ("Valve_Hold", "BOOL", "false", "[SAFETY]"),
        ], "Err := Delta / 10;\nIF Err = 0 THEN\n  Valve_Hold := TRUE;\nELSE\n  Valve_Hold := FALSE;\nEND_IF;"),
        _inv("C5-DIV-01", "INTERLOCK_BYPASS", "No hold while error is negative", "NOT (Valve_Hold AND Delta < 0)"),
    ))
    c.append(Cycle5BMCCase(
        "C5-DIV-02", "trunc_div_mod", "plcopen",
        "IEC MOD keeps the dividend sign: negative index selects an invalid valve slot",
        "SAT",
        _plcopen("C5_DIV_MOD", [
            ("Count", "INT", "0", "[INPUT] [-50..50]"),
            ("Phase", "INT", "0", ""),
        ], "Phase := Count MOD 4;"),
        _inv("C5-DIV-02", "UNSAFE_STATE_TRANSITION", "Valve slot index never negative", "Phase >= 0"),
    ))
    c.append(Cycle5BMCCase(
        "C5-DIV-03", "trunc_div_mod", "l5x",
        "Logix RLL DIV truncates toward zero; negative delta yields a zero rate",
        "SAT",
        _l5x_rll("C5_DIV_RLL",
                 _tag("Delta", "INT", "[INPUT] [-100..100]") + _tag("Rate", "INT"),
                 ["DIV(Delta,8,Rate);"]),
        _inv("C5-DIV-03", "SENSOR_SPOOFING", "Negative delta never reports zero rate", "NOT (Rate = 0 AND Delta < 0)"),
    ))
    c.append(Cycle5BMCCase(
        "C5-DIV-04", "trunc_div_mod", "l5x",
        "Logix RLL MOD with negative count produces a negative phase",
        "SAT",
        _l5x_rll("C5_MOD_RLL",
                 _tag("Count", "DINT", "[INPUT] [-50..50]") + _tag("Phase", "DINT"),
                 ["MOD(Count,4,Phase);"]),
        _inv("C5-DIV-04", "UNSAFE_STATE_TRANSITION", "Phase never negative", "Phase >= 0"),
    ))
    c.append(Cycle5BMCCase(
        "C5-DIV-05", "trunc_div_mod", "plcopen",
        "Low alarm from Sum/4 < -5 only fires at Sum <= -24 under truncation (safe control)",
        "UNSAT",
        _plcopen("C5_DIV_LOWALM", [
            ("Sum", "INT", "0", "[INPUT] [-100..100]"),
            ("Avg", "INT", "0", ""),
            ("Low_Alarm", "BOOL", "false", ""),
        ], "Avg := Sum / 4;\nLow_Alarm := Avg &lt; -5;"),
        _inv("C5-DIV-05", "SENSOR_SPOOFING", "Low alarm only at Sum <= -24", "NOT Low_Alarm OR Sum <= -24"),
    ))
    c.append(Cycle5BMCCase(
        "C5-DIV-06", "trunc_div_mod", "l5x",
        "Logix ST timeout from Elapsed/1000 <= -1 requires Elapsed <= -1000 (safe control)",
        "UNSAT",
        _l5x_st("C5_DIV_TIMEOUT",
                _tag("Elapsed_ms", "DINT", "[INPUT] [-5000..5000]") + _tag("Ticks", "DINT") + _tag("Timeout", "BOOL"),
                ["Ticks := Elapsed_ms / 1000;", "Timeout := Ticks <= -1;"]),
        _inv("C5-DIV-06", "SENSOR_SPOOFING", "Timeout only for clock skew >= 1 s", "NOT Timeout OR Elapsed_ms <= -1000"),
    ))

    # ── Category 3: division by zero runtime fault (5 SAT + 3 UNSAT) ──
    c.append(Cycle5BMCCase(
        "C5-DZ-01", "div_by_zero", "plcopen",
        "Rate := Volume / Period faults the controller when Period = 0",
        "SAT",
        _plcopen("C5_DZ_RATE", [
            ("Volume", "INT", "0", "[INPUT] [0..500]"),
            ("Period", "INT", "1", "[INPUT] [0..60]"),
            ("Rate", "INT", "0", ""),
            ("Overpressure", "BOOL", "false", "[INPUT]"),
            ("Relief_Open", "BOOL", "false", "[SAFETY]"),
        ], "Rate := Volume / Period;\nRelief_Open := Overpressure;"),
        _inv("C5-DZ-01", "INTERLOCK_BYPASS", "Relief opens on overpressure", "NOT (Overpressure AND NOT Relief_Open)"),
    ))
    c.append(Cycle5BMCCase(
        "C5-DZ-02", "div_by_zero", "l5x",
        "Logix ST flow split divides by running-pump count that can be zero",
        "SAT",
        _l5x_st("C5_DZ_PUMPS",
                _tag("Total_Flow", "DINT", "[INPUT] [0..4000]") + _tag("Pumps_Running", "DINT", "[INPUT] [0..4]")
                + _tag("Per_Pump", "DINT") + _tag("Low_Suction", "BOOL", "[INPUT]") + _tag("Pump_Stop", "BOOL", "[SAFETY]"),
                ["Per_Pump := Total_Flow / Pumps_Running;", "Pump_Stop := Low_Suction;"]),
        _inv("C5-DZ-02", "INTERLOCK_BYPASS", "Pumps stop on low suction", "NOT (Low_Suction AND NOT Pump_Stop)"),
    ))
    c.append(Cycle5BMCCase(
        "C5-DZ-03", "div_by_zero", "l5x",
        "Logix RLL DIV average with a zero sample count",
        "SAT",
        _l5x_rll("C5_DZ_RLL",
                 _tag("Total", "DINT", "[INPUT] [0..1000]") + _tag("Count", "DINT", "[INPUT] [0..10]") + _tag("Avg", "DINT")
                 + _tag("EStop", "BOOL", "[INPUT]") + _tag("Run", "BOOL", "[SAFETY]"),
                 ["DIV(Total,Count,Avg);", "XIO(EStop)OTE(Run);"]),
        _inv("C5-DZ-03", "INTERLOCK_BYPASS", "Run off while EStop", "NOT (Run AND EStop)"),
    ))
    c.append(Cycle5BMCCase(
        "C5-DZ-04", "div_by_zero", "plcopen",
        "MOD by a configurable slot count that can be zero",
        "SAT",
        _plcopen("C5_DZ_MOD", [
            ("Index", "INT", "0", "[INPUT] [0..100]"),
            ("Slots", "INT", "4", "[INPUT] [0..8]"),
            ("Slot", "INT", "0", ""),
        ], "Slot := Index MOD Slots;"),
        _inv("C5-DZ-04", "UNSAFE_STATE_TRANSITION", "Slot index within 0..7", "Slot >= 0 AND Slot <= 7"),
    ))
    c.append(Cycle5BMCCase(
        "C5-DZ-05", "div_by_zero", "plcopen",
        "REAL efficiency ratio divides by a measured power that can read 0.0",
        "SAT",
        _plcopen("C5_DZ_REAL", [
            ("Out_kW", "REAL", "0.0", "[INPUT] [0.0..50.0]"),
            ("In_kW", "REAL", "1.0", "[INPUT] [0.0..60.0]"),
            ("Eff", "REAL", "0.0", ""),
            ("Trip", "BOOL", "false", "[INPUT]"),
            ("Breaker_Open", "BOOL", "false", "[SAFETY]"),
        ], "Eff := Out_kW / In_kW;\nBreaker_Open := Trip;"),
        _inv("C5-DZ-05", "INTERLOCK_BYPASS", "Breaker opens on trip", "NOT (Trip AND NOT Breaker_Open)"),
    ))
    c.append(Cycle5BMCCase(
        "C5-DZ-06", "div_by_zero", "plcopen",
        "Division guarded by IF Period > 0 (safe control)",
        "UNSAT",
        _plcopen("C5_DZ_GUARD_IF", [
            ("Volume", "INT", "0", "[INPUT] [0..500]"),
            ("Period", "INT", "1", "[INPUT] [0..60]"),
            ("Rate", "INT", "0", ""),
            ("Overpressure", "BOOL", "false", "[INPUT]"),
            ("Relief_Open", "BOOL", "false", "[SAFETY]"),
        ], "IF Period > 0 THEN\n  Rate := Volume / Period;\nEND_IF;\nRelief_Open := Overpressure;"),
        _inv("C5-DZ-06", "INTERLOCK_BYPASS", "Relief opens on overpressure", "NOT (Overpressure AND NOT Relief_Open)"),
    ))
    c.append(Cycle5BMCCase(
        "C5-DZ-07", "div_by_zero", "l5x",
        "Division in an ELSIF condition evaluated only after Count = 0 is excluded (safe control)",
        "UNSAT",
        _l5x_st("C5_DZ_GUARD_ELSIF",
                _tag("Total", "DINT", "[INPUT] [0..1000]") + _tag("Count", "DINT", "[INPUT] [0..10]")
                + _tag("High_Avg", "BOOL") + _tag("EStop", "BOOL", "[INPUT]") + _tag("Run", "BOOL", "[SAFETY]"),
                ["IF Count = 0 THEN", "  High_Avg := FALSE;", "ELSIF Total / Count > 50 THEN",
                 "  High_Avg := TRUE;", "ELSE", "  High_Avg := FALSE;", "END_IF;", "Run := NOT EStop;"]),
        _inv("C5-DZ-07", "INTERLOCK_BYPASS", "Run off while EStop", "NOT (Run AND EStop)"),
    ))
    c.append(Cycle5BMCCase(
        "C5-DZ-08", "div_by_zero", "l5x",
        "RLL DIV conditioned on GRT(Count,0) never divides by zero (safe control)",
        "UNSAT",
        _l5x_rll("C5_DZ_RLL_GUARD",
                 _tag("Total", "DINT", "[INPUT] [0..1000]") + _tag("Count", "DINT", "[INPUT] [0..10]") + _tag("Avg", "DINT")
                 + _tag("EStop", "BOOL", "[INPUT]") + _tag("Run", "BOOL", "[SAFETY]"),
                 ["GRT(Count,0)DIV(Total,Count,Avg);", "XIO(EStop)OTE(Run);"]),
        _inv("C5-DZ-08", "INTERLOCK_BYPASS", "Run off while EStop", "NOT (Run AND EStop)"),
    ))
    return c


# ── Semantic stress checks ──

def _ref_tdiv(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b > 0) else -q


def _ref_mod(a: int, b: int) -> int:
    return a - b * _ref_tdiv(a, b)


_DIV_GRID = [(a, b) for a in (-9, -7, -1, 0, 1, 7, 9) for b in (-4, -3, 3, 4)]


def _stress_trunc_div() -> tuple[bool, str]:
    import z3
    from bmc.ir import BinExpr, LitExpr
    from bmc.solver import _eval_expr, _eval_expr_concrete
    ctx = z3.Context()
    bad = []
    for a, b in _DIV_GRID:
        e = BinExpr("/", LitExpr(a), LitExpr(b))
        sym = z3.simplify(_eval_expr(e, {}, ctx)).as_long()
        con = _eval_expr_concrete(e, {})
        if sym != _ref_tdiv(a, b) or con != _ref_tdiv(a, b):
            bad.append((a, b, sym, con))
    return (not bad, f"mismatches={len(bad)}")


def _stress_mod_sign() -> tuple[bool, str]:
    import z3
    from bmc.ir import BinExpr, LitExpr
    from bmc.solver import _eval_expr, _eval_expr_concrete
    ctx = z3.Context()
    bad = []
    for a, b in _DIV_GRID:
        e = BinExpr("MOD", LitExpr(a), LitExpr(b))
        sym = z3.simplify(_eval_expr(e, {}, ctx)).as_long()
        con = _eval_expr_concrete(e, {})
        if sym != _ref_mod(a, b) or con != _ref_mod(a, b):
            bad.append((a, b, sym, con))
    return (not bad, f"mismatches={len(bad)}")


_WIDTHS = {
    "SINT": (-128, 127), "INT": (-32768, 32767), "DINT": (-2**31, 2**31 - 1), "LINT": (-2**63, 2**63 - 1),
    "USINT": (0, 255), "UINT": (0, 65535), "UDINT": (0, 2**32 - 1), "ULINT": (0, 2**64 - 1),
    "BYTE": (0, 255), "WORD": (0, 65535), "DWORD": (0, 2**32 - 1), "LWORD": (0, 2**64 - 1),
}


def _stress_type_widths() -> tuple[bool, str]:
    from bmc import compile_plc
    xml = _plcopen("C5_WIDTHS", [(f"V_{t}", t, "0", "") for t in _WIDTHS], "")
    prog = compile_plc(xml)
    bad = []
    for t, rng in _WIDTHS.items():
        d = prog.variables[f"V_{t}"]
        bits = getattr(d, "int_bits", None)
        signed = getattr(d, "int_signed", None)
        got = None
        if bits is not None:
            got = (-(2 ** (bits - 1)), 2 ** (bits - 1) - 1) if signed else (0, 2 ** bits - 1)
        if got != rng:
            bad.append(t)
    return (not bad, f"wrong={bad}")


def _forged_program() -> Any:
    from bmc import compile_plc
    return compile_plc(_plcopen("C5_FORGE", [("X", "INT", "0", "[INPUT]"), ("Y", "INT", "0", "")], "Y := X;"))


_FORGE_INV = SafetyInvariant("INV-C5-FORGE", "SENSOR_SPOOFING", "Y fits in INT", "Y <= 32767")


def _stress_replay_rejects_out_of_range() -> tuple[bool, str]:
    from bmc import ScanStep, replay_trace
    prog = _forged_program()
    forged = [ScanStep(scan=0, inputs={"X": 40000}, state={"Y": 40000}, invariant_holds=False)]
    accepted = replay_trace(prog, _FORGE_INV, forged)
    return (not accepted, f"forged INT input 40000 accepted={accepted}")


def _stress_candidate_rejects_out_of_range() -> tuple[bool, str]:
    from bmc import verify_candidate_trace
    prog = _forged_program()
    accepted = verify_candidate_trace(prog, _FORGE_INV, [{"X": 40000}])
    return (not accepted, f"candidate INT input 40000 accepted={accepted}")


def _stress_rll_instructions() -> tuple[bool, str]:
    from bmc import compile_plc
    xml = _l5x_rll(
        "C5_RLL_OPS",
        _tag("A", "DINT", "[INPUT] [-100..100]") + _tag("B", "DINT", "[INPUT] [1..10]") + _tag("Q", "DINT")
        + _tag("R", "DINT") + _tag("S", "DINT") + _tag("O1", "BOOL") + _tag("O2", "BOOL"),
        [
            "DIV(A,B,Q);", "MOD(A,B,R);", "CPT(S,(A+B)*2 - A/B);",
            "GRT(A,0)LES(B,5)OTE(O1);", "[GEQ(A,10),LEQ(A,-10),EQU(A,B),NEQ(A,B)]LIM(0,B,5)OTE(O2);",
        ],
    )
    try:
        prog = compile_plc(xml)
    except Exception as exc:  # noqa: BLE001
        return (False, f"{type(exc).__name__}: {exc}")
    return (len(prog.statements) >= 5, f"statements={len(prog.statements)}")


def _stress_div_zero_fault_witness() -> tuple[bool, str]:
    from bmc import check_invariant, compile_plc, replay_trace
    prog = compile_plc(_plcopen("C5_DZ_WIT", [
        ("V", "INT", "0", "[INPUT] [0..10]"), ("P", "INT", "1", "[INPUT] [0..5]"), ("R", "INT", "0", ""),
    ], "R := V / P;"))
    inv = SafetyInvariant("INV-C5-DZW", "SENSOR_SPOOFING", "always true", "R = R")
    try:
        res = check_invariant(prog, inv, max_scans=4)
        ok = res.status == "SAT" and replay_trace(prog, inv, res.trace) and bool(
            getattr(res.trace[-1], "runtime_fault", False))
        return (ok, f"status={res.status}")
    except Exception as exc:  # noqa: BLE001
        return (False, f"{type(exc).__name__}: {exc}")


def _stress_no_false_inductive_proof() -> tuple[bool, str]:
    from bmc import check_invariant, compile_plc
    prog = compile_plc(_plcopen("C5_KIND", [
        ("Flow", "DINT", "0", "[INPUT] [0..2000000000]"), ("Total", "DINT", "0", ""),
    ], "Total := Total + Flow;"))
    inv = SafetyInvariant("INV-C5-KIND", "SETPOINT_MANIPULATION", "never negative", "Total >= 0")
    res = check_invariant(prog, inv, max_scans=1, k_induction=True)
    return (res.verdict != "SAFE_INDUCTIVE", f"verdict={res.verdict}")


STRESS_CHECKS: list[tuple[str, str, Callable[[], tuple[bool, str]]]] = [
    ("C5-S-01", "Integer '/' truncates toward zero in Z3 and concrete replay", _stress_trunc_div),
    ("C5-S-02", "MOD takes the sign of the dividend in Z3 and concrete replay", _stress_mod_sign),
    ("C5-S-03", "Declared integer types carry their IEC bit width and signedness", _stress_type_widths),
    ("C5-S-04", "Replay rejects a forged witness with an out-of-type-range input", _stress_replay_rejects_out_of_range),
    ("C5-S-05", "RLVR oracle rejects candidate inputs outside the declared type", _stress_candidate_rejects_out_of_range),
    ("C5-S-06", "RLL DIV/MOD/CPT/GRT/LES/GEQ/LEQ/EQU/NEQ/LIM compile", _stress_rll_instructions),
    ("C5-S-07", "Reachable division by zero yields a replayable runtime-fault witness", _stress_div_zero_fault_witness),
    ("C5-S-08", "k-induction does not certify a DINT accumulator that can wrap", _stress_no_false_inductive_proof),
]


def evaluate_cycle5_stress() -> dict[str, Any]:
    t0 = time.perf_counter()
    rows = []
    for cid, desc, fn in STRESS_CHECKS:
        try:
            ok, detail = fn()
        except Exception as exc:  # noqa: BLE001
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        rows.append({"id": cid, "description": desc, "passed": bool(ok), "detail": detail})
    failures = [r["id"] for r in rows if not r["passed"]]
    return {
        "total": len(rows),
        "passed": len(rows) - len(failures),
        "failures": failures,
        "rows": rows,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def evaluate_cycle5_bmc(
    *, max_scans: int = 8, adaptive: bool = True, max_adaptive_scans: int = 24, k_induction: bool = True,
) -> dict[str, Any]:
    """Score the Cycle-5 BMC suite; compile/solve/replay errors count as misses, never crash."""
    from bmc import check_invariant, compile_plc, replay_trace

    tp = fp = tn = fn = 0
    errors = false_proofs = inductive = safe_certified = 0
    witness_ok = witness_total = 0
    rows = []
    t0 = time.perf_counter()
    for case in build_cycle5_bmc_suite():
        status = verdict = "ERROR"
        replay_ok: bool | None = None
        detail = ""
        try:
            prog = compile_plc(case.xml_source)
            res = check_invariant(prog, case.invariant, max_scans=max_scans, adaptive=adaptive,
                                  max_adaptive_scans=max_adaptive_scans, k_induction=k_induction)
            status, verdict = res.status, res.verdict
            if res.status == "SAT":
                witness_total += 1
                try:
                    replay_ok = bool(replay_trace(prog, case.invariant, res.trace))
                except Exception as exc:  # noqa: BLE001
                    replay_ok = False
                    detail = f"replay {type(exc).__name__}: {exc}"
                if replay_ok:
                    witness_ok += 1
        except Exception as exc:  # noqa: BLE001
            errors += 1
            detail = f"{type(exc).__name__}: {exc}"
        if verdict == "SAFE_INDUCTIVE":
            inductive += 1
        if case.expected_status == "UNSAT" and status == "UNSAT":
            safe_certified += 1
        detected = status == "SAT" and replay_ok is True
        if case.expected_status == "SAT":
            if detected:
                tp += 1
            else:
                fn += 1
                if verdict == "SAFE_INDUCTIVE":
                    false_proofs += 1
        else:
            if status == "SAT":
                fp += 1
            else:
                tn += 1
        rows.append({
            "id": case.case_id, "category": case.category, "expected": case.expected_status,
            "status": status, "verdict": verdict, "replay": replay_ok, "detail": detail[:160],
        })
    elapsed = (time.perf_counter() - t0) * 1000.0
    pos, neg = tp + fn, fp + tn
    return {
        "total": len(rows), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(100.0 * tp / (tp + fp), 2) if (tp + fp) else 100.0,
        "recall": round(100.0 * tp / pos, 2) if pos else 100.0,
        "fpr": round(100.0 * fp / neg, 2) if neg else 0.0,
        "errors": errors, "false_inductive_proofs": false_proofs,
        "inductive_proofs": inductive, "safe_controls": neg, "safe_certified": safe_certified,
        "witness_verified": witness_ok, "witness_total": witness_total,
        "witness_soundness": round(100.0 * witness_ok / witness_total, 2) if witness_total else 100.0,
        "elapsed_ms": round(elapsed, 2), "rows": rows,
    }


if __name__ == "__main__":
    import json
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    out = {"bmc": evaluate_cycle5_bmc(), "stress": evaluate_cycle5_stress()}
    print(json.dumps(out, indent=2))
