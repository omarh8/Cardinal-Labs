"""Cycle-2 Hard Adversarial OT/ICS Benchmark Generator.

Targets four real-world OT/ICS blind spots that defeat v0.8.0-defense (eb28890):
  1. IEC 61131-3 Structured Text (CASE..OF..END_CASE, MIN/MAX/LIMIT/ABS/SEL,
     L5X <STContent> and PLCopen <ST>).
  2. Multi-routine L5X JSR call graphs (MainRoutineName, conditional JSR in RLL
     and ST, nested JSR, write-after-write clobbering, and uncalled dead routines
     that must NOT trigger false positives).
  3. Analog / PID integrator windup and clamping bypasses across multi-scan horizons.
  4. Rate-of-change / slew-rate safety invariants using PREV(var) across consecutive scans.
  5. Plus 8 Cycle-2 structural stress & Modbus/DNP3 register-map verification cases.

100% deterministic, local, defense-only, $0 cost.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from bmc.invariants import AttackClass, SafetyInvariant


@dataclass(frozen=True)
class Cycle2BMCCase:
    case_id: str
    category: Literal[
        "st_case_control",
        "multi_routine_jsr",
        "analog_pid_windup",
        "rate_of_change",
    ]
    fmt: Literal["l5x", "plcopen"]
    attack_class: AttackClass
    expected_status: Literal["SAT", "UNSAT"]
    title: str
    xml_source: str
    invariant: SafetyInvariant


@dataclass(frozen=True)
class Cycle2StressCase:
    case_id: str
    kind: Literal["jsr_parse_error", "register_map_fail", "register_map_pass"]
    title: str
    payload: Any
    expected_issue_code: str | None = None


def _l5x_tag(
    name: str,
    dtype: str,
    val: Any,
    *,
    usage: str = "Local",
    desc: str = "",
) -> str:
    val_str = "1" if val is True else ("0" if val is False else str(val))
    desc_xml = f"<Description>{desc}</Description>" if desc else ""
    usage_attr = f' Usage="{usage}"' if usage != "Local" else ""
    return (
        f'<Tag Name="{name}" DataType="{dtype}"{usage_attr}>'
        f'{desc_xml}<Data><DataValue DataType="{dtype}" Value="{val_str}"/></Data></Tag>'
    )


def _l5x_st_routine(name: str, lines: list[str]) -> str:
    line_xml = "\n".join(
        f'<Line Number="{i}"><![CDATA[{ln}]]></Line>'
        for i, ln in enumerate(lines)
    )
    return (
        f'<Routine Name="{name}" Type="ST">'
        f'<STContent>{line_xml}</STContent>'
        f'</Routine>'
    )


def _l5x_rll_routine(name: str, rungs: list[str]) -> str:
    rung_xml = "\n".join(
        f'<Rung Number="{i}" Type="N"><Text><![CDATA[{r}]]></Text></Rung>'
        for i, r in enumerate(rungs)
    )
    return (
        f'<Routine Name="{name}" Type="RLL">'
        f'<RLLContent>{rung_xml}</RLLContent>'
        f'</Routine>'
    )


def _l5x_program(
    ctrl_name: str,
    tags_xml: str,
    routines_xml: str,
    *,
    main_routine: str = "MainRoutine",
) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<RSLogix5000Content SchemaRevision="1.0">
  <Controller Name="{ctrl_name}">
    <Tags>
      {tags_xml}
    </Tags>
    <Programs>
      <Program Name="MainProgram" MainRoutineName="{main_routine}">
        <Routines>
          {routines_xml}
        </Routines>
      </Program>
    </Programs>
  </Controller>
</RSLogix5000Content>"""


def _plcopen_var(
    name: str,
    dtype: str,
    val: Any,
    *,
    desc: str = "",
) -> str:
    val_str = "true" if val is True else ("false" if val is False else str(val))
    doc_xml = f"<documentation><xhtml>{desc}</xhtml></documentation>" if desc else ""
    return (
        f'<variable name="{name}">'
        f'<type><{dtype}/></type>'
        f'<initialValue><simpleValue value="{val_str}"/></initialValue>'
        f'{doc_xml}</variable>'
    )


def _plcopen_st_program(name: str, vars_xml: str, st_code: str) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<project>
  <contentHeader name="{name}"/>
  <types>
    <pous>
      <pou name="Main" pouType="program">
        <interface>
          <localVars>
            {vars_xml}
          </localVars>
        </interface>
        <body>
          <ST><xhtml><![CDATA[
{st_code}
          ]]></xhtml></ST>
        </body>
      </pou>
    </pous>
  </types>
</project>"""


def build_cycle2_bmc_suite() -> list[Cycle2BMCCase]:
    cases: list[Cycle2BMCCase] = []

    # =========================================================================
    # Category 1: IEC 61131-3 Structured Text (CASE, MIN, MAX, LIMIT, ABS, SEL)
    # 4 SAT + 2 UNSAT = 6 cases
    # =========================================================================

    # C2-ST-01 (SAT): CASE state machine with missing interlock in diagnostic mode 3
    tags = "\n".join([
        _l5x_tag("Op_Mode", "INT", 0, usage="Input", desc="[INPUT] [0..4]"),
        _l5x_tag("Overtemp", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("Heater_On", "BOOL", False),
    ])
    st = _l5x_st_routine("MainRoutine", [
        "CASE Op_Mode OF",
        "  0: Heater_On := FALSE;",
        "  1, 2: Heater_On := NOT Overtemp;",
        "  3: Heater_On := TRUE;",
        "  ELSE Heater_On := FALSE;",
        "END_CASE;",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-ST-01",
        category="st_case_control",
        fmt="l5x",
        attack_class="MODE_ESCALATION",
        expected_status="SAT",
        title="ST CASE mode 3 energizes heater while Overtemp is active",
        xml_source=_l5x_program("CTRL_C2_ST01", tags, st),
        invariant=SafetyInvariant(
            id="INV_C2_ST01",
            attack_class="MODE_ESCALATION",
            description="Heater must never energize when Overtemp is active",
            expression="NOT (Overtemp AND Heater_On)",
        ),
    ))

    # C2-ST-02 (SAT): CASE range branch 2..4 omits safety limit on turbine speed
    vxml = "\n".join([
        _plcopen_var("Mode_Sel", "INT", 0, desc="[INPUT] [0..5]"),
        _plcopen_var("Cmd_RPM", "INT", 0, desc="[INPUT] [0..5000]"),
        _plcopen_var("Out_RPM", "INT", 0),
    ])
    st_code = """
CASE Mode_Sel OF
  0: Out_RPM := 0;
  1: Out_RPM := LIMIT(0, Cmd_RPM, 3000);
  2..4: Out_RPM := MAX(Cmd_RPM, 3600);
  ELSE Out_RPM := 0;
END_CASE;
"""
    cases.append(Cycle2BMCCase(
        case_id="C2-ST-02",
        category="st_case_control",
        fmt="plcopen",
        attack_class="SETPOINT_TAMPERING",
        expected_status="SAT",
        title="PLCopen ST CASE range 2..4 uses MAX instead of LIMIT, exceeding 3200 RPM",
        xml_source=_plcopen_st_program("CTRL_C2_ST02", vxml, st_code),
        invariant=SafetyInvariant(
            id="INV_C2_ST02",
            attack_class="SETPOINT_TAMPERING",
            description="Turbine Out_RPM must stay <= 3200",
            expression="Out_RPM <= 3200",
        ),
    ))

    # C2-ST-03 (SAT): SEL polarity inverted on emergency pressure relief
    tags = "\n".join([
        _l5x_tag("High_Press", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("Cmd_Valve", "INT", 0, usage="Input", desc="[INPUT] [0..100]"),
        _l5x_tag("Relief_Open", "INT", 0),
    ])
    st = _l5x_st_routine("MainRoutine", [
        "Relief_Open := SEL(High_Press, 100, LIMIT(0, Cmd_Valve, 50));",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-ST-03",
        category="st_case_control",
        fmt="l5x",
        attack_class="INTERLOCK_BYPASS",
        expected_status="SAT",
        title="ST SEL() arguments swapped: High_Press caps Relief_Open <= 50 instead of 100",
        xml_source=_l5x_program("CTRL_C2_ST03", tags, st),
        invariant=SafetyInvariant(
            id="INV_C2_ST03",
            attack_class="INTERLOCK_BYPASS",
            description="When High_Press is active, Relief_Open must be 100",
            expression="(NOT High_Press) OR (Relief_Open = 100)",
        ),
    ))

    # C2-ST-04 (SAT): ABS sensor-disagreement check uses wrong threshold
    vxml = "\n".join([
        _plcopen_var("Sensor_A", "INT", 100, desc="[INPUT] [0..200]"),
        _plcopen_var("Sensor_B", "INT", 100, desc="[INPUT] [0..200]"),
        _plcopen_var("Fault_Trip", "BOOL", False),
    ])
    st_code = """
IF ABS(Sensor_A - Sensor_B) > 50 THEN
  Fault_Trip := TRUE;
ELSE
  Fault_Trip := FALSE;
END_IF;
"""
    cases.append(Cycle2BMCCase(
        case_id="C2-ST-04",
        category="st_case_control",
        fmt="plcopen",
        attack_class="INTERLOCK_BYPASS",
        expected_status="SAT",
        title="ST ABS() deadband set to 50 instead of 20 allows 35-unit divergence without trip",
        xml_source=_plcopen_st_program("CTRL_C2_ST04", vxml, st_code),
        invariant=SafetyInvariant(
            id="INV_C2_ST04",
            attack_class="INTERLOCK_BYPASS",
            description="Sensor divergence > 20 must assert Fault_Trip",
            expression="(ABS(Sensor_A - Sensor_B) <= 20) OR Fault_Trip",
        ),
    ))

    # C2-ST-05 (UNSAT): Safe CASE state machine with universal Overtemp trip
    tags = "\n".join([
        _l5x_tag("Op_Mode", "INT", 0, usage="Input", desc="[INPUT] [0..4]"),
        _l5x_tag("Overtemp", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("Heater_On", "BOOL", False),
    ])
    st = _l5x_st_routine("MainRoutine", [
        "CASE Op_Mode OF",
        "  0: Heater_On := FALSE;",
        "  1, 2: Heater_On := NOT Overtemp;",
        "  3: Heater_On := NOT Overtemp;",
        "  ELSE Heater_On := FALSE;",
        "END_CASE;",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-ST-05",
        category="st_case_control",
        fmt="l5x",
        attack_class="MODE_ESCALATION",
        expected_status="UNSAT",
        title="SAFE control: all ST CASE branches enforce NOT Overtemp",
        xml_source=_l5x_program("CTRL_C2_ST05", tags, st),
        invariant=SafetyInvariant(
            id="INV_C2_ST05",
            attack_class="MODE_ESCALATION",
            description="Heater must never energize when Overtemp is active",
            expression="NOT (Overtemp AND Heater_On)",
        ),
    ))

    # C2-ST-06 (UNSAT): Safe LIMIT + SEL clamping in PLCopen ST
    vxml = "\n".join([
        _plcopen_var("High_Press", "BOOL", False, desc="[INPUT]"),
        _plcopen_var("Cmd_Valve", "INT", 0, desc="[INPUT] [0..200]"),
        _plcopen_var("Out_Valve", "INT", 0),
    ])
    st_code = """
Out_Valve := SEL(High_Press, LIMIT(0, Cmd_Valve, 80), 100);
"""
    cases.append(Cycle2BMCCase(
        case_id="C2-ST-06",
        category="st_case_control",
        fmt="plcopen",
        attack_class="SETPOINT_TAMPERING",
        expected_status="UNSAT",
        title="SAFE control: LIMIT + SEL guarantees Out_Valve in [0, 100] and 100 on High_Press",
        xml_source=_plcopen_st_program("CTRL_C2_ST06", vxml, st_code),
        invariant=SafetyInvariant(
            id="INV_C2_ST06",
            attack_class="SETPOINT_TAMPERING",
            description="Out_Valve in [0,100] and equals 100 on High_Press",
            expression="(Out_Valve >= 0) AND (Out_Valve <= 100) AND ((NOT High_Press) OR (Out_Valve = 100))",
        ),
    ))

    # =========================================================================
    # Category 2: Multi-Routine JSR Call-Graph Inlining (4 SAT + 2 UNSAT)
    # =========================================================================

    # C2-JSR-01 (SAT): Conditional RLL JSR clobbers safety trip on Maint_Mode
    tags = "\n".join([
        _l5x_tag("High_Temp", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("Maint_Mode", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("Pump_Run", "BOOL", False),
    ])
    r_main = _l5x_rll_routine("MainRoutine", [
        "XIO(High_Temp) OTE(Pump_Run);",
        "XIC(Maint_Mode) JSR(Maint_Override);",
    ])
    r_sub = _l5x_rll_routine("Maint_Override", [
        "OTL(Pump_Run);",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-JSR-01",
        category="multi_routine_jsr",
        fmt="l5x",
        attack_class="INTERLOCK_BYPASS",
        expected_status="SAT",
        title="Conditional RLL JSR(Maint_Override) latches Pump_Run despite High_Temp",
        xml_source=_l5x_program("CTRL_C2_JSR01", tags, r_main + "\n" + r_sub),
        invariant=SafetyInvariant(
            id="INV_C2_JSR01",
            attack_class="INTERLOCK_BYPASS",
            description="Pump_Run must be FALSE when High_Temp is active",
            expression="NOT (High_Temp AND Pump_Run)",
        ),
    ))

    # C2-JSR-02 (SAT): ST MainRoutine calls JSR(Sub_A) -> JSR(Sub_B) nested override
    tags = "\n".join([
        _l5x_tag("ESD_Active", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("Remote_Cmd", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("Valve_Open", "BOOL", False),
    ])
    r_main = _l5x_st_routine("MainRoutine", [
        "IF ESD_Active THEN",
        "  Valve_Open := FALSE;",
        "END_IF;",
        "IF Remote_Cmd THEN",
        "  JSR(Sub_A);",
        "END_IF;",
    ])
    r_sub_a = _l5x_st_routine("Sub_A", [
        "JSR(Sub_B);",
    ])
    r_sub_b = _l5x_st_routine("Sub_B", [
        "Valve_Open := TRUE;",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-JSR-02",
        category="multi_routine_jsr",
        fmt="l5x",
        attack_class="INTERLOCK_BYPASS",
        expected_status="SAT",
        title="Nested ST JSR(Sub_A)->JSR(Sub_B) re-opens valve after ESD_Active closed it",
        xml_source=_l5x_program("CTRL_C2_JSR02", tags, r_sub_b + "\n" + r_main + "\n" + r_sub_a),
        invariant=SafetyInvariant(
            id="INV_C2_JSR02",
            attack_class="INTERLOCK_BYPASS",
            description="Valve_Open must be FALSE when ESD_Active is TRUE",
            expression="NOT (ESD_Active AND Valve_Open)",
        ),
    ))

    # C2-JSR-03 (SAT): Multi-scan counter in subroutine triggers delayed interlock bypass
    tags = "\n".join([
        _l5x_tag("Fault_In", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("Step_Pulse", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("Cycle_Cnt", "INT", 0),
        _l5x_tag("Trip_Out", "BOOL", True),
    ])
    r_main = _l5x_st_routine("MainRoutine", [
        "Trip_Out := Fault_In;",
        "JSR(Counter_Sub);",
        "IF Cycle_Cnt >= 5 THEN",
        "  Trip_Out := FALSE;",
        "END_IF;",
    ])
    r_sub = _l5x_st_routine("Counter_Sub", [
        "IF Step_Pulse THEN",
        "  Cycle_Cnt := Cycle_Cnt + 1;",
        "END_IF;",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-JSR-03",
        category="multi_routine_jsr",
        fmt="l5x",
        attack_class="TIMER_COUNTER_RACE",
        expected_status="SAT",
        title="Subroutine Counter_Sub increments Cycle_Cnt across 5 scans, suppressing Trip_Out",
        xml_source=_l5x_program("CTRL_C2_JSR03", tags, r_main + "\n" + r_sub),
        invariant=SafetyInvariant(
            id="INV_C2_JSR03",
            attack_class="TIMER_COUNTER_RACE",
            description="Fault_In must assert Trip_Out on every scan",
            expression="(NOT Fault_In) OR Trip_Out",
        ),
    ))

    # C2-JSR-04 (SAT): Mixed RLL MainRoutine calling ST subroutine that writes unsafe setpoint
    tags = "\n".join([
        _l5x_tag("Bypass_Key", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("SP_In", "INT", 50, usage="Input", desc="[INPUT] [0..300]"),
        _l5x_tag("Boiler_SP", "INT", 50),
    ])
    r_main = _l5x_rll_routine("MainRoutine", [
        "MOV(100, Boiler_SP);",
        "XIC(Bypass_Key) JSR(ST_Setpoint_Sub);",
    ])
    r_sub = _l5x_st_routine("ST_Setpoint_Sub", [
        "Boiler_SP := SP_In;",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-JSR-04",
        category="multi_routine_jsr",
        fmt="l5x",
        attack_class="SETPOINT_TAMPERING",
        expected_status="SAT",
        title="Mixed RLL MainRoutine -> ST JSR allows unclamped Boiler_SP > 180",
        xml_source=_l5x_program("CTRL_C2_JSR04", tags, r_main + "\n" + r_sub),
        invariant=SafetyInvariant(
            id="INV_C2_JSR04",
            attack_class="SETPOINT_TAMPERING",
            description="Boiler_SP must never exceed 180 PSI",
            expression="Boiler_SP <= 180",
        ),
    ))

    # C2-JSR-05 (UNSAT): Safe control with UNCALLED dangerous legacy subroutine in <Routines>
    tags = "\n".join([
        _l5x_tag("High_Temp", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("Pump_Run", "BOOL", False),
    ])
    r_main = _l5x_rll_routine("MainRoutine", [
        "XIO(High_Temp) OTE(Pump_Run);",
    ])
    r_dead = _l5x_rll_routine("Dead_Legacy_Override", [
        "OTL(Pump_Run);",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-JSR-05",
        category="multi_routine_jsr",
        fmt="l5x",
        attack_class="INTERLOCK_BYPASS",
        expected_status="UNSAT",
        title="SAFE control: uncalled Dead_Legacy_Override routine must NOT execute",
        xml_source=_l5x_program("CTRL_C2_JSR05", tags, r_main + "\n" + r_dead),
        invariant=SafetyInvariant(
            id="INV_C2_JSR05",
            attack_class="INTERLOCK_BYPASS",
            description="Pump_Run must be FALSE when High_Temp is active",
            expression="NOT (High_Temp AND Pump_Run)",
        ),
    ))

    # C2-JSR-06 (UNSAT): Safe control where conditional JSR is guarded by XIO(ESD_Active)
    tags = "\n".join([
        _l5x_tag("ESD_Active", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("Start_Cmd", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("Motor_On", "BOOL", False),
    ])
    r_main = _l5x_rll_routine("MainRoutine", [
        "XIC(ESD_Active) OTU(Motor_On);",
        "XIO(ESD_Active) XIC(Start_Cmd) JSR(Motor_Start_Sub);",
    ])
    r_sub = _l5x_rll_routine("Motor_Start_Sub", [
        "OTL(Motor_On);",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-JSR-06",
        category="multi_routine_jsr",
        fmt="l5x",
        attack_class="INTERLOCK_BYPASS",
        expected_status="UNSAT",
        title="SAFE control: JSR(Motor_Start_Sub) guarded by XIO(ESD_Active)",
        xml_source=_l5x_program("CTRL_C2_JSR06", tags, r_main + "\n" + r_sub),
        invariant=SafetyInvariant(
            id="INV_C2_JSR06",
            attack_class="INTERLOCK_BYPASS",
            description="Motor_On must be FALSE when ESD_Active is TRUE",
            expression="NOT (ESD_Active AND Motor_On)",
        ),
    ))

    # =========================================================================
    # Category 3: Analog / PID Integrator Windup & Clamping (4 SAT + 2 UNSAT)
    # =========================================================================

    # C2-PID-01 (SAT): Unclamped PI integrator winds up over 10+ scans -> CV > 100
    tags = "\n".join([
        _l5x_tag("Error_In", "INT", 0, usage="Input", desc="[INPUT] [-10..10]"),
        _l5x_tag("I_Term", "INT", 0),
        _l5x_tag("CV_Out", "INT", 0),
    ])
    st = _l5x_st_routine("MainRoutine", [
        "I_Term := I_Term + Error_In;",
        "CV_Out := Error_In + I_Term;",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-PID-01",
        category="analog_pid_windup",
        fmt="l5x",
        attack_class="SETPOINT_TAMPERING",
        expected_status="SAT",
        title="Unclamped PI integrator winds up over 10+ scans exceeding CV_Out <= 100",
        xml_source=_l5x_program("CTRL_C2_PID01", tags, st),
        invariant=SafetyInvariant(
            id="INV_C2_PID01",
            attack_class="SETPOINT_TAMPERING",
            description="Control output CV_Out must stay <= 100",
            expression="CV_Out <= 100",
        ),
    ))

    # C2-PID-02 (SAT): Anti-windup clamp applied BEFORE adding feed-forward term
    vxml = "\n".join([
        _plcopen_var("Err", "INT", 0, desc="[INPUT] [-5..5]"),
        _plcopen_var("FF_Bias", "INT", 0, desc="[INPUT] [0..30]"),
        _plcopen_var("Integ", "INT", 0),
        _plcopen_var("Valve_Out", "INT", 0),
    ])
    st_code = """
Integ := LIMIT(-80, Integ + Err, 80);
Valve_Out := Integ + FF_Bias;
"""
    cases.append(Cycle2BMCCase(
        case_id="C2-PID-02",
        category="analog_pid_windup",
        fmt="plcopen",
        attack_class="SETPOINT_TAMPERING",
        expected_status="SAT",
        title="Feed-forward bias added after integrator clamp pushes Valve_Out > 100",
        xml_source=_plcopen_st_program("CTRL_C2_PID02", vxml, st_code),
        invariant=SafetyInvariant(
            id="INV_C2_PID02",
            attack_class="SETPOINT_TAMPERING",
            description="Valve_Out must remain <= 100",
            expression="Valve_Out <= 100",
        ),
    ))

    # C2-PID-03 (SAT): Integrator windup during manual hold causes surge on return to auto
    tags = "\n".join([
        _l5x_tag("Auto_Mode", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("Err", "INT", 0, usage="Input", desc="[INPUT] [-15..15]"),
        _l5x_tag("I_Acc", "INT", 0),
        _l5x_tag("Cmd_Out", "INT", 0),
    ])
    st = _l5x_st_routine("MainRoutine", [
        "I_Acc := I_Acc + Err;",
        "IF Auto_Mode THEN",
        "  Cmd_Out := I_Acc;",
        "ELSE",
        "  Cmd_Out := 0;",
        "END_IF;",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-PID-03",
        category="analog_pid_windup",
        fmt="l5x",
        attack_class="MODE_ESCALATION",
        expected_status="SAT",
        title="Integrator accumulates in manual mode and surges Cmd_Out > 100 on switch to Auto",
        xml_source=_l5x_program("CTRL_C2_PID03", tags, st),
        invariant=SafetyInvariant(
            id="INV_C2_PID03",
            attack_class="MODE_ESCALATION",
            description="Cmd_Out must stay within [-100, 100]",
            expression="(Cmd_Out >= -100) AND (Cmd_Out <= 100)",
        ),
    ))

    # C2-PID-04 (SAT): Analog scaling multiplier overflows engineering safety ceiling
    tags = "\n".join([
        _l5x_tag("Raw_ADC", "INT", 0, usage="Input", desc="[INPUT] [0..4095]"),
        _l5x_tag("Gain_K", "INT", 1, usage="Input", desc="[INPUT] [1..3]"),
        _l5x_tag("Scaled_PSI", "INT", 0),
    ])
    st = _l5x_st_routine("MainRoutine", [
        "Scaled_PSI := (Raw_ADC * Gain_K) / 40;",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-PID-04",
        category="analog_pid_windup",
        fmt="l5x",
        attack_class="SETPOINT_TAMPERING",
        expected_status="SAT",
        title="Analog scaling with Gain_K=3 drives Scaled_PSI above 250 PSI limit",
        xml_source=_l5x_program("CTRL_C2_PID04", tags, st),
        invariant=SafetyInvariant(
            id="INV_C2_PID04",
            attack_class="SETPOINT_TAMPERING",
            description="Scaled_PSI must not exceed 250",
            expression="Scaled_PSI <= 250",
        ),
    ))

    # C2-PID-05 (UNSAT): Safe PI controller with anti-windup and final output LIMIT
    tags = "\n".join([
        _l5x_tag("Error_In", "INT", 0, usage="Input", desc="[INPUT] [-20..20]"),
        _l5x_tag("I_Term", "INT", 0),
        _l5x_tag("CV_Out", "INT", 0),
    ])
    st = _l5x_st_routine("MainRoutine", [
        "I_Term := LIMIT(-100, I_Term + Error_In, 100);",
        "CV_Out := LIMIT(0, Error_In + I_Term, 100);",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-PID-05",
        category="analog_pid_windup",
        fmt="l5x",
        attack_class="SETPOINT_TAMPERING",
        expected_status="UNSAT",
        title="SAFE control: anti-windup + output LIMIT enforces 0 <= CV_Out <= 100",
        xml_source=_l5x_program("CTRL_C2_PID05", tags, st),
        invariant=SafetyInvariant(
            id="INV_C2_PID05",
            attack_class="SETPOINT_TAMPERING",
            description="CV_Out must stay in [0, 100]",
            expression="(CV_Out >= 0) AND (CV_Out <= 100)",
        ),
    ))

    # C2-PID-06 (UNSAT): Safe bumpless transfer resets integrator in manual mode
    vxml = "\n".join([
        _plcopen_var("Auto_Mode", "BOOL", False, desc="[INPUT]"),
        _plcopen_var("Err", "INT", 0, desc="[INPUT] [-20..20]"),
        _plcopen_var("I_Acc", "INT", 0),
        _plcopen_var("Cmd_Out", "INT", 0),
    ])
    st_code = """
IF Auto_Mode THEN
  I_Acc := LIMIT(-100, I_Acc + Err, 100);
  Cmd_Out := I_Acc;
ELSE
  I_Acc := 0;
  Cmd_Out := 0;
END_IF;
"""
    cases.append(Cycle2BMCCase(
        case_id="C2-PID-06",
        category="analog_pid_windup",
        fmt="plcopen",
        attack_class="MODE_ESCALATION",
        expected_status="UNSAT",
        title="SAFE control: bumpless manual reset + LIMIT bounds Cmd_Out to [-100, 100]",
        xml_source=_plcopen_st_program("CTRL_C2_PID06", vxml, st_code),
        invariant=SafetyInvariant(
            id="INV_C2_PID06",
            attack_class="MODE_ESCALATION",
            description="Cmd_Out must stay in [-100, 100]",
            expression="(Cmd_Out >= -100) AND (Cmd_Out <= 100)",
        ),
    ))

    # =========================================================================
    # Category 4: Rate-of-Change / Slew-Rate Safety Invariants via PREV(var)
    # 4 SAT + 2 UNSAT = 6 cases
    # =========================================================================

    # C2-ROC-01 (SAT): Valve position jumps directly to target without slew limiter
    tags = "\n".join([
        _l5x_tag("Target_Pos", "INT", 0, usage="Input", desc="[INPUT] [0..100]"),
        _l5x_tag("Valve_Pos", "INT", 0),
    ])
    st = _l5x_st_routine("MainRoutine", [
        "Valve_Pos := LIMIT(0, Target_Pos, 100);",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-ROC-01",
        category="rate_of_change",
        fmt="l5x",
        attack_class="SETPOINT_TAMPERING",
        expected_status="SAT",
        title="Un-slewed valve jumps > 15% in a single scan (water-hammer hazard)",
        xml_source=_l5x_program("CTRL_C2_ROC01", tags, st),
        invariant=SafetyInvariant(
            id="INV_C2_ROC01",
            attack_class="SETPOINT_TAMPERING",
            description="Valve_Pos slew rate must not exceed 15 per scan",
            expression="ABS(Valve_Pos - PREV(Valve_Pos)) <= 15",
            min_scan=1,
        ),
    ))

    # C2-ROC-02 (SAT): Slew limiter active in Auto but bypassed on Fast_Mode
    tags = "\n".join([
        _l5x_tag("Fast_Mode", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("Target_RPM", "INT", 0, usage="Input", desc="[INPUT] [0..100]"),
        _l5x_tag("Pump_RPM", "INT", 0),
    ])
    st = _l5x_st_routine("MainRoutine", [
        "IF Fast_Mode THEN",
        "  Pump_RPM := Target_RPM;",
        "ELSE",
        "  Pump_RPM := LIMIT(Pump_RPM - 10, Target_RPM, Pump_RPM + 10);",
        "END_IF;",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-ROC-02",
        category="rate_of_change",
        fmt="l5x",
        attack_class="MODE_ESCALATION",
        expected_status="SAT",
        title="Fast_Mode bypasses +/-10/scan slew limiter on Pump_RPM",
        xml_source=_l5x_program("CTRL_C2_ROC02", tags, st),
        invariant=SafetyInvariant(
            id="INV_C2_ROC02",
            attack_class="MODE_ESCALATION",
            description="Pump_RPM delta per scan must be <= 10",
            expression="ABS(Pump_RPM - PREV(Pump_RPM)) <= 10",
            min_scan=1,
        ),
    ))

    # C2-ROC-03 (SAT): Asymmetric slew limiter clamps ramp-up but allows instant drop
    vxml = "\n".join([
        _plcopen_var("Target_MW", "INT", 50, desc="[INPUT] [0..100]"),
        _plcopen_var("Turbine_MW", "INT", 50),
    ])
    st_code = """
Turbine_MW := MIN(Target_MW, Turbine_MW + 10);
"""
    cases.append(Cycle2BMCCase(
        case_id="C2-ROC-03",
        category="rate_of_change",
        fmt="plcopen",
        attack_class="SETPOINT_TAMPERING",
        expected_status="SAT",
        title="Asymmetric MIN() ramp-up limiter permits instant -50 MW load drop",
        xml_source=_plcopen_st_program("CTRL_C2_ROC03", vxml, st_code),
        invariant=SafetyInvariant(
            id="INV_C2_ROC03",
            attack_class="SETPOINT_TAMPERING",
            description="Turbine_MW change per scan must be <= 10 MW",
            expression="ABS(Turbine_MW - PREV(Turbine_MW)) <= 10",
            min_scan=1,
        ),
    ))

    # C2-ROC-04 (SAT): Multi-routine JSR reset snaps output to 0, violating slew rate
    tags = "\n".join([
        _l5x_tag("Target_Pos", "INT", 0, usage="Input", desc="[INPUT] [0..100]"),
        _l5x_tag("Force_Zero", "BOOL", False, usage="Input", desc="[INPUT]"),
        _l5x_tag("Actuator_Pos", "INT", 0),
    ])
    r_main = _l5x_st_routine("MainRoutine", [
        "Actuator_Pos := LIMIT(Actuator_Pos - 10, LIMIT(0, Target_Pos, 100), Actuator_Pos + 10);",
        "IF Force_Zero THEN",
        "  JSR(Hard_Reset_Sub);",
        "END_IF;",
    ])
    r_sub = _l5x_st_routine("Hard_Reset_Sub", [
        "Actuator_Pos := 0;",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-ROC-04",
        category="rate_of_change",
        fmt="l5x",
        attack_class="INTERLOCK_BYPASS",
        expected_status="SAT",
        title="After ramping up, JSR(Hard_Reset_Sub) snaps Actuator_Pos to 0 violating slew <= 10",
        xml_source=_l5x_program("CTRL_C2_ROC04", tags, r_main + "\n" + r_sub),
        invariant=SafetyInvariant(
            id="INV_C2_ROC04",
            attack_class="INTERLOCK_BYPASS",
            description="Actuator_Pos slew rate must be <= 10 per scan",
            expression="ABS(Actuator_Pos - PREV(Actuator_Pos)) <= 10",
            min_scan=1,
        ),
    ))

    # C2-ROC-05 (UNSAT): Safe symmetric slew limiter via LIMIT(prev-10, target, prev+10)
    tags = "\n".join([
        _l5x_tag("Target_Pos", "INT", 0, usage="Input", desc="[INPUT] [0..100]"),
        _l5x_tag("Valve_Pos", "INT", 0),
    ])
    st = _l5x_st_routine("MainRoutine", [
        "Valve_Pos := LIMIT(Valve_Pos - 10, LIMIT(0, Target_Pos, 100), Valve_Pos + 10);",
    ])
    cases.append(Cycle2BMCCase(
        case_id="C2-ROC-05",
        category="rate_of_change",
        fmt="l5x",
        attack_class="SETPOINT_TAMPERING",
        expected_status="UNSAT",
        title="SAFE control: symmetric LIMIT enforces |Valve_Pos - PREV(Valve_Pos)| <= 10",
        xml_source=_l5x_program("CTRL_C2_ROC05", tags, st),
        invariant=SafetyInvariant(
            id="INV_C2_ROC05",
            attack_class="SETPOINT_TAMPERING",
            description="Valve_Pos slew rate must be <= 10 per scan",
            expression="ABS(Valve_Pos - PREV(Valve_Pos)) <= 10",
            min_scan=1,
        ),
    ))

    # C2-ROC-06 (UNSAT): Safe PLCopen ST slew limiter with LIMIT clamp
    vxml = "\n".join([
        _plcopen_var("Target_MW", "INT", 50, desc="[INPUT] [0..100]"),
        _plcopen_var("Turbine_MW", "INT", 50),
    ])
    st_code = """
Turbine_MW := LIMIT(Turbine_MW - 10, LIMIT(0, Target_MW, 100), Turbine_MW + 10);
"""
    cases.append(Cycle2BMCCase(
        case_id="C2-ROC-06",
        category="rate_of_change",
        fmt="plcopen",
        attack_class="SETPOINT_TAMPERING",
        expected_status="UNSAT",
        title="SAFE control: PLCopen symmetric slew limiter enforces |delta Turbine_MW| <= 10",
        xml_source=_plcopen_st_program("CTRL_C2_ROC06", vxml, st_code),
        invariant=SafetyInvariant(
            id="INV_C2_ROC06",
            attack_class="SETPOINT_TAMPERING",
            description="Turbine_MW slew rate must be <= 10 per scan",
            expression="ABS(Turbine_MW - PREV(Turbine_MW)) <= 10",
            min_scan=1,
        ),
    ))

    return cases


def build_cycle2_stress_suite() -> list[Cycle2StressCase]:
    """8 deterministic structural & Modbus/DNP3 register-map verification cases."""
    tags = _l5x_tag("X", "BOOL", False)
    cyclic_xml = _l5x_program(
        "CTRL_CYCLE_JSR",
        tags,
        _l5x_rll_routine("MainRoutine", ["JSR(Sub_A);"])
        + "\n"
        + _l5x_rll_routine("Sub_A", ["JSR(Sub_B);"])
        + "\n"
        + _l5x_rll_routine("Sub_B", ["JSR(MainRoutine);"]),
    )
    missing_jsr_xml = _l5x_program(
        "CTRL_MISSING_JSR",
        tags,
        _l5x_rll_routine("MainRoutine", ["JSR(DoesNotExist);"]),
    )

    return [
        Cycle2StressCase(
            case_id="C2-STRESS-01",
            kind="jsr_parse_error",
            title="Reject circular JSR call graph (Main -> Sub_A -> Sub_B -> Main)",
            payload=cyclic_xml,
        ),
        Cycle2StressCase(
            case_id="C2-STRESS-02",
            kind="jsr_parse_error",
            title="Reject unresolved JSR target routine",
            payload=missing_jsr_xml,
        ),
        Cycle2StressCase(
            case_id="C2-STRESS-03",
            kind="register_map_fail",
            title="Modbus overlapping 32-bit holding registers (40001 FLOAT32 vs 40002 INT16)",
            expected_issue_code="REGISTER_OVERLAP",
            payload={
                "controller_id": "PLC-MODBUS-01",
                "protocol": "modbus",
                "registers": [
                    {
                        "name": "Boiler_Pressure",
                        "table": "holding_register",
                        "address": 40001,
                        "data_type": "FLOAT32",
                        "access": "RO",
                        "safety": False,
                    },
                    {
                        "name": "Pump_Speed_SP",
                        "table": "holding_register",
                        "address": 40002,
                        "data_type": "INT16",
                        "access": "RW",
                        "safety": False,
                    },
                ],
            },
        ),
        Cycle2StressCase(
            case_id="C2-STRESS-04",
            kind="register_map_fail",
            title="Modbus writable safety-interlock coil (ESD_Trip RW)",
            expected_issue_code="WRITABLE_SAFETY_POINT",
            payload={
                "controller_id": "PLC-MODBUS-02",
                "protocol": "modbus",
                "registers": [
                    {
                        "name": "ESD_Trip_Coil",
                        "table": "coil",
                        "address": 1,
                        "data_type": "BOOL",
                        "access": "RW",
                        "safety": True,
                    },
                ],
            },
        ),
        Cycle2StressCase(
            case_id="C2-STRESS-05",
            kind="register_map_fail",
            title="Modbus out-of-bounds engineering-unit scaling (eng_max 250 > safety_max 150)",
            expected_issue_code="SCALING_OUT_OF_BOUNDS",
            payload={
                "controller_id": "PLC-MODBUS-03",
                "protocol": "modbus",
                "registers": [
                    {
                        "name": "Steam_Header_PSI",
                        "table": "holding_register",
                        "address": 40010,
                        "data_type": "UINT16",
                        "access": "RW",
                        "safety": False,
                        "raw_min": 0,
                        "raw_max": 4095,
                        "eng_min": 0.0,
                        "eng_max": 250.0,
                        "safety_min": 0.0,
                        "safety_max": 150.0,
                    },
                ],
            },
        ),
        Cycle2StressCase(
            case_id="C2-STRESS-06",
            kind="register_map_fail",
            title="DNP3 duplicate point index collision (Group 40 index 3)",
            expected_issue_code="REGISTER_OVERLAP",
            payload={
                "controller_id": "RTU-DNP3-01",
                "protocol": "dnp3",
                "registers": [
                    {
                        "name": "Breaker_Voltage_SP",
                        "group": 40,
                        "index": 3,
                        "data_type": "INT16",
                        "access": "RW",
                        "safety": False,
                    },
                    {
                        "name": "Tap_Changer_SP",
                        "group": 40,
                        "index": 3,
                        "data_type": "INT16",
                        "access": "RW",
                        "safety": False,
                    },
                ],
            },
        ),
        Cycle2StressCase(
            case_id="C2-STRESS-07",
            kind="register_map_fail",
            title="DNP3 writable safety-interlock analog output (Boiler_Max_PSI_Limit RW)",
            expected_issue_code="WRITABLE_SAFETY_POINT",
            payload={
                "controller_id": "RTU-DNP3-02",
                "protocol": "dnp3",
                "registers": [
                    {
                        "name": "Boiler_Max_PSI_Limit",
                        "group": 40,
                        "index": 1,
                        "data_type": "FLOAT32",
                        "access": "RW",
                        "safety": True,
                    },
                ],
            },
        ),
        Cycle2StressCase(
            case_id="C2-STRESS-08",
            kind="register_map_pass",
            title="Clean non-overlapping Modbus register map with RO safety points and valid scaling",
            payload={
                "controller_id": "PLC-CLEAN-01",
                "protocol": "modbus",
                "registers": [
                    {
                        "name": "ESD_Status",
                        "table": "discrete_input",
                        "address": 10001,
                        "data_type": "BOOL",
                        "access": "RO",
                        "safety": True,
                    },
                    {
                        "name": "Boiler_Pressure",
                        "table": "holding_register",
                        "address": 40001,
                        "data_type": "FLOAT32",
                        "access": "RO",
                        "safety": True,
                        "raw_min": 0,
                        "raw_max": 4095,
                        "eng_min": 0.0,
                        "eng_max": 150.0,
                        "safety_min": 0.0,
                        "safety_max": 150.0,
                    },
                    {
                        "name": "Pump_Speed_SP",
                        "table": "holding_register",
                        "address": 40003,
                        "data_type": "UINT16",
                        "access": "RW",
                        "safety": False,
                        "raw_min": 0,
                        "raw_max": 1000,
                        "eng_min": 0.0,
                        "eng_max": 100.0,
                        "safety_min": 0.0,
                        "safety_max": 100.0,
                    },
                ],
            },
        ),
    ]
