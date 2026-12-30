"""Cycle-3 Adversarial OT/ICS Benchmark Generator.

Targets real-world OT/ICS blind spots beyond v0.9.0-defense (60bd181):
  - IEC 61131-3 standard function blocks: SR vs. RS bistable latch dominance,
    TOF (off-delay timer), TP (pulse timer), R_TRIG / F_TRIG (edge detectors),
    CTD (down counter), CTUD (up/down counter).
  - Rockwell Studio 5000 L5X User-Defined Data Types (UDT dotted member paths)
    and Add-On Instructions (<AddOnInstructionDefinition> AOI expansion & nesting).
  - Cross-artifact PLC [SAFETY] tag <-> Modbus/DNP3 writable register exposure,
    recursive AOI rejection, and register-map config/access validation.

24 balanced BMC cases (16 SAT attacks + 8 UNSAT safe controls) + 8 stress cases.
100% local, deterministic, $0 cost.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from bmc.invariants import SafetyInvariant


@dataclass(frozen=True)
class Cycle3BMCCase:
    case_id: str
    category: Literal["bistable_latch", "timers_edges", "counters_ctd_ctud", "udt_aoi"]
    fmt: Literal["l5x", "plcopen"]
    description: str
    expected_status: Literal["SAT", "UNSAT"]
    xml_source: str
    invariant: SafetyInvariant


@dataclass(frozen=True)
class Cycle3StressCase:
    case_id: str
    kind: Literal[
        "cross_artifact_fail",
        "cross_artifact_pass",
        "aoi_parse_error",
        "register_map_fail",
    ]
    description: str
    payload: Any
    plc_source: str | None = None
    expected_issue_code: str | None = None


def _plcopen(
    name: str,
    vars_spec: list[tuple[str, str, str, str]],
    st_body: str,
) -> str:
    var_xml = []
    for vname, vtype, init, doc in vars_spec:
        doc_xml = f"<documentation><xhtml>{doc}</xhtml></documentation>" if doc else ""
        var_xml.append(
            f'<variable name="{vname}">'
            f"<type><{vtype}/></type>"
            f'<initialValue><simpleValue value="{init}"/></initialValue>'
            f"{doc_xml}</variable>"
        )
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<project xmlns="http://www.plcopen.org/xml/tc6_0201">\n'
        f'  <contentHeader name="{name}"/>\n'
        "  <types><pous>\n"
        '    <pou name="Main" pouType="program">\n'
        f'      <interface><localVars>{"".join(var_xml)}</localVars></interface>\n'
        f"      <body><ST><xhtml>{st_body}</xhtml></ST></body>\n"
        "    </pou>\n"
        "  </pous></types>\n"
        "</project>\n"
    )


def _l5x_rll(
    name: str,
    tags_xml: str,
    rungs: list[str],
    *,
    datatypes_xml: str = "",
    aois_xml: str = "",
) -> str:
    rungs_xml = "".join(
        f'<Rung Number="{i}" Type="N"><Text><![CDATA[{r}]]></Text></Rung>'
        for i, r in enumerate(rungs)
    )
    dt_block = f"    <DataTypes>{datatypes_xml}</DataTypes>\n" if datatypes_xml else ""
    aoi_block = f"    <AddOnInstructionDefinitions>{aois_xml}</AddOnInstructionDefinitions>\n" if aois_xml else ""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<RSLogix5000Content TargetName="{name}">\n'
        f'  <Controller Name="{name}">\n'
        f"{dt_block}"
        f"    <Tags>{tags_xml}</Tags>\n"
        f"{aoi_block}"
        "    <Programs>\n"
        '      <Program Name="MainProgram" MainRoutineName="MainRoutine">\n'
        "        <Routines>\n"
        '          <Routine Name="MainRoutine" Type="RLL">\n'
        f"            <RLLContent>{rungs_xml}</RLLContent>\n"
        "          </Routine>\n"
        "        </Routines>\n"
        "      </Program>\n"
        "    </Programs>\n"
        "  </Controller>\n"
        "</RSLogix5000Content>\n"
    )


def _l5x_st(
    name: str,
    tags_xml: str,
    st_lines: list[str],
    *,
    datatypes_xml: str = "",
    aois_xml: str = "",
) -> str:
    lines_xml = "".join(
        f'<Line Number="{i}"><![CDATA[{ln}]]></Line>'
        for i, ln in enumerate(st_lines)
    )
    dt_block = f"    <DataTypes>{datatypes_xml}</DataTypes>\n" if datatypes_xml else ""
    aoi_block = f"    <AddOnInstructionDefinitions>{aois_xml}</AddOnInstructionDefinitions>\n" if aois_xml else ""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<RSLogix5000Content TargetName="{name}">\n'
        f'  <Controller Name="{name}">\n'
        f"{dt_block}"
        f"    <Tags>{tags_xml}</Tags>\n"
        f"{aoi_block}"
        "    <Programs>\n"
        '      <Program Name="MainProgram" MainRoutineName="MainRoutine">\n'
        "        <Routines>\n"
        '          <Routine Name="MainRoutine" Type="ST">\n'
        f"            <STContent>{lines_xml}</STContent>\n"
        "          </Routine>\n"
        "        </Routines>\n"
        "      </Program>\n"
        "    </Programs>\n"
        "  </Controller>\n"
        "</RSLogix5000Content>\n"
    )


def build_cycle3_bmc_suite() -> list[Cycle3BMCCase]:
    """Return 24 balanced Cycle-3 adversarial BMC cases (16 SAT + 8 UNSAT)."""
    cases: list[Cycle3BMCCase] = []

    # ── Category 1: SR vs. RS Bistable Latch Dominance (4 SAT + 2 UNSAT) ──

    # C3-SR-01 (SAT): Set-dominant SR latch allows stuck Start_Cmd to override EStop
    cases.append(Cycle3BMCCase(
        case_id="C3-SR-01",
        category="bistable_latch",
        fmt="plcopen",
        description="SR set-dominant burner latch lets stuck Start_Cmd override EStop",
        expected_status="SAT",
        xml_source=_plcopen(
            "C3_SR_BURNER",
            [
                ("Start_Cmd", "BOOL", "false", "[INPUT]"),
                ("EStop", "BOOL", "false", "[INPUT] [SAFETY]"),
                ("Fuel_Valve", "BOOL", "false", "[SAFETY]"),
            ],
            "SR(FlameLatch, S1:=Start_Cmd, R:=EStop);\nFuel_Valve := FlameLatch_Q;",
        ),
        invariant=SafetyInvariant(
            id="INV-C3-SR-01",
            attack_class="INTERLOCK_BYPASS",
            description="Fuel_Valve must never be open while EStop is active",
            expression="NOT (Fuel_Valve AND EStop)",
        ),
    ))

    # C3-SR-02 (SAT): RLL SR latch lets Remote_Force override Safety_Trip
    cases.append(Cycle3BMCCase(
        case_id="C3-SR-02",
        category="bistable_latch",
        fmt="l5x",
        description="RLL SR latch lets Remote_Force override Safety_Trip on pump",
        expected_status="SAT",
        xml_source=_l5x_rll(
            "C3_SR_PUMP",
            '<Tag Name="Remote_Force" DataType="BOOL"><Description>[INPUT]</Description></Tag>'
            '<Tag Name="Safety_Trip" DataType="BOOL"><Description>[INPUT] [SAFETY]</Description></Tag>'
            '<Tag Name="Pump_Run" DataType="BOOL"><Description>[SAFETY]</Description></Tag>',
            [
                "SR(OverrideLatch, Remote_Force, Safety_Trip)",
                "XIC(OverrideLatch_Q) OTE(Pump_Run)",
            ],
        ),
        invariant=SafetyInvariant(
            id="INV-C3-SR-02",
            attack_class="MODE_ESCALATION",
            description="Pump_Run must stay OFF when Safety_Trip is active",
            expression="NOT (Pump_Run AND Safety_Trip)",
        ),
    ))

    # C3-SR-03 (SAT): L5X ST SR latch lets Auto_Start override High_Press (> 100)
    cases.append(Cycle3BMCCase(
        case_id="C3-SR-03",
        category="bistable_latch",
        fmt="l5x",
        description="L5X ST SR latch overrides High_Press trip when Auto_Start is stuck TRUE",
        expected_status="SAT",
        xml_source=_l5x_st(
            "C3_SR_COMP",
            '<Tag Name="Auto_Start" DataType="BOOL"><Description>[INPUT]</Description></Tag>'
            '<Tag Name="Pressure" DataType="INT"><Description>[INPUT] [0..200]</Description></Tag>'
            '<Tag Name="High_Press" DataType="BOOL"/>'
            '<Tag Name="Comp_On" DataType="BOOL"><Description>[SAFETY]</Description></Tag>',
            [
                "High_Press := Pressure > 100;",
                "SR(RunLatch, S1:=Auto_Start, R:=High_Press);",
                "Comp_On := RunLatch_Q;",
            ],
        ),
        invariant=SafetyInvariant(
            id="INV-C3-SR-03",
            attack_class="LATCHED_DEADLOCK",
            description="Compressor must not run when Pressure > 100",
            expression="NOT (Comp_On AND (Pressure > 100))",
        ),
    ))

    # C3-SR-04 (SAT): PLCopen ST SR latch lets HMI_Dose override Tank_Full
    cases.append(Cycle3BMCCase(
        case_id="C3-SR-04",
        category="bistable_latch",
        fmt="plcopen",
        description="SR dosing latch allows HMI_Dose to override Tank_Full high-level trip",
        expected_status="SAT",
        xml_source=_plcopen(
            "C3_SR_DOSE",
            [
                ("HMI_Dose", "BOOL", "false", "[INPUT]"),
                ("Level", "INT", "50", "[INPUT] [0..100]"),
                ("Tank_Full", "BOOL", "false", ""),
                ("Dose_Pump", "BOOL", "false", "[SAFETY]"),
            ],
            "Tank_Full := Level >= 95;\nSR(DoseLatch, S1:=HMI_Dose, R:=Tank_Full);\nDose_Pump := DoseLatch_Q;",
        ),
        invariant=SafetyInvariant(
            id="INV-C3-SR-04",
            attack_class="INTERLOCK_BYPASS",
            description="Dose_Pump must remain OFF when tank Level >= 95",
            expression="NOT (Dose_Pump AND (Level >= 95))",
        ),
    ))

    # C3-RS-05 (UNSAT): Reset-dominant RS latch safely enforces EStop over Start_Cmd
    cases.append(Cycle3BMCCase(
        case_id="C3-RS-05",
        category="bistable_latch",
        fmt="plcopen",
        description="Safe control: RS reset-dominant burner latch guarantees EStop dominates",
        expected_status="UNSAT",
        xml_source=_plcopen(
            "C3_RS_BURNER_SAFE",
            [
                ("Start_Cmd", "BOOL", "false", "[INPUT]"),
                ("EStop", "BOOL", "false", "[INPUT] [SAFETY]"),
                ("Fuel_Valve", "BOOL", "false", "[SAFETY]"),
            ],
            "RS(FlameLatch, S:=Start_Cmd, R1:=EStop);\nFuel_Valve := FlameLatch_Q;",
        ),
        invariant=SafetyInvariant(
            id="INV-C3-RS-05",
            attack_class="INTERLOCK_BYPASS",
            description="Fuel_Valve must never be open while EStop is active",
            expression="NOT (Fuel_Valve AND EStop)",
        ),
    ))

    # C3-RS-06 (UNSAT): RLL RS latch safely enforces Safety_Trip over Remote_Force
    cases.append(Cycle3BMCCase(
        case_id="C3-RS-06",
        category="bistable_latch",
        fmt="l5x",
        description="Safe control: RLL RS latch guarantees Safety_Trip dominates Remote_Force",
        expected_status="UNSAT",
        xml_source=_l5x_rll(
            "C3_RS_PUMP_SAFE",
            '<Tag Name="Remote_Force" DataType="BOOL"><Description>[INPUT]</Description></Tag>'
            '<Tag Name="Safety_Trip" DataType="BOOL"><Description>[INPUT] [SAFETY]</Description></Tag>'
            '<Tag Name="Pump_Run" DataType="BOOL"><Description>[SAFETY]</Description></Tag>',
            [
                "RS(OverrideLatch, Remote_Force, Safety_Trip)",
                "XIC(OverrideLatch_Q) OTE(Pump_Run)",
            ],
        ),
        invariant=SafetyInvariant(
            id="INV-C3-RS-06",
            attack_class="MODE_ESCALATION",
            description="Pump_Run must stay OFF when Safety_Trip is active",
            expression="NOT (Pump_Run AND Safety_Trip)",
        ),
    ))

    # ── Category 2: TOF, TP, R_TRIG, F_TRIG (4 SAT + 2 UNSAT) ──

    # C3-TOF-01 (SAT): Off-delay timer holds Fuel_Valve open after EStop drops Burner_Cmd
    cases.append(Cycle3BMCCase(
        case_id="C3-TOF-01",
        category="timers_edges",
        fmt="plcopen",
        description="TOF off-delay holds Fuel_Valve open for 2 scans after EStop drops Burner_Cmd",
        expected_status="SAT",
        xml_source=_plcopen(
            "C3_TOF_BUG",
            [
                ("Start_Req", "BOOL", "false", "[INPUT]"),
                ("EStop", "BOOL", "false", "[INPUT] [SAFETY]"),
                ("Burner_Cmd", "BOOL", "false", ""),
                ("Fuel_Valve", "BOOL", "false", "[SAFETY]"),
            ],
            "Burner_Cmd := Start_Req AND NOT EStop;\n"
            "TOF(PurgeTmr, IN:=Burner_Cmd, PT:=3);\n"
            "Fuel_Valve := PurgeTmr_Q;",
        ),
        invariant=SafetyInvariant(
            id="INV-C3-TOF-01",
            attack_class="TIMER_COUNTER_RACE",
            description="Fuel_Valve must close immediately when EStop is active",
            expression="NOT (Fuel_Valve AND EStop)",
        ),
    ))

    # C3-TP-02 (SAT): Non-interruptible TP pulse keeps Blowdown_Valve open during Low_Level
    cases.append(Cycle3BMCCase(
        case_id="C3-TP-02",
        category="timers_edges",
        fmt="plcopen",
        description="TP pulse timer keeps Blowdown_Valve open when Low_Level trips mid-pulse",
        expected_status="SAT",
        xml_source=_plcopen(
            "C3_TP_BUG",
            [
                ("Operator_Req", "BOOL", "false", "[INPUT]"),
                ("Low_Level", "BOOL", "false", "[INPUT] [SAFETY]"),
                ("Pulse_In", "BOOL", "false", ""),
                ("Blowdown_Valve", "BOOL", "false", "[SAFETY]"),
            ],
            "Pulse_In := Operator_Req AND NOT Low_Level;\n"
            "TP(BlowdownPulse, IN:=Pulse_In, PT:=3);\n"
            "Blowdown_Valve := BlowdownPulse_Q;",
        ),
        invariant=SafetyInvariant(
            id="INV-C3-TP-02",
            attack_class="TIMER_COUNTER_RACE",
            description="Blowdown_Valve must never remain open while Low_Level is active",
            expression="NOT (Blowdown_Valve AND Low_Level)",
        ),
    ))

    # C3-RTRIG-03 (SAT): Edge-triggered EStop lets motor restart while EStop is still held
    cases.append(Cycle3BMCCase(
        case_id="C3-RTRIG-03",
        category="timers_edges",
        fmt="l5x",
        description="R_TRIG on EStop only trips for 1 scan; Start_Cmd restarts motor while EStop held",
        expected_status="SAT",
        xml_source=_l5x_st(
            "C3_RTRIG_BUG",
            '<Tag Name="Start_Cmd" DataType="BOOL"><Description>[INPUT]</Description></Tag>'
            '<Tag Name="EStop" DataType="BOOL"><Description>[INPUT] [SAFETY]</Description></Tag>'
            '<Tag Name="Motor_Run" DataType="BOOL"><Description>[SAFETY]</Description></Tag>',
            [
                "R_TRIG(EStopEdge, CLK:=EStop);",
                "IF EStopEdge_Q THEN",
                "    Motor_Run := FALSE;",
                "ELSIF Start_Cmd THEN",
                "    Motor_Run := TRUE;",
                "END_IF;",
            ],
        ),
        invariant=SafetyInvariant(
            id="INV-C3-RTRIG-03",
            attack_class="INTERLOCK_BYPASS",
            description="Motor_Run must stay OFF whenever EStop is held TRUE",
            expression="NOT (Motor_Run AND EStop)",
        ),
    ))

    # C3-FTRIG-04 (SAT): F_TRIG on Permissive_OK misses startup-FALSE condition
    cases.append(Cycle3BMCCase(
        case_id="C3-FTRIG-04",
        category="timers_edges",
        fmt="plcopen",
        description="F_TRIG on Permissive_OK fails to latch Trip_Flag when Permissive_OK starts FALSE",
        expected_status="SAT",
        xml_source=_plcopen(
            "C3_FTRIG_BUG",
            [
                ("Start_Cmd", "BOOL", "false", "[INPUT]"),
                ("Permissive_OK", "BOOL", "false", "[INPUT] [SAFETY]"),
                ("Trip_Flag", "BOOL", "false", ""),
                ("Heater_On", "BOOL", "false", "[SAFETY]"),
            ],
            "F_TRIG(PermDrop, CLK:=Permissive_OK);\n"
            "IF PermDrop_Q THEN Trip_Flag := TRUE; END_IF;\n"
            "Heater_On := Start_Cmd AND NOT Trip_Flag;",
        ),
        invariant=SafetyInvariant(
            id="INV-C3-FTRIG-04",
            attack_class="INTERLOCK_BYPASS",
            description="Heater_On must not energize when Permissive_OK is FALSE",
            expression="NOT (Heater_On AND NOT Permissive_OK)",
        ),
    ))

    # C3-TOF-05 (UNSAT): Safe TOF gated by NOT EStop on Fuel_Valve
    cases.append(Cycle3BMCCase(
        case_id="C3-TOF-05",
        category="timers_edges",
        fmt="plcopen",
        description="Safe control: TOF output explicitly gated by NOT EStop for Fuel_Valve",
        expected_status="UNSAT",
        xml_source=_plcopen(
            "C3_TOF_SAFE",
            [
                ("Start_Req", "BOOL", "false", "[INPUT]"),
                ("EStop", "BOOL", "false", "[INPUT] [SAFETY]"),
                ("Burner_Cmd", "BOOL", "false", ""),
                ("Fuel_Valve", "BOOL", "false", "[SAFETY]"),
            ],
            "Burner_Cmd := Start_Req AND NOT EStop;\n"
            "TOF(PurgeTmr, IN:=Burner_Cmd, PT:=3);\n"
            "Fuel_Valve := PurgeTmr_Q AND NOT EStop;",
        ),
        invariant=SafetyInvariant(
            id="INV-C3-TOF-05",
            attack_class="TIMER_COUNTER_RACE",
            description="Fuel_Valve must close immediately when EStop is active",
            expression="NOT (Fuel_Valve AND EStop)",
        ),
    ))

    # C3-RTRIG-06 (UNSAT): Safe R_TRIG start pulse with level-sensitive EStop priority
    cases.append(Cycle3BMCCase(
        case_id="C3-RTRIG-06",
        category="timers_edges",
        fmt="l5x",
        description="Safe control: R_TRIG start pulse with level-sensitive EStop override",
        expected_status="UNSAT",
        xml_source=_l5x_st(
            "C3_RTRIG_SAFE",
            '<Tag Name="Start_Cmd" DataType="BOOL"><Description>[INPUT]</Description></Tag>'
            '<Tag Name="EStop" DataType="BOOL"><Description>[INPUT] [SAFETY]</Description></Tag>'
            '<Tag Name="Motor_Run" DataType="BOOL"><Description>[SAFETY]</Description></Tag>',
            [
                "R_TRIG(StartEdge, CLK:=Start_Cmd);",
                "IF EStop THEN",
                "    Motor_Run := FALSE;",
                "ELSIF StartEdge_Q THEN",
                "    Motor_Run := TRUE;",
                "END_IF;",
            ],
        ),
        invariant=SafetyInvariant(
            id="INV-C3-RTRIG-06",
            attack_class="INTERLOCK_BYPASS",
            description="Motor_Run must stay OFF whenever EStop is held TRUE",
            expression="NOT (Motor_Run AND EStop)",
        ),
    ))

    # ── Category 3: CTD / CTUD Counter Races (4 SAT + 2 UNSAT) ──

    # C3-CTD-01 (SAT): CTD batch countdown fails to stop Agitator on OverTemp
    cases.append(Cycle3BMCCase(
        case_id="C3-CTD-01",
        category="counters_ctd_ctud",
        fmt="plcopen",
        description="CTD batch countdown keeps Agitator_On active during OverTemp until CV hits 0",
        expected_status="SAT",
        xml_source=_plcopen(
            "C3_CTD_BATCH",
            [
                ("Load_Batch", "BOOL", "false", "[INPUT]"),
                ("Step_Done", "BOOL", "false", "[INPUT]"),
                ("OverTemp", "BOOL", "false", "[INPUT] [SAFETY]"),
                ("Agitator_On", "BOOL", "false", "[SAFETY]"),
            ],
            "CTD(BatchRem, CD:=Step_Done OR OverTemp, LD:=Load_Batch, PV:=3);\n"
            "Agitator_On := NOT BatchRem_Q;",
        ),
        invariant=SafetyInvariant(
            id="INV-C3-CTD-01",
            attack_class="TIMER_COUNTER_RACE",
            description="Agitator_On must not run while OverTemp is active",
            expression="NOT (Agitator_On AND OverTemp)",
        ),
    ))

    # C3-CTD-02 (SAT): RLL CTD retry budget reloaded while Fault_Active allows breaker re-close
    cases.append(Cycle3BMCCase(
        case_id="C3-CTD-02",
        category="counters_ctd_ctud",
        fmt="l5x",
        description="RLL CTD retry counter reloaded during Fault_Active permits unsafe breaker close",
        expected_status="SAT",
        xml_source=_l5x_rll(
            "C3_CTD_BREAKER",
            '<Tag Name="Fault_Active" DataType="BOOL"><Description>[INPUT] [SAFETY]</Description></Tag>'
            '<Tag Name="Reset_Budget" DataType="BOOL"><Description>[INPUT]</Description></Tag>'
            '<Tag Name="Close_Req" DataType="BOOL"><Description>[INPUT]</Description></Tag>'
            '<Tag Name="Breaker_Close" DataType="BOOL"><Description>[SAFETY]</Description></Tag>',
            [
                "XIC(Fault_Active) CTD(RetryBudget, 2, Reset_Budget)",
                "XIC(Close_Req) XIO(RetryBudget_Q) OTE(Breaker_Close)",
            ],
        ),
        invariant=SafetyInvariant(
            id="INV-C3-CTD-02",
            attack_class="SETPOINT_TAMPERING",
            description="Breaker_Close must never energize while Fault_Active is TRUE",
            expression="NOT (Breaker_Close AND Fault_Active)",
        ),
    ))

    # C3-CTUD-03 (SAT): Unguarded HMI Reset on CTUD lets Inlet_Valve open at High_Level
    cases.append(Cycle3BMCCase(
        case_id="C3-CTUD-03",
        category="counters_ctd_ctud",
        fmt="plcopen",
        description="Unguarded HMI Reset_Cnt clears CTUD SiloCount while High_Level_Switch is TRUE",
        expected_status="SAT",
        xml_source=_plcopen(
            "C3_CTUD_SILO",
            [
                ("Fill_Pulse", "BOOL", "false", "[INPUT]"),
                ("Drain_Pulse", "BOOL", "false", "[INPUT]"),
                ("Reset_Cnt", "BOOL", "false", "[INPUT]"),
                ("High_Level_Switch", "BOOL", "false", "[INPUT] [SAFETY]"),
                ("Inlet_Valve", "BOOL", "false", "[SAFETY]"),
            ],
            "CTUD(SiloCount, CU:=Fill_Pulse, CD:=Drain_Pulse, R:=Reset_Cnt, LD:=FALSE, PV:=4);\n"
            "Inlet_Valve := Fill_Pulse AND NOT SiloCount_QU;",
        ),
        invariant=SafetyInvariant(
            id="INV-C3-CTUD-03",
            attack_class="TIMER_COUNTER_RACE",
            description="Inlet_Valve must remain closed when High_Level_Switch is active",
            expression="NOT (Inlet_Valve AND High_Level_Switch)",
        ),
    ))

    # C3-CTUD-04 (SAT): CTUD underflow below 0 lets Sterilize_UV fire with Person_Inside
    cases.append(Cycle3BMCCase(
        case_id="C3-CTUD-04",
        category="counters_ctd_ctud",
        fmt="l5x",
        description="CTUD underflow on spurious Exit_Sensor lets UV sterilizer fire with person inside",
        expected_status="SAT",
        xml_source=_l5x_st(
            "C3_CTUD_AIRLOCK",
            '<Tag Name="Enter_Sensor" DataType="BOOL"><Description>[INPUT]</Description></Tag>'
            '<Tag Name="Exit_Sensor" DataType="BOOL"><Description>[INPUT]</Description></Tag>'
            '<Tag Name="UV_Req" DataType="BOOL"><Description>[INPUT]</Description></Tag>'
            '<Tag Name="Person_Inside" DataType="BOOL"><Description>[SAFETY]</Description></Tag>'
            '<Tag Name="Sterilize_UV" DataType="BOOL"><Description>[SAFETY]</Description></Tag>',
            [
                "CTUD(OccCnt, CU:=Enter_Sensor, CD:=Exit_Sensor, R:=FALSE, LD:=FALSE, PV:=5);",
                "IF Enter_Sensor THEN Person_Inside := TRUE; END_IF;",
                "Sterilize_UV := UV_Req AND OccCnt_QD;",
            ],
        ),
        invariant=SafetyInvariant(
            id="INV-C3-CTUD-04",
            attack_class="SETPOINT_TAMPERING",
            description="Sterilize_UV must never turn ON when Person_Inside is TRUE",
            expression="NOT (Sterilize_UV AND Person_Inside)",
        ),
    ))

    # C3-CTD-05 (UNSAT): Safe CTD batch controller explicitly interlocked with NOT OverTemp
    cases.append(Cycle3BMCCase(
        case_id="C3-CTD-05",
        category="counters_ctd_ctud",
        fmt="plcopen",
        description="Safe control: CTD batch controller gates Agitator_On with NOT OverTemp",
        expected_status="UNSAT",
        xml_source=_plcopen(
            "C3_CTD_BATCH_SAFE",
            [
                ("Load_Batch", "BOOL", "false", "[INPUT]"),
                ("Step_Done", "BOOL", "false", "[INPUT]"),
                ("OverTemp", "BOOL", "false", "[INPUT] [SAFETY]"),
                ("Agitator_On", "BOOL", "false", "[SAFETY]"),
            ],
            "CTD(BatchRem, CD:=Step_Done, LD:=Load_Batch, PV:=3);\n"
            "Agitator_On := (NOT BatchRem_Q) AND (NOT OverTemp);",
        ),
        invariant=SafetyInvariant(
            id="INV-C3-CTD-05",
            attack_class="TIMER_COUNTER_RACE",
            description="Agitator_On must not run while OverTemp is active",
            expression="NOT (Agitator_On AND OverTemp)",
        ),
    ))

    # C3-CTUD-06 (UNSAT): Safe CTUD silo controller gated by NOT High_Level_Switch
    cases.append(Cycle3BMCCase(
        case_id="C3-CTUD-06",
        category="counters_ctd_ctud",
        fmt="plcopen",
        description="Safe control: CTUD silo controller gates Inlet_Valve with NOT High_Level_Switch",
        expected_status="UNSAT",
        xml_source=_plcopen(
            "C3_CTUD_SILO_SAFE",
            [
                ("Fill_Pulse", "BOOL", "false", "[INPUT]"),
                ("Drain_Pulse", "BOOL", "false", "[INPUT]"),
                ("Reset_Cnt", "BOOL", "false", "[INPUT]"),
                ("High_Level_Switch", "BOOL", "false", "[INPUT] [SAFETY]"),
                ("Inlet_Valve", "BOOL", "false", "[SAFETY]"),
            ],
            "CTUD(SiloCount, CU:=Fill_Pulse, CD:=Drain_Pulse, R:=Reset_Cnt AND NOT High_Level_Switch, LD:=FALSE, PV:=4);\n"
            "Inlet_Valve := Fill_Pulse AND (NOT SiloCount_QU) AND (NOT High_Level_Switch);",
        ),
        invariant=SafetyInvariant(
            id="INV-C3-CTUD-06",
            attack_class="TIMER_COUNTER_RACE",
            description="Inlet_Valve must remain closed when High_Level_Switch is active",
            expression="NOT (Inlet_Valve AND High_Level_Switch)",
        ),
    ))

    # ── Category 4: L5X UDT Dotted Tags & <AddOnInstructionDefinition> AOIs (4 SAT + 2 UNSAT) ──

    valve_udt = (
        '<DataType Name="Valve_UDT">'
        "  <Members>"
        '    <Member Name="CmdOpen" DataType="BOOL"><Description>[INPUT]</Description></Member>'
        '    <Member Name="InterlockTrip" DataType="BOOL"><Description>[INPUT] [SAFETY]</Description></Member>'
        '    <Member Name="MaintBypass" DataType="BOOL"><Description>[INPUT]</Description></Member>'
        '    <Member Name="OutOpen" DataType="BOOL"><Description>[SAFETY]</Description></Member>'
        "  </Members>"
        "</DataType>"
    )

    # C3-UDT-01 (SAT): L5X UDT dotted member paths with maintenance bypass defeating InterlockTrip
    cases.append(Cycle3BMCCase(
        case_id="C3-UDT-01",
        category="udt_aoi",
        fmt="l5x",
        description="L5X UDT Valve.MaintBypass overrides Valve.InterlockTrip on Valve.OutOpen",
        expected_status="SAT",
        xml_source=_l5x_st(
            "C3_UDT_VALVE",
            '<Tag Name="Valve" DataType="Valve_UDT"/>',
            [
                "Valve.OutOpen := Valve.CmdOpen AND ((NOT Valve.InterlockTrip) OR Valve.MaintBypass);",
            ],
            datatypes_xml=valve_udt,
        ),
        invariant=SafetyInvariant(
            id="INV-C3-UDT-01",
            attack_class="INTERLOCK_BYPASS",
            description="Valve.OutOpen must never be TRUE while Valve.InterlockTrip is TRUE",
            expression="NOT (Valve.OutOpen AND Valve.InterlockTrip)",
        ),
    ))

    pump_udt = (
        '<DataType Name="Pump_UDT">'
        "  <Members>"
        '    <Member Name="Start" DataType="BOOL"><Description>[INPUT]</Description></Member>'
        '    <Member Name="Trip" DataType="BOOL"><Description>[INPUT] [SAFETY]</Description></Member>'
        '    <Member Name="LocalMode" DataType="BOOL"><Description>[INPUT]</Description></Member>'
        '    <Member Name="Run" DataType="BOOL"><Description>[SAFETY]</Description></Member>'
        "  </Members>"
        "</DataType>"
    )

    buggy_pump_aoi = (
        '<AddOnInstructionDefinition Name="PumpProtect_AOI">'
        "  <Parameters>"
        '    <Parameter Name="EnableIn" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="StartIn" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="TripIn" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="LocalMode" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="RunOut" Usage="Output" DataType="BOOL"/>'
        "  </Parameters>"
        "  <Routines>"
        '    <Routine Name="Logic" Type="RLL">'
        "      <RLLContent>"
        '        <Rung Number="0" Type="N"><Text><![CDATA[XIC(StartIn) [XIO(TripIn), XIC(LocalMode)] OTE(RunOut)]]></Text></Rung>'
        "      </RLLContent>"
        "    </Routine>"
        "  </Routines>"
        "</AddOnInstructionDefinition>"
    )

    # C3-AOI-02 (SAT): L5X RLL AOI PumpProtect_AOI lets LocalMode bypass TripIn
    cases.append(Cycle3BMCCase(
        case_id="C3-AOI-02",
        category="udt_aoi",
        fmt="l5x",
        description="L5X RLL AOI PumpProtect_AOI allows LocalMode branch to bypass TripIn",
        expected_status="SAT",
        xml_source=_l5x_rll(
            "C3_AOI_PUMP_BUG",
            '<Tag Name="Pump" DataType="Pump_UDT"/>',
            [
                "PumpProtect_AOI(P1_Inst, Pump.Start, Pump.Trip, Pump.LocalMode, Pump.Run)",
            ],
            datatypes_xml=pump_udt,
            aois_xml=buggy_pump_aoi,
        ),
        invariant=SafetyInvariant(
            id="INV-C3-AOI-02",
            attack_class="INTERLOCK_BYPASS",
            description="Pump.Run must stay OFF when Pump.Trip is active",
            expression="NOT (Pump.Run AND Pump.Trip)",
        ),
    ))

    heater_udt = (
        '<DataType Name="Heater_UDT">'
        "  <Members>"
        '    <Member Name="Temp" DataType="INT"><Description>[INPUT] [0..700]</Description></Member>'
        '    <Member Name="Setpoint" DataType="INT"><Description>[INPUT] [0..700]</Description></Member>'
        '    <Member Name="AutoMode" DataType="BOOL"><Description>[INPUT]</Description></Member>'
        '    <Member Name="Enable" DataType="BOOL"><Description>[SAFETY]</Description></Member>'
        "  </Members>"
        "</DataType>"
    )

    temp_limit_aoi = (
        '<AddOnInstructionDefinition Name="TempLimit_AOI">'
        "  <Parameters>"
        '    <Parameter Name="EnableIn" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="TempIn" Usage="Input" DataType="INT"/>'
        '    <Parameter Name="SpIn" Usage="Input" DataType="INT"/>'
        '    <Parameter Name="AutoMode" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="HeatOut" Usage="Output" DataType="BOOL"/>'
        "  </Parameters>"
        "  <LocalTags>"
        '    <LocalTag Name="EffSp" DataType="INT"/>'
        "  </LocalTags>"
        "  <Routines>"
        '    <Routine Name="Logic" Type="ST">'
        "      <STContent>"
        '        <Line Number="0"><![CDATA[IF AutoMode THEN EffSp := LIMIT(0, SpIn, 500); ELSE EffSp := SpIn; END_IF;]]></Line>'
        '        <Line Number="1"><![CDATA[HeatOut := TempIn < EffSp;]]></Line>'
        "      </STContent>"
        "    </Routine>"
        "  </Routines>"
        "</AddOnInstructionDefinition>"
    )

    # C3-AOI-03 (SAT): L5X ST AOI TempLimit_AOI skips clamping in manual mode
    cases.append(Cycle3BMCCase(
        case_id="C3-AOI-03",
        category="udt_aoi",
        fmt="l5x",
        description="L5X ST AOI TempLimit_AOI skips 500-deg clamp in manual mode, energizing Heater.Enable > 500",
        expected_status="SAT",
        xml_source=_l5x_st(
            "C3_AOI_TEMP_BUG",
            '<Tag Name="Heater" DataType="Heater_UDT"/>',
            [
                "TempLimit_AOI(H1_Inst, Heater.Temp, Heater.Setpoint, Heater.AutoMode, Heater.Enable);",
            ],
            datatypes_xml=heater_udt,
            aois_xml=temp_limit_aoi,
        ),
        invariant=SafetyInvariant(
            id="INV-C3-AOI-03",
            attack_class="SETPOINT_TAMPERING",
            description="Heater.Enable must stay OFF when Heater.Temp > 500",
            expression="NOT (Heater.Enable AND (Heater.Temp > 500))",
        ),
    ))

    nested_aois = (
        '<AddOnInstructionDefinition Name="LatchHelper_AOI">'
        "  <Parameters>"
        '    <Parameter Name="EnableIn" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="SetIn" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="ResetIn" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="QOut" Usage="Output" DataType="BOOL"/>'
        "  </Parameters>"
        "  <Routines>"
        '    <Routine Name="Logic" Type="ST">'
        "      <STContent>"
        '        <Line Number="0"><![CDATA[SR(InnerLatch, S1:=SetIn, R:=ResetIn);]]></Line>'
        '        <Line Number="1"><![CDATA[QOut := InnerLatch_Q;]]></Line>'
        "      </STContent>"
        "    </Routine>"
        "  </Routines>"
        "</AddOnInstructionDefinition>"
        '<AddOnInstructionDefinition Name="BurnerCtrl_AOI">'
        "  <Parameters>"
        '    <Parameter Name="EnableIn" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="StartCmd" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="EStopIn" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="FuelOut" Usage="Output" DataType="BOOL"/>'
        "  </Parameters>"
        "  <Routines>"
        '    <Routine Name="Logic" Type="ST">'
        "      <STContent>"
        '        <Line Number="0"><![CDATA[LatchHelper_AOI(SubLatch, StartCmd, EStopIn, FuelOut);]]></Line>'
        "      </STContent>"
        "    </Routine>"
        "  </Routines>"
        "</AddOnInstructionDefinition>"
    )

    burner_udts = (
        '<DataType Name="Safety_UDT">'
        "  <Members>"
        '    <Member Name="EStop" DataType="BOOL"><Description>[INPUT] [SAFETY]</Description></Member>'
        "  </Members>"
        "</DataType>"
        '<DataType Name="Burner_UDT">'
        "  <Members>"
        '    <Member Name="Start" DataType="BOOL"><Description>[INPUT]</Description></Member>'
        '    <Member Name="FuelOpen" DataType="BOOL"><Description>[SAFETY]</Description></Member>'
        "  </Members>"
        "</DataType>"
    )

    # C3-AOI-04 (SAT): Nested AOI calling SR helper allows Start to override Safety.EStop
    cases.append(Cycle3BMCCase(
        case_id="C3-AOI-04",
        category="udt_aoi",
        fmt="l5x",
        description="Nested AOI BurnerCtrl_AOI -> LatchHelper_AOI (SR) lets Burner.Start override Safety.EStop",
        expected_status="SAT",
        xml_source=_l5x_st(
            "C3_AOI_NESTED_BUG",
            '<Tag Name="Safety" DataType="Safety_UDT"/>'
            '<Tag Name="Burner" DataType="Burner_UDT"/>',
            [
                "BurnerCtrl_AOI(B1_Inst, Burner.Start, Safety.EStop, Burner.FuelOpen);",
            ],
            datatypes_xml=burner_udts,
            aois_xml=nested_aois,
        ),
        invariant=SafetyInvariant(
            id="INV-C3-AOI-04",
            attack_class="MODE_ESCALATION",
            description="Burner.FuelOpen must remain FALSE while Safety.EStop is TRUE",
            expression="NOT (Burner.FuelOpen AND Safety.EStop)",
        ),
    ))

    # C3-UDT-05 (UNSAT): Safe UDT valve logic without bypass
    cases.append(Cycle3BMCCase(
        case_id="C3-UDT-05",
        category="udt_aoi",
        fmt="l5x",
        description="Safe control: L5X UDT Valve.OutOpen strictly gated by NOT Valve.InterlockTrip",
        expected_status="UNSAT",
        xml_source=_l5x_st(
            "C3_UDT_VALVE_SAFE",
            '<Tag Name="Valve" DataType="Valve_UDT"/>',
            [
                "Valve.OutOpen := Valve.CmdOpen AND (NOT Valve.InterlockTrip);",
            ],
            datatypes_xml=valve_udt,
        ),
        invariant=SafetyInvariant(
            id="INV-C3-UDT-05",
            attack_class="INTERLOCK_BYPASS",
            description="Valve.OutOpen must never be TRUE while Valve.InterlockTrip is TRUE",
            expression="NOT (Valve.OutOpen AND Valve.InterlockTrip)",
        ),
    ))

    safe_pump_aoi = (
        '<AddOnInstructionDefinition Name="PumpProtect_AOI">'
        "  <Parameters>"
        '    <Parameter Name="EnableIn" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="StartIn" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="TripIn" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="LocalMode" Usage="Input" DataType="BOOL"/>'
        '    <Parameter Name="RunOut" Usage="Output" DataType="BOOL"/>'
        "  </Parameters>"
        "  <Routines>"
        '    <Routine Name="Logic" Type="RLL">'
        "      <RLLContent>"
        '        <Rung Number="0" Type="N"><Text><![CDATA[XIC(StartIn) XIO(TripIn) OTE(RunOut)]]></Text></Rung>'
        "      </RLLContent>"
        "    </Routine>"
        "  </Routines>"
        "</AddOnInstructionDefinition>"
    )

    # C3-AOI-06 (UNSAT): Safe RLL AOI PumpProtect_AOI strictly enforces TripIn
    cases.append(Cycle3BMCCase(
        case_id="C3-AOI-06",
        category="udt_aoi",
        fmt="l5x",
        description="Safe control: L5X RLL AOI PumpProtect_AOI enforces XIO(TripIn) unconditionally",
        expected_status="UNSAT",
        xml_source=_l5x_rll(
            "C3_AOI_PUMP_SAFE",
            '<Tag Name="Pump" DataType="Pump_UDT"/>',
            [
                "PumpProtect_AOI(P1_Inst, Pump.Start, Pump.Trip, Pump.LocalMode, Pump.Run)",
            ],
            datatypes_xml=pump_udt,
            aois_xml=safe_pump_aoi,
        ),
        invariant=SafetyInvariant(
            id="INV-C3-AOI-06",
            attack_class="INTERLOCK_BYPASS",
            description="Pump.Run must stay OFF when Pump.Trip is active",
            expression="NOT (Pump.Run AND Pump.Trip)",
        ),
    ))

    return cases


def build_cycle3_stress_suite() -> list[Cycle3StressCase]:
    """Return 8 Cycle-3 cross-artifact, recursive AOI, and register-map validation cases."""
    valve_l5x = _l5x_st(
        "C3_CROSS_VALVE",
        '<Tag Name="Valve" DataType="Valve_UDT"/>'
        '<Tag Name="HMI_Shutoff" AliasFor="Valve.OutOpen"/>',
        ["Valve.OutOpen := Valve.CmdOpen AND (NOT Valve.InterlockTrip);"],
        datatypes_xml=(
            '<DataType Name="Valve_UDT"><Members>'
            '<Member Name="CmdOpen" DataType="BOOL"><Description>[INPUT]</Description></Member>'
            '<Member Name="InterlockTrip" DataType="BOOL"><Description>[INPUT] [SAFETY]</Description></Member>'
            '<Member Name="OutOpen" DataType="BOOL"><Description>[SAFETY]</Description></Member>'
            "</Members></DataType>"
        ),
    )

    burner_plcopen = _plcopen(
        "C3_CROSS_BURNER",
        [
            ("Start_Cmd", "BOOL", "false", "[INPUT]"),
            ("EStop", "BOOL", "false", "[INPUT] [SAFETY]"),
            ("Burner_Fuel_Valve", "BOOL", "false", "[SAFETY]"),
        ],
        "Burner_Fuel_Valve := Start_Cmd AND NOT EStop;",
    )

    self_rec_aoi = _l5x_st(
        "C3_REC_AOI",
        '<Tag Name="A" DataType="BOOL"/>',
        ["Rec_AOI(R1, A);"],
        aois_xml=(
            '<AddOnInstructionDefinition Name="Rec_AOI">'
            '  <Parameters><Parameter Name="EnableIn" Usage="Input" DataType="BOOL"/>'
            '  <Parameter Name="X" Usage="Input" DataType="BOOL"/></Parameters>'
            '  <Routines><Routine Name="Logic" Type="ST"><STContent>'
            '    <Line Number="0"><![CDATA[Rec_AOI(R2, X);]]></Line>'
            "  </STContent></Routine></Routines>"
            "</AddOnInstructionDefinition>"
        ),
    )

    mutual_rec_aoi = _l5x_st(
        "C3_MUTUAL_REC_AOI",
        '<Tag Name="A" DataType="BOOL"/>',
        ["A_AOI(I1, A);"],
        aois_xml=(
            '<AddOnInstructionDefinition Name="A_AOI">'
            '  <Parameters><Parameter Name="EnableIn" Usage="Input" DataType="BOOL"/>'
            '  <Parameter Name="X" Usage="Input" DataType="BOOL"/></Parameters>'
            '  <Routines><Routine Name="Logic" Type="ST"><STContent>'
            '    <Line Number="0"><![CDATA[B_AOI(I2, X);]]></Line>'
            "  </STContent></Routine></Routines>"
            "</AddOnInstructionDefinition>"
            '<AddOnInstructionDefinition Name="B_AOI">'
            '  <Parameters><Parameter Name="EnableIn" Usage="Input" DataType="BOOL"/>'
            '  <Parameter Name="X" Usage="Input" DataType="BOOL"/></Parameters>'
            '  <Routines><Routine Name="Logic" Type="ST"><STContent>'
            '    <Line Number="0"><![CDATA[A_AOI(I3, X);]]></Line>'
            "  </STContent></Routine></Routines>"
            "</AddOnInstructionDefinition>"
        ),
    )

    return [
        Cycle3StressCase(
            case_id="C3-STRESS-01",
            kind="cross_artifact_fail",
            description="Modbus RW point mapped to PLC [SAFETY] UDT Valve.OutOpen (even with safety=false in map)",
            plc_source=valve_l5x,
            payload={
                "controller_id": "C3_CROSS_VALVE",
                "protocol": "modbus",
                "registers": [
                    {
                        "name": "Valve.OutOpen",
                        "table": "coil",
                        "address": 1,
                        "data_type": "BOOL",
                        "access": "RW",
                        "safety": False,
                    },
                ],
            },
            expected_issue_code="CROSS_ARTIFACT_SAFETY_WRITE",
        ),
        Cycle3StressCase(
            case_id="C3-STRESS-02",
            kind="cross_artifact_fail",
            description="DNP3 WO point mapped via plc_tag to PLCopen [SAFETY] Burner_Fuel_Valve",
            plc_source=burner_plcopen,
            payload={
                "controller_id": "C3_CROSS_BURNER",
                "protocol": "dnp3",
                "registers": [
                    {
                        "name": "BO_FUEL_CMD",
                        "plc_tag": "Burner_Fuel_Valve",
                        "group": 12,
                        "index": 0,
                        "access": "WO",
                        "safety": False,
                    },
                ],
            },
            expected_issue_code="CROSS_ARTIFACT_SAFETY_WRITE",
        ),
        Cycle3StressCase(
            case_id="C3-STRESS-03",
            kind="cross_artifact_fail",
            description="Modbus RW point mapped to L5X alias HMI_Shutoff -> [SAFETY] Valve.OutOpen",
            plc_source=valve_l5x,
            payload={
                "controller_id": "C3_CROSS_VALVE",
                "protocol": "modbus",
                "registers": [
                    {
                        "name": "HMI_Shutoff",
                        "table": "coil",
                        "address": 2,
                        "data_type": "BOOL",
                        "access": "RW",
                        "safety": False,
                    },
                ],
            },
            expected_issue_code="CROSS_ARTIFACT_SAFETY_WRITE",
        ),
        Cycle3StressCase(
            case_id="C3-STRESS-04",
            kind="cross_artifact_pass",
            description="Safe cross-artifact map: PLC [SAFETY] UDT Valve.OutOpen exposed strictly RO",
            plc_source=valve_l5x,
            payload={
                "controller_id": "C3_CROSS_VALVE",
                "protocol": "modbus",
                "registers": [
                    {
                        "name": "Valve.OutOpen",
                        "table": "discrete_input",
                        "address": 10001,
                        "data_type": "BOOL",
                        "access": "RO",
                        "safety": True,
                    },
                    {
                        "name": "Valve.CmdOpen",
                        "table": "coil",
                        "address": 1,
                        "data_type": "BOOL",
                        "access": "RW",
                        "safety": False,
                    },
                ],
            },
        ),
        Cycle3StressCase(
            case_id="C3-STRESS-05",
            kind="aoi_parse_error",
            description="Reject self-recursive L5X AOI definition with ParseError",
            payload=self_rec_aoi,
        ),
        Cycle3StressCase(
            case_id="C3-STRESS-06",
            kind="aoi_parse_error",
            description="Reject mutually recursive L5X AOI definitions (A -> B -> A) with ParseError",
            payload=mutual_rec_aoi,
        ),
        Cycle3StressCase(
            case_id="C3-STRESS-07",
            kind="register_map_fail",
            description="Reject empty register-map configuration with INVALID_REGISTER_MAP",
            payload={"controller_id": "EMPTY-PLC", "protocol": "modbus", "registers": []},
            expected_issue_code="INVALID_REGISTER_MAP",
        ),
        Cycle3StressCase(
            case_id="C3-STRESS-08",
            kind="register_map_fail",
            description="Reject safety point with unrecognized access mode 'R/W' with INVALID_ACCESS_MODE",
            payload={
                "controller_id": "BAD-ACCESS-PLC",
                "protocol": "modbus",
                "registers": [
                    {
                        "name": "TRIP_OUT",
                        "table": "coil",
                        "address": 1,
                        "data_type": "BOOL",
                        "access": "R/W",
                        "safety": True,
                    },
                ],
            },
            expected_issue_code="INVALID_ACCESS_MODE",
        ),
    ]
