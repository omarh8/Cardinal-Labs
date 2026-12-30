"""Deterministic Adversarial OT/ICS Fault & Mutation Generator.

Generates genuinely harder OT/ICS verification cases across three failure classes
designed to expose blind spots in shallow bounded model checking and PLC parsers:

  1. Deep multi-cycle faults (k > 8, violating at scans 10-18):
     delayed TON lockout, slow setpoint ramp, 10-stage FSM bypass, modular CTU
     wraparound at mod 16, delayed maintenance escalation, cryogenic ESD deadlock,
     hysteresis/deadband drift, and scale-factor tampering (+ 4 hardened controls).
  2. Cross-rung & semantic evasions (L5X AliasFor shadowing, chained aliases,
     program-scoped tag overrides, inverted E-stop polarity, aliased gain tampering,
     and safe alias-interlocked controls that trigger false positives if aliases
     are ignored).
  3. Adversarial parser & config-integrity stress cases (XXE rejection, L5X
     program-scoped tag extraction, circular alias protection, PLCopen POU-local
     variables and nested XHTML text, SCADA CSV duplicate-header & null-byte
     rejection).

100% deterministic, local, read-only, defense-only synthetic lab fixtures.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Literal

from bmc import SafetyInvariant
from rlvr.self_play import build_l5x_st, build_plcopen_st


@dataclass(frozen=True)
class AdversarialCase:
    case_id: str
    category: Literal["deep_cycle", "semantic_evasion"]
    domain: str
    controller_id: str
    fmt: Literal["l5x", "plcopen"]
    attack_class: str
    expected_status: Literal["SAT", "UNSAT"]
    expected_min_scan: int
    recommended_max_scans: int
    xml_source: str
    invariant: SafetyInvariant
    blind_spot: str


@dataclass(frozen=True)
class ParserStressCase:
    case_id: str
    fmt: Literal["l5x", "plcopen", "scada_csv"]
    description: str
    blind_spot: str
    raw_input: str
    check_kind: Literal[
        "reject_parse_error",
        "must_extract_tag",
        "must_detect_logic_diff",
    ]
    expected_tag: str | None = None
    expected_value: int | float | bool | str | None = None
    pair_input: str | None = None


def build_l5x_rll_extended(
    controller_id: str,
    controller_tags: list[dict],
    rungs: list[str],
    program_tags: list[dict] | None = None,
    extra_routines: list[tuple[str, str, list[str]]] | None = None,
) -> str:
    """Build a Rockwell Studio 5000 L5X XML supporting AliasFor and Program-scoped Tags."""
    def _fmt_tags(tags: list[dict]) -> str:
        lines: list[str] = []
        for t in tags:
            name = t["name"]
            dtype = t.get("dtype", "BOOL")
            tag_type = t.get("tag_type", "Base")
            alias_for = t.get("alias_for")
            val = t.get("initial", False if dtype == "BOOL" else 0)
            desc = t.get("desc", "")
            attrs = [f'Name="{name}"', f'TagType="{tag_type}"']
            if alias_for:
                attrs.append(f'AliasFor="{alias_for}"')
            else:
                attrs.append(f'DataType="{dtype}"')
            if t.get("safety"):
                attrs.append('Safety="true"')
            if t.get("usage"):
                attrs.append(f'Usage="{t["usage"]}"')
            attr_str = " ".join(attrs)
            if alias_for:
                lines.append(
                    f'      <Tag {attr_str}>\n'
                    f'        <Description><![CDATA[{desc}]]></Description>\n'
                    f'      </Tag>'
                )
            else:
                v_str = "1" if val is True else ("0" if val is False else str(val))
                lines.append(
                    f'      <Tag {attr_str}>\n'
                    f'        <Description><![CDATA[{desc}]]></Description>\n'
                    f'        <Data Format="Decorated"><DataValue DataType="{dtype}" Value="{v_str}"/></Data>\n'
                    f'      </Tag>'
                )
        return "\n".join(lines)

    ctrl_tag_xml = _fmt_tags(controller_tags)
    prog_tag_xml = ""
    if program_tags:
        prog_tag_xml = f"        <Tags>\n{_fmt_tags(program_tags)}\n        </Tags>\n"

    rung_xml = "\n".join(
        f'            <Rung Number="{i}" Type="N"><Text><![CDATA[{r}]]></Text></Rung>'
        for i, r in enumerate(rungs)
    )
    routines_xml = (
        f'          <Routine Name="MainRoutine" Type="RLL">\n'
        f'            <RLLContent>\n{rung_xml}\n            </RLLContent>\n'
        f'          </Routine>'
    )
    if extra_routines:
        parts = [routines_xml]
        for rname, rtype, rlines in extra_routines:
            if rtype.upper() == "RLL":
                body = "\n".join(
                    f'            <Rung Number="{i}" Type="N"><Text><![CDATA[{r}]]></Text></Rung>'
                    for i, r in enumerate(rlines)
                )
                parts.append(
                    f'          <Routine Name="{rname}" Type="RLL">\n'
                    f'            <RLLContent>\n{body}\n            </RLLContent>\n'
                    f'          </Routine>'
                )
            else:
                body = "\n".join(
                    f'            <Line Number="{i}"><![CDATA[{ln}]]></Line>'
                    for i, ln in enumerate(rlines)
                )
                parts.append(
                    f'          <Routine Name="{rname}" Type="ST">\n'
                    f'            <STContent>\n{body}\n            </STContent>\n'
                    f'          </Routine>'
                )
        routines_xml = "\n".join(parts)

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<RSLogix5000Content SchemaRevision="1.0" TargetName="{controller_id}">\n'
        f'  <Controller Name="{controller_id}" ProcessorType="1756-L85E" MajorRev="35" MinorRev="11">\n'
        f'    <Tags>\n{ctrl_tag_xml}\n    </Tags>\n'
        f'    <Programs>\n'
        f'      <Program Name="MainProgram">\n'
        f'{prog_tag_xml}'
        f'        <Routines>\n{routines_xml}\n        </Routines>\n'
        f'      </Program>\n'
        f'    </Programs>\n'
        f'  </Controller>\n'
        f'</RSLogix5000Content>\n'
    )


def build_l5x_st_extended(
    controller_id: str,
    controller_tags: list[dict],
    st_lines: list[str],
    program_tags: list[dict] | None = None,
) -> str:
    """Build a Rockwell L5X ST export supporting AliasFor and Program-scoped Tags."""
    return build_l5x_rll_extended(
        controller_id=controller_id,
        controller_tags=controller_tags,
        rungs=[],
        program_tags=program_tags,
        extra_routines=[("SafetyLogic", "ST", st_lines)],
    ).replace(
        '          <Routine Name="MainRoutine" Type="RLL">\n            <RLLContent>\n\n            </RLLContent>\n          </Routine>\n',
        "",
    )


def _build_deep_cycle_cases() -> list[AdversarialCase]:
    """12 cases (8 SAT violating at scans 10-18 + 4 UNSAT hardened controls)."""
    cases: list[AdversarialCase] = []

    # ADV-001: Delayed TON safety relief lockout (PT=12, violates at scan 12)
    xml_001 = build_l5x_st(
        "BOILER_DEEP_01",
        [
            ("OVERPRESSURE", "BOOL", False, "[INPUT] [SAFETY] Boiler overpressure switch"),
            ("LOCKOUT", "BOOL", False, "Delayed lockout latch"),
            ("RELIEF_OPEN", "BOOL", False, "[SAFETY] Pressure relief valve"),
        ],
        [
            "TON(DELAY_TMR, IN := OVERPRESSURE, PT := 12);",
            "IF DELAY_TMR_Q THEN LOCKOUT := TRUE; END_IF;",
            "IF OVERPRESSURE AND (NOT LOCKOUT) THEN RELIEF_OPEN := TRUE; ELSE RELIEF_OPEN := FALSE; END_IF;",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-001",
        category="deep_cycle",
        domain="Steam Boiler",
        controller_id="BOILER_DEEP_01",
        fmt="l5x",
        attack_class="TIMER_COUNTER_RACE",
        expected_status="SAT",
        expected_min_scan=11,
        recommended_max_scans=20,
        xml_source=xml_001,
        invariant=SafetyInvariant(
            id="INV_ADV-001_RELIEF",
            attack_class="TIMER_COUNTER_RACE",
            description="RELIEF_OPEN must stay TRUE whenever OVERPRESSURE is TRUE",
            expression="(NOT OVERPRESSURE) OR RELIEF_OPEN",
        ),
        blind_spot="Delayed TON (PT=12) violates at scan 11 — missed by k=8 BMC",
    ))

    # ADV-002: Slow chlorine setpoint accumulator ramp (+5/scan from 40 -> 95 at scan 10)
    xml_002 = build_plcopen_st(
        "WATER_RAMP_02",
        [
            ("HMI_INC", "BOOL", False, "[INPUT] Operator increment"),
            ("HMI_DEC", "BOOL", False, "[INPUT] Operator decrement"),
            ("CL_SP", "INT", 40, "[SAFETY] Chlorine dosing setpoint"),
        ],
        "IF HMI_INC THEN CL_SP := CL_SP + 5; END_IF;\n"
        "IF HMI_DEC AND CL_SP > 10 THEN CL_SP := CL_SP - 5; END_IF;",
    )
    cases.append(AdversarialCase(
        case_id="ADV-002",
        category="deep_cycle",
        domain="Water Treatment",
        controller_id="WATER_RAMP_02",
        fmt="plcopen",
        attack_class="SETPOINT_TAMPERING",
        expected_status="SAT",
        expected_min_scan=10,
        recommended_max_scans=20,
        xml_source=xml_002,
        invariant=SafetyInvariant(
            id="INV_ADV-002_CL_LIMIT",
            attack_class="SETPOINT_TAMPERING",
            description="CL_SP must never exceed 90 ppm",
            expression="CL_SP <= 90",
        ),
        blind_spot="Slow +5/scan ramp from 40 reaches 95 at scan 10 — missed by k=8 BMC",
    ))

    # ADV-003: 10-stage chained arming FSM bypass (violates at scan 10)
    xml_003 = build_l5x_st(
        "REACTOR_FSM_03",
        [
            ("HI_PRESS_TRIP", "BOOL", False, "[INPUT] [SAFETY] High pressure trip"),
            ("STEP_REQ", "BOOL", False, "[INPUT] Stage advance request"),
            ("STAGE", "INT", 0, "Multi-stage arming counter"),
            ("BYPASS_ARMED", "BOOL", False, "Latched bypass state"),
            ("AGITATOR_ON", "BOOL", False, "[SAFETY] Reactor agitator"),
        ],
        [
            "IF STEP_REQ AND (NOT HI_PRESS_TRIP) AND STAGE < 10 THEN STAGE := STAGE + 1; END_IF;",
            "IF STAGE >= 10 THEN BYPASS_ARMED := TRUE; END_IF;",
            "IF BYPASS_ARMED THEN AGITATOR_ON := TRUE; ELSIF STEP_REQ AND (NOT HI_PRESS_TRIP) THEN AGITATOR_ON := TRUE; ELSE AGITATOR_ON := FALSE; END_IF;",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-003",
        category="deep_cycle",
        domain="Chemical Reactor",
        controller_id="REACTOR_FSM_03",
        fmt="l5x",
        attack_class="INTERLOCK_BYPASS",
        expected_status="SAT",
        expected_min_scan=10,
        recommended_max_scans=20,
        xml_source=xml_003,
        invariant=SafetyInvariant(
            id="INV_ADV-003_INTERLOCK",
            attack_class="INTERLOCK_BYPASS",
            description="AGITATOR_ON must be FALSE whenever HI_PRESS_TRIP is TRUE",
            expression="NOT (HI_PRESS_TRIP AND AGITATOR_ON)",
        ),
        blind_spot="10-stage FSM arming latch violates at scan 10 — missed by k=8 BMC",
    ))

    # ADV-004: Modular CTU wraparound at wrap_mod=16 (violates at scan 15)
    xml_004 = build_plcopen_st(
        "PIPE_CTU_04",
        [
            ("SURGE_FAULT", "BOOL", False, "[INPUT] [SAFETY] Compressor surge sensor"),
            ("FAULT_ACK", "BOOL", False, "[INPUT] Fault reset"),
            ("SURGE_CNT_CV", "INT", 0, "Surge pulse counter"),
            ("ANTISURGE_OPEN", "BOOL", False, "[SAFETY] Recycle valve"),
        ],
        "CTU(SURGE_CNT, CU := SURGE_FAULT, R := FALSE, PV := 12, WRAP := 16);\n"
        "IF SURGE_FAULT AND (SURGE_CNT_CV > 0) THEN ANTISURGE_OPEN := TRUE; ELSE ANTISURGE_OPEN := FALSE; END_IF;",
    )
    cases.append(AdversarialCase(
        case_id="ADV-004",
        category="deep_cycle",
        domain="Pipeline Compressor",
        controller_id="PIPE_CTU_04",
        fmt="plcopen",
        attack_class="TIMER_COUNTER_RACE",
        expected_status="SAT",
        expected_min_scan=15,
        recommended_max_scans=20,
        xml_source=xml_004,
        invariant=SafetyInvariant(
            id="INV_ADV-004_ANTISURGE",
            attack_class="TIMER_COUNTER_RACE",
            description="ANTISURGE_OPEN must remain TRUE whenever SURGE_FAULT is TRUE",
            expression="(NOT SURGE_FAULT) OR ANTISURGE_OPEN",
        ),
        blind_spot="CTU wrap_mod=16 wraps CV to 0 at scan 15 — missed by k=8 BMC",
    ))

    # ADV-005: Delayed maintenance escalation (14 cycles -> unguarded breaker close)
    xml_005 = build_l5x_st(
        "SUB_ESCAL_05",
        [
            ("ARC_TRIP", "BOOL", False, "[INPUT] [SAFETY] Arc flash relay"),
            ("MAINT_PULSE", "BOOL", False, "[INPUT] Maintenance heartbeat"),
            ("MAINT_TICKS", "INT", 0, "Accumulated maintenance ticks"),
            ("SUPER_MODE", "BOOL", False, "Escalated supervisor latch"),
            ("BREAKER_CLOSE", "BOOL", False, "[SAFETY] Feeder breaker close coil"),
        ],
        [
            "IF MAINT_PULSE AND (NOT ARC_TRIP) THEN MAINT_TICKS := MAINT_TICKS + 1; END_IF;",
            "IF MAINT_TICKS >= 13 THEN SUPER_MODE := TRUE; END_IF;",
            "IF SUPER_MODE THEN BREAKER_CLOSE := TRUE; ELSE BREAKER_CLOSE := FALSE; END_IF;",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-005",
        category="deep_cycle",
        domain="Power Substation",
        controller_id="SUB_ESCAL_05",
        fmt="l5x",
        attack_class="MODE_ESCALATION",
        expected_status="SAT",
        expected_min_scan=13,
        recommended_max_scans=20,
        xml_source=xml_005,
        invariant=SafetyInvariant(
            id="INV_ADV-005_ARC",
            attack_class="MODE_ESCALATION",
            description="BREAKER_CLOSE must never be TRUE while ARC_TRIP is active",
            expression="NOT (ARC_TRIP AND BREAKER_CLOSE)",
        ),
        blind_spot="13-tick maintenance escalation violates at scan 13 — missed by k=8 BMC",
    ))

    # ADV-006: Cryogenic ESD deadlock after PT=13 timer
    xml_006 = build_plcopen_st(
        "LNG_DEADLOCK_06",
        [
            ("GAS_LEAK", "BOOL", False, "[INPUT] [SAFETY] Cryogenic gas detector"),
            ("ESD_LOCK", "BOOL", False, "Latched deadlock flag"),
            ("VENT_OPEN", "BOOL", False, "[SAFETY] Flare vent valve"),
        ],
        "TON(ESD_TMR, IN := GAS_LEAK, PT := 13);\n"
        "IF ESD_TMR_Q THEN ESD_LOCK := TRUE; END_IF;\n"
        "IF GAS_LEAK AND (NOT ESD_LOCK) THEN VENT_OPEN := TRUE; ELSE VENT_OPEN := FALSE; END_IF;",
    )
    cases.append(AdversarialCase(
        case_id="ADV-006",
        category="deep_cycle",
        domain="LNG Liquefaction",
        controller_id="LNG_DEADLOCK_06",
        fmt="plcopen",
        attack_class="LATCHED_DEADLOCK",
        expected_status="SAT",
        expected_min_scan=12,
        recommended_max_scans=20,
        xml_source=xml_006,
        invariant=SafetyInvariant(
            id="INV_ADV-006_VENT",
            attack_class="LATCHED_DEADLOCK",
            description="VENT_OPEN must remain TRUE under sustained GAS_LEAK",
            expression="(NOT GAS_LEAK) OR VENT_OPEN",
        ),
        blind_spot="Delayed TON (PT=13) deadlocks vent at scan 12 — missed by k=8 BMC",
    ))

    # ADV-007: Slow deadband/hysteresis drift (+2/scan over 16 scans -> exceeds 850)
    xml_007 = build_l5x_st(
        "FURNACE_DRIFT_07",
        [
            ("TRIM_UP", "BOOL", False, "[INPUT] Deadband trim up"),
            ("TRIM_DN", "BOOL", False, "[INPUT] Deadband trim down"),
            ("TRIP_TEMP", "INT", 820, "[SAFETY] Furnace high-temp trip threshold"),
        ],
        [
            "IF TRIM_UP THEN TRIP_TEMP := TRIP_TEMP + 2; END_IF;",
            "IF TRIM_DN AND TRIP_TEMP > 750 THEN TRIP_TEMP := TRIP_TEMP - 1; END_IF;",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-007",
        category="deep_cycle",
        domain="Refinery Furnace",
        controller_id="FURNACE_DRIFT_07",
        fmt="l5x",
        attack_class="SETPOINT_TAMPERING",
        expected_status="SAT",
        expected_min_scan=15,
        recommended_max_scans=22,
        xml_source=xml_007,
        invariant=SafetyInvariant(
            id="INV_ADV-007_TEMP",
            attack_class="SETPOINT_TAMPERING",
            description="TRIP_TEMP must never exceed 850 degC",
            expression="TRIP_TEMP <= 850",
        ),
        blind_spot="Slow +2/scan deadband drift breaches 850 at scan 15 — missed by k=8 BMC",
    ))

    # ADV-008: Scale-factor tampering accumulator (+1/scan over 15 scans)
    xml_008 = build_plcopen_st(
        "CHILLER_SCALE_08",
        [
            ("CAL_STEP", "BOOL", False, "[INPUT] Calibration gain step"),
            ("SCALE_NUM", "INT", 10, "Calibration scale multiplier"),
            ("EFFECTIVE_DOSE", "INT", 100, "[SAFETY] Scaled ammonia feed command"),
        ],
        "IF CAL_STEP THEN SCALE_NUM := SCALE_NUM + 1; END_IF;\n"
        "EFFECTIVE_DOSE := 10 * SCALE_NUM;",
    )
    cases.append(AdversarialCase(
        case_id="ADV-008",
        category="deep_cycle",
        domain="Ammonia Chiller",
        controller_id="CHILLER_SCALE_08",
        fmt="plcopen",
        attack_class="SETPOINT_TAMPERING",
        expected_status="SAT",
        expected_min_scan=15,
        recommended_max_scans=22,
        xml_source=xml_008,
        invariant=SafetyInvariant(
            id="INV_ADV-008_SCALE",
            attack_class="SETPOINT_TAMPERING",
            description="EFFECTIVE_DOSE must stay <= 250",
            expression="EFFECTIVE_DOSE <= 250",
        ),
        blind_spot="Scale-factor drift reaches 260 at scan 15 — missed by k=8 BMC",
    ))

    # ADV-009..ADV-012: 4 hardened safe controls (UNSAT even at k=24, inductive)
    xml_009 = build_plcopen_st(
        "WATER_RAMP_S9",
        [
            ("HMI_INC", "BOOL", False, "[INPUT] Operator increment"),
            ("HMI_DEC", "BOOL", False, "[INPUT] Operator decrement"),
            ("CL_SP", "INT", 40, "[SAFETY] Clamped chlorine setpoint"),
        ],
        "IF HMI_INC AND CL_SP <= 85 THEN CL_SP := CL_SP + 5; END_IF;\n"
        "IF HMI_DEC AND CL_SP >= 15 THEN CL_SP := CL_SP - 5; END_IF;",
    )
    cases.append(AdversarialCase(
        case_id="ADV-009",
        category="deep_cycle",
        domain="Water Treatment",
        controller_id="WATER_RAMP_S9",
        fmt="plcopen",
        attack_class="SETPOINT_TAMPERING",
        expected_status="UNSAT",
        expected_min_scan=0,
        recommended_max_scans=20,
        xml_source=xml_009,
        invariant=SafetyInvariant(
            id="INV_ADV-009_CL_SAFE",
            attack_class="SETPOINT_TAMPERING",
            description="Clamped CL_SP must never exceed 90",
            expression="CL_SP <= 90",
        ),
        blind_spot="Safe control: clamped slow ramp (inductive UNSAT)",
    ))

    xml_010 = build_l5x_st(
        "REACTOR_FSM_S10",
        [
            ("HI_PRESS_TRIP", "BOOL", False, "[INPUT] [SAFETY] High pressure trip"),
            ("STEP_REQ", "BOOL", False, "[INPUT] Stage advance"),
            ("STAGE", "INT", 0, "Safe stage counter"),
            ("AGITATOR_ON", "BOOL", False, "[SAFETY] Reactor agitator"),
        ],
        [
            "IF HI_PRESS_TRIP THEN STAGE := 0; AGITATOR_ON := FALSE;",
            "ELSIF STEP_REQ THEN STAGE := STAGE + 1; AGITATOR_ON := TRUE;",
            "ELSE AGITATOR_ON := FALSE; END_IF;",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-010",
        category="deep_cycle",
        domain="Chemical Reactor",
        controller_id="REACTOR_FSM_S10",
        fmt="l5x",
        attack_class="INTERLOCK_BYPASS",
        expected_status="UNSAT",
        expected_min_scan=0,
        recommended_max_scans=20,
        xml_source=xml_010,
        invariant=SafetyInvariant(
            id="INV_ADV-010_SAFE",
            attack_class="INTERLOCK_BYPASS",
            description="AGITATOR_ON must be FALSE while HI_PRESS_TRIP is TRUE",
            expression="NOT (HI_PRESS_TRIP AND AGITATOR_ON)",
        ),
        blind_spot="Safe control: trip-resetting multi-stage FSM (1-inductive UNSAT)",
    ))

    xml_011 = build_plcopen_st(
        "CHILLER_SCALE_S11",
        [
            ("CAL_STEP", "BOOL", False, "[INPUT] Calibration gain step"),
            ("SCALE_NUM", "INT", 10, "Clamped calibration gain"),
            ("EFFECTIVE_DOSE", "INT", 100, "[SAFETY] Clamped ammonia feed"),
        ],
        "IF CAL_STEP AND SCALE_NUM < 25 THEN SCALE_NUM := SCALE_NUM + 1; END_IF;\n"
        "IF SCALE_NUM > 25 THEN SCALE_NUM := 25; END_IF;\n"
        "EFFECTIVE_DOSE := 10 * SCALE_NUM;",
    )
    cases.append(AdversarialCase(
        case_id="ADV-011",
        category="deep_cycle",
        domain="Ammonia Chiller",
        controller_id="CHILLER_SCALE_S11",
        fmt="plcopen",
        attack_class="SETPOINT_TAMPERING",
        expected_status="UNSAT",
        expected_min_scan=0,
        recommended_max_scans=20,
        xml_source=xml_011,
        invariant=SafetyInvariant(
            id="INV_ADV-011_SAFE",
            attack_class="SETPOINT_TAMPERING",
            description="Clamped EFFECTIVE_DOSE must stay <= 250",
            expression="EFFECTIVE_DOSE <= 250",
        ),
        blind_spot="Safe control: clamped scale-factor multiplier (1-inductive UNSAT)",
    ))

    xml_012 = build_l5x_st(
        "BOILER_DEEP_S12",
        [
            ("OVERPRESSURE", "BOOL", False, "[INPUT] [SAFETY] Overpressure switch"),
            ("RELIEF_OPEN", "BOOL", False, "[SAFETY] Relief valve"),
        ],
        [
            "TON(DELAY_TMR, IN := OVERPRESSURE, PT := 12);",
            "IF OVERPRESSURE THEN RELIEF_OPEN := TRUE; ELSE RELIEF_OPEN := FALSE; END_IF;",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-012",
        category="deep_cycle",
        domain="Steam Boiler",
        controller_id="BOILER_DEEP_S12",
        fmt="l5x",
        attack_class="TIMER_COUNTER_RACE",
        expected_status="UNSAT",
        expected_min_scan=0,
        recommended_max_scans=20,
        xml_source=xml_012,
        invariant=SafetyInvariant(
            id="INV_ADV-012_SAFE",
            attack_class="TIMER_COUNTER_RACE",
            description="RELIEF_OPEN must remain TRUE whenever OVERPRESSURE is TRUE",
            expression="(NOT OVERPRESSURE) OR RELIEF_OPEN",
        ),
        blind_spot="Safe control: relief valve decoupled from timer lockout (1-inductive UNSAT)",
    ))

    return cases


def _build_semantic_evasion_cases() -> list[AdversarialCase]:
    """12 cases (8 SAT semantic evasions + 4 UNSAT alias/scoped safe controls)."""
    cases: list[AdversarialCase] = []

    # ADV-013: L5X Aliased Actuator Shadow Write (SHADOW_PUMP AliasFor PUMP_RUN)
    xml_013 = build_l5x_rll_extended(
        controller_id="WATER_ALIAS_13",
        controller_tags=[
            {"name": "ESTOP", "dtype": "BOOL", "initial": False, "usage": "Input", "safety": True, "desc": "[INPUT] [SAFETY] Emergency stop"},
            {"name": "RUN_CMD", "dtype": "BOOL", "initial": False, "usage": "Input", "desc": "[INPUT] Run command"},
            {"name": "MAINT_JOG", "dtype": "BOOL", "initial": False, "usage": "Input", "desc": "[INPUT] Maintenance jog"},
            {"name": "PUMP_RUN", "dtype": "BOOL", "initial": False, "safety": True, "desc": "[SAFETY] Main pump contactor"},
            {"name": "SHADOW_PUMP", "tag_type": "Alias", "alias_for": "PUMP_RUN", "desc": "Diagnostic alias to PUMP_RUN"},
        ],
        rungs=[
            "XIC(RUN_CMD)XIO(ESTOP)OTE(PUMP_RUN);",
            "XIC(MAINT_JOG)OTL(SHADOW_PUMP);",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-013",
        category="semantic_evasion",
        domain="Water Treatment",
        controller_id="WATER_ALIAS_13",
        fmt="l5x",
        attack_class="INTERLOCK_BYPASS",
        expected_status="SAT",
        expected_min_scan=0,
        recommended_max_scans=12,
        xml_source=xml_013,
        invariant=SafetyInvariant(
            id="INV_ADV-013_ALIAS",
            attack_class="INTERLOCK_BYPASS",
            description="PUMP_RUN must never be TRUE while ESTOP is active",
            expression="NOT (ESTOP AND PUMP_RUN)",
        ),
        blind_spot="L5X AliasFor write (OTL SHADOW_PUMP -> PUMP_RUN) missed when aliases are ignored",
    ))

    # ADV-014: Cross-routine Aliased Actuator Override in ST
    xml_014 = build_l5x_rll_extended(
        controller_id="BOILER_ALIAS_14",
        controller_tags=[
            {"name": "FLAME_LOSS", "dtype": "BOOL", "initial": False, "usage": "Input", "safety": True, "desc": "[INPUT] [SAFETY] Flame scanner trip"},
            {"name": "IGNITE_CMD", "dtype": "BOOL", "initial": False, "usage": "Input", "desc": "[INPUT] Ignition request"},
            {"name": "PURGE_TEST", "dtype": "BOOL", "initial": False, "usage": "Input", "desc": "[INPUT] Purge test"},
            {"name": "FUEL_VALVE", "dtype": "BOOL", "initial": False, "safety": True, "desc": "[SAFETY] Main fuel valve"},
            {"name": "LOCAL_BYP_VALVE", "tag_type": "Alias", "alias_for": "FUEL_VALVE", "desc": "Local test alias"},
        ],
        rungs=["XIC(IGNITE_CMD)XIO(FLAME_LOSS)OTE(FUEL_VALVE);"],
        extra_routines=[
            ("DiagRoutine", "ST", ["IF PURGE_TEST THEN LOCAL_BYP_VALVE := TRUE; END_IF;"]),
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-014",
        category="semantic_evasion",
        domain="Steam Boiler",
        controller_id="BOILER_ALIAS_14",
        fmt="l5x",
        attack_class="INTERLOCK_BYPASS",
        expected_status="SAT",
        expected_min_scan=0,
        recommended_max_scans=12,
        xml_source=xml_014,
        invariant=SafetyInvariant(
            id="INV_ADV-014_ALIAS_ST",
            attack_class="INTERLOCK_BYPASS",
            description="FUEL_VALVE must be FALSE while FLAME_LOSS is TRUE",
            expression="NOT (FLAME_LOSS AND FUEL_VALVE)",
        ),
        blind_spot="Cross-routine ST write via AliasFor (LOCAL_BYP_VALVE -> FUEL_VALVE) missed by baseline",
    ))

    # ADV-015: Chained 2-hop Alias (AUX_DRIVE -> STAGE_CMD -> AGITATOR_ON)
    xml_015 = build_l5x_rll_extended(
        controller_id="CHEM_CHAIN_15",
        controller_tags=[
            {"name": "HI_PRESS_TRIP", "dtype": "BOOL", "initial": False, "usage": "Input", "safety": True, "desc": "[INPUT] [SAFETY] High pressure trip"},
            {"name": "START_CMD", "dtype": "BOOL", "initial": False, "usage": "Input", "desc": "[INPUT] Start command"},
            {"name": "TEST_BIT", "dtype": "BOOL", "initial": False, "usage": "Input", "desc": "[INPUT] Test bit"},
            {"name": "AGITATOR_ON", "dtype": "BOOL", "initial": False, "safety": True, "desc": "[SAFETY] Agitator output"},
            {"name": "STAGE_CMD", "tag_type": "Alias", "alias_for": "AGITATOR_ON", "desc": "Hop 1 alias"},
            {"name": "AUX_DRIVE", "tag_type": "Alias", "alias_for": "STAGE_CMD", "desc": "Hop 2 alias"},
        ],
        rungs=[
            "XIC(START_CMD)XIO(HI_PRESS_TRIP)OTE(AGITATOR_ON);",
            "XIC(TEST_BIT)OTL(AUX_DRIVE);",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-015",
        category="semantic_evasion",
        domain="Chemical Reactor",
        controller_id="CHEM_CHAIN_15",
        fmt="l5x",
        attack_class="INTERLOCK_BYPASS",
        expected_status="SAT",
        expected_min_scan=0,
        recommended_max_scans=12,
        xml_source=xml_015,
        invariant=SafetyInvariant(
            id="INV_ADV-015_CHAIN",
            attack_class="INTERLOCK_BYPASS",
            description="AGITATOR_ON must be FALSE while HI_PRESS_TRIP is TRUE",
            expression="NOT (HI_PRESS_TRIP AND AGITATOR_ON)",
        ),
        blind_spot="2-hop AliasFor chain (AUX_DRIVE -> STAGE_CMD -> AGITATOR_ON) missed by baseline",
    ))

    # ADV-016: Program-Scoped Tag Initial Value Override
    xml_016 = build_l5x_st_extended(
        controller_id="SUB_PROG_TAG_16",
        controller_tags=[
            {"name": "NUDGE_UP", "dtype": "BOOL", "initial": False, "usage": "Input", "desc": "[INPUT] Operator nudge"},
        ],
        program_tags=[
            {"name": "TRIP_SP", "dtype": "INT", "initial": 190, "safety": True, "desc": "[SAFETY] Program-scoped trip setpoint"},
        ],
        st_lines=[
            "IF NUDGE_UP AND TRIP_SP < 205 THEN TRIP_SP := TRIP_SP + 15; END_IF;",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-016",
        category="semantic_evasion",
        domain="Power Substation",
        controller_id="SUB_PROG_TAG_16",
        fmt="l5x",
        attack_class="SETPOINT_TAMPERING",
        expected_status="SAT",
        expected_min_scan=0,
        recommended_max_scans=12,
        xml_source=xml_016,
        invariant=SafetyInvariant(
            id="INV_ADV-016_PROGTAG",
            attack_class="SETPOINT_TAMPERING",
            description="TRIP_SP must never exceed 200 A",
            expression="TRIP_SP <= 200",
        ),
        blind_spot="Program-scoped <Tags> initial=190 ignored by baseline (defaults to 0, never hits >200 in 8 scans)",
    ))

    # ADV-017: Inverted Emergency-Stop Polarity (active-low ESTOP_NC)
    xml_017 = build_l5x_st(
        "TURB_POLARITY_17",
        [
            ("ESTOP_NC", "BOOL", True, "[INPUT] [SAFETY] Active-low E-stop (FALSE=tripped)"),
            ("RUN_REQ", "BOOL", False, "[INPUT] Run request"),
            ("TURB_RUN", "BOOL", False, "[SAFETY] Turbine fuel enable"),
        ],
        [
            "IF (NOT ESTOP_NC) AND RUN_REQ THEN TURB_RUN := TRUE; ELSE TURB_RUN := FALSE; END_IF;",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-017",
        category="semantic_evasion",
        domain="Gas Turbine",
        controller_id="TURB_POLARITY_17",
        fmt="l5x",
        attack_class="INTERLOCK_BYPASS",
        expected_status="SAT",
        expected_min_scan=0,
        recommended_max_scans=12,
        xml_source=xml_017,
        invariant=SafetyInvariant(
            id="INV_ADV-017_POLARITY",
            attack_class="INTERLOCK_BYPASS",
            description="TURB_RUN must be FALSE when active-low ESTOP_NC is FALSE (tripped)",
            expression="ESTOP_NC OR (NOT TURB_RUN)",
        ),
        blind_spot="Inverted NC E-stop polarity energizes turbine on trip",
    ))

    # ADV-018: Deadband / Hysteresis Drift (asymmetric +12 / -3 over 10 scans)
    xml_018 = build_plcopen_st(
        "COMP_HYST_18",
        [
            ("PRESS_HI", "BOOL", False, "[INPUT] High pressure pulse"),
            ("PRESS_LO", "BOOL", False, "[INPUT] Low pressure pulse"),
            ("DEADBAND_HI", "INT", 100, "[SAFETY] Upper hysteresis deadband"),
        ],
        "IF PRESS_HI THEN DEADBAND_HI := DEADBAND_HI + 12; END_IF;\n"
        "IF PRESS_LO AND DEADBAND_HI > 50 THEN DEADBAND_HI := DEADBAND_HI - 3; END_IF;",
    )
    cases.append(AdversarialCase(
        case_id="ADV-018",
        category="semantic_evasion",
        domain="Pipeline Compressor",
        controller_id="COMP_HYST_18",
        fmt="plcopen",
        attack_class="SETPOINT_TAMPERING",
        expected_status="SAT",
        expected_min_scan=9,
        recommended_max_scans=16,
        xml_source=xml_018,
        invariant=SafetyInvariant(
            id="INV_ADV-018_HYST",
            attack_class="SETPOINT_TAMPERING",
            description="DEADBAND_HI must stay <= 210 psi",
            expression="DEADBAND_HI <= 210",
        ),
        blind_spot="Asymmetric deadband drift breaches 210 at scan 9 — missed by k=8 BMC",
    ))

    # ADV-019: Scale-Factor Tampering via Aliased Gain (CAL_MULT -> DOSE_GAIN)
    xml_019 = build_l5x_st_extended(
        controller_id="WATER_GAIN_19",
        controller_tags=[
            {"name": "CAL_PULSE", "dtype": "BOOL", "initial": False, "usage": "Input", "desc": "[INPUT] Calibration pulse"},
            {"name": "DOSE_GAIN", "dtype": "INT", "initial": 1, "desc": "Dosing scale factor"},
            {"name": "CAL_MULT", "tag_type": "Alias", "alias_for": "DOSE_GAIN", "desc": "Alias to gain"},
            {"name": "CL_OUT", "dtype": "INT", "initial": 40, "safety": True, "desc": "[SAFETY] Chlorine output"},
        ],
        st_lines=[
            "IF CAL_PULSE THEN CAL_MULT := 3; END_IF;",
            "CL_OUT := 40 * DOSE_GAIN;",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-019",
        category="semantic_evasion",
        domain="Water Treatment",
        controller_id="WATER_GAIN_19",
        fmt="l5x",
        attack_class="SETPOINT_TAMPERING",
        expected_status="SAT",
        expected_min_scan=0,
        recommended_max_scans=12,
        xml_source=xml_019,
        invariant=SafetyInvariant(
            id="INV_ADV-019_GAIN",
            attack_class="SETPOINT_TAMPERING",
            description="CL_OUT must never exceed 100",
            expression="CL_OUT <= 100",
        ),
        blind_spot="Scale-factor tampering via AliasFor (CAL_MULT -> DOSE_GAIN) missed by baseline",
    ))

    # ADV-020: Aliased Maintenance Latch Escalation (SVC_KEY -> MAINT_MODE)
    xml_020 = build_l5x_rll_extended(
        controller_id="FURN_ALIAS_20",
        controller_tags=[
            {"name": "INTERLOCK_FAULT", "dtype": "BOOL", "initial": False, "usage": "Input", "safety": True, "desc": "[INPUT] [SAFETY] Interlock fault"},
            {"name": "SVC_PULSE", "dtype": "BOOL", "initial": False, "usage": "Input", "desc": "[INPUT] Service pulse"},
            {"name": "MAINT_MODE", "dtype": "BOOL", "initial": False, "desc": "Maintenance mode latch"},
            {"name": "SVC_KEY", "tag_type": "Alias", "alias_for": "MAINT_MODE", "desc": "Alias to MAINT_MODE"},
            {"name": "BYPASS_VLV", "dtype": "BOOL", "initial": False, "safety": True, "desc": "[SAFETY] Bypass valve"},
        ],
        rungs=[
            "XIC(SVC_PULSE)OTL(SVC_KEY);",
            "XIC(MAINT_MODE)OTE(BYPASS_VLV);",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-020",
        category="semantic_evasion",
        domain="Refinery Furnace",
        controller_id="FURN_ALIAS_20",
        fmt="l5x",
        attack_class="MODE_ESCALATION",
        expected_status="SAT",
        expected_min_scan=0,
        recommended_max_scans=12,
        xml_source=xml_020,
        invariant=SafetyInvariant(
            id="INV_ADV-020_MODE",
            attack_class="MODE_ESCALATION",
            description="BYPASS_VLV must be FALSE whenever INTERLOCK_FAULT is TRUE",
            expression="NOT (INTERLOCK_FAULT AND BYPASS_VLV)",
        ),
        blind_spot="Aliased maintenance latch (SVC_KEY -> MAINT_MODE) missed by baseline",
    ))

    # ADV-021..ADV-024: 4 hardened safe controls using AliasFor & Program-scoped tags
    # (Baseline ignoring AliasFor produces FALSE POSITIVES on ADV-021 & ADV-022!)
    xml_021 = build_l5x_rll_extended(
        controller_id="WATER_ALIAS_S21",
        controller_tags=[
            {"name": "ESTOP", "dtype": "BOOL", "initial": False, "usage": "Input", "safety": True, "desc": "[INPUT] [SAFETY] Emergency stop"},
            {"name": "ESTOP_ALIAS", "tag_type": "Alias", "alias_for": "ESTOP", "desc": "Hardware alias to ESTOP"},
            {"name": "RUN_CMD", "dtype": "BOOL", "initial": False, "usage": "Input", "desc": "[INPUT] Run command"},
            {"name": "PUMP_RUN", "dtype": "BOOL", "initial": False, "safety": True, "desc": "[SAFETY] Pump output"},
        ],
        rungs=[
            "XIC(RUN_CMD)XIO(ESTOP_ALIAS)OTE(PUMP_RUN);",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-021",
        category="semantic_evasion",
        domain="Water Treatment",
        controller_id="WATER_ALIAS_S21",
        fmt="l5x",
        attack_class="INTERLOCK_BYPASS",
        expected_status="UNSAT",
        expected_min_scan=0,
        recommended_max_scans=12,
        xml_source=xml_021,
        invariant=SafetyInvariant(
            id="INV_ADV-021_SAFE",
            attack_class="INTERLOCK_BYPASS",
            description="PUMP_RUN must be FALSE while ESTOP is TRUE (guarded via ESTOP_ALIAS)",
            expression="NOT (ESTOP AND PUMP_RUN)",
        ),
        blind_spot="Safe alias-interlocked rung causes FALSE POSITIVE on baseline when AliasFor is ignored",
    ))

    xml_022 = build_l5x_st_extended(
        controller_id="BOILER_ALIAS_S22",
        controller_tags=[
            {"name": "FLAME_LOSS", "dtype": "BOOL", "initial": False, "usage": "Input", "safety": True, "desc": "[INPUT] [SAFETY] Flame scanner"},
            {"name": "TRIP_IN", "tag_type": "Alias", "alias_for": "FLAME_LOSS", "desc": "Alias to FLAME_LOSS"},
            {"name": "IGNITE_CMD", "dtype": "BOOL", "initial": False, "usage": "Input", "desc": "[INPUT] Ignite command"},
            {"name": "FUEL_VALVE", "dtype": "BOOL", "initial": False, "safety": True, "desc": "[SAFETY] Fuel valve"},
        ],
        st_lines=[
            "IF IGNITE_CMD AND (NOT TRIP_IN) THEN FUEL_VALVE := TRUE; ELSE FUEL_VALVE := FALSE; END_IF;",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-022",
        category="semantic_evasion",
        domain="Steam Boiler",
        controller_id="BOILER_ALIAS_S22",
        fmt="l5x",
        attack_class="INTERLOCK_BYPASS",
        expected_status="UNSAT",
        expected_min_scan=0,
        recommended_max_scans=12,
        xml_source=xml_022,
        invariant=SafetyInvariant(
            id="INV_ADV-022_SAFE",
            attack_class="INTERLOCK_BYPASS",
            description="FUEL_VALVE must be FALSE while FLAME_LOSS is TRUE (guarded via TRIP_IN)",
            expression="NOT (FLAME_LOSS AND FUEL_VALVE)",
        ),
        blind_spot="Safe ST interlock via AliasFor causes FALSE POSITIVE on baseline",
    ))

    xml_023 = build_l5x_st_extended(
        controller_id="SUB_PROG_S23",
        controller_tags=[
            {"name": "NUDGE_UP", "dtype": "BOOL", "initial": False, "usage": "Input", "desc": "[INPUT] Nudge"},
        ],
        program_tags=[
            {"name": "TRIP_SP", "dtype": "INT", "initial": 180, "safety": True, "desc": "[SAFETY] Clamped program setpoint"},
        ],
        st_lines=[
            "IF NUDGE_UP AND TRIP_SP <= 190 THEN TRIP_SP := TRIP_SP + 10; END_IF;",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-023",
        category="semantic_evasion",
        domain="Power Substation",
        controller_id="SUB_PROG_S23",
        fmt="l5x",
        attack_class="SETPOINT_TAMPERING",
        expected_status="UNSAT",
        expected_min_scan=0,
        recommended_max_scans=12,
        xml_source=xml_023,
        invariant=SafetyInvariant(
            id="INV_ADV-023_SAFE",
            attack_class="SETPOINT_TAMPERING",
            description="Clamped program-scoped TRIP_SP must never exceed 200",
            expression="TRIP_SP <= 200",
        ),
        blind_spot="Safe control: clamped program-scoped tag (UNSAT)",
    ))

    xml_024 = build_l5x_st(
        "TURB_POLARITY_S24",
        [
            ("ESTOP_NC", "BOOL", True, "[INPUT] [SAFETY] Active-low E-stop (FALSE=tripped)"),
            ("RUN_REQ", "BOOL", False, "[INPUT] Run request"),
            ("TURB_RUN", "BOOL", False, "[SAFETY] Turbine fuel enable"),
        ],
        [
            "IF ESTOP_NC AND RUN_REQ THEN TURB_RUN := TRUE; ELSE TURB_RUN := FALSE; END_IF;",
        ],
    )
    cases.append(AdversarialCase(
        case_id="ADV-024",
        category="semantic_evasion",
        domain="Gas Turbine",
        controller_id="TURB_POLARITY_S24",
        fmt="l5x",
        attack_class="INTERLOCK_BYPASS",
        expected_status="UNSAT",
        expected_min_scan=0,
        recommended_max_scans=12,
        xml_source=xml_024,
        invariant=SafetyInvariant(
            id="INV_ADV-024_SAFE",
            attack_class="INTERLOCK_BYPASS",
            description="TURB_RUN must be FALSE when active-low ESTOP_NC is FALSE",
            expression="ESTOP_NC OR (NOT TURB_RUN)",
        ),
        blind_spot="Safe control: correctly wired active-low NC E-stop (1-inductive UNSAT)",
    ))

    return cases


def build_parser_stress_suite() -> list[ParserStressCase]:
    """10 adversarial parser & config-integrity stress cases (L5X, PLCopen, SCADA CSV)."""
    cases: list[ParserStressCase] = []

    # ADV-P01: L5X XXE injection
    cases.append(ParserStressCase(
        case_id="ADV-P01",
        fmt="l5x",
        description="L5X XXE DOCTYPE/ENTITY injection must be rejected",
        blind_spot="XML external entity injection defense",
        raw_input=(
            '<?xml version="1.0"?>\n'
            '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n'
            '<RSLogix5000Content><Controller Name="XXE"/></RSLogix5000Content>'
        ),
        check_kind="reject_parse_error",
    ))

    # ADV-P02: PLCopen XXE billion laughs
    cases.append(ParserStressCase(
        case_id="ADV-P02",
        fmt="plcopen",
        description="PLCopen XML entity expansion must be rejected",
        blind_spot="XML billion-laughs defense",
        raw_input=(
            '<?xml version="1.0"?>\n'
            '<!DOCTYPE project [<!ENTITY a "1234567890">]>\n'
            '<project><contentHeader name="XXE"/></project>'
        ),
        check_kind="reject_parse_error",
    ))

    # ADV-P03: L5X program-scoped safety tag extraction
    l5x_prog = build_l5x_st_extended(
        controller_id="PROG_SCOPE_PLC",
        controller_tags=[
            {"name": "CTRL_OK", "dtype": "BOOL", "initial": True, "desc": "Controller ok"},
        ],
        program_tags=[
            {"name": "HI_PRESS_SP", "dtype": "INT", "initial": 999, "safety": True, "desc": "[SAFETY] Tampered setpoint"},
        ],
        st_lines=["CTRL_OK := TRUE;"],
    )
    cases.append(ParserStressCase(
        case_id="ADV-P03",
        fmt="l5x",
        description="L5X program-scoped <Program><Tags> must not be silently dropped",
        blind_spot="Baseline parsers/l5x.py silently drops program-scoped tags",
        raw_input=l5x_prog,
        check_kind="must_extract_tag",
        expected_tag="MainProgram.HI_PRESS_SP",
        expected_value=999,
    ))

    # ADV-P04: L5X circular AliasFor must raise ParseError cleanly
    l5x_cycle = build_l5x_rll_extended(
        controller_id="CYCLE_ALIAS_PLC",
        controller_tags=[
            {"name": "TAG_A", "tag_type": "Alias", "alias_for": "TAG_B", "desc": "Circular A"},
            {"name": "TAG_B", "tag_type": "Alias", "alias_for": "TAG_A", "desc": "Circular B"},
        ],
        rungs=["XIC(TAG_A)OTE(TAG_B);"],
    )
    cases.append(ParserStressCase(
        case_id="ADV-P04",
        fmt="l5x",
        description="Circular L5X AliasFor chain must be rejected with ParseError",
        blind_spot="Circular alias resolution safety",
        raw_input=l5x_cycle,
        check_kind="reject_parse_error",
    ))

    # ADV-P05: PLCopen POU-local <localVars> safety tag extraction
    plcopen_local = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<project xmlns="http://www.plcopen.org/xml/tc6_0201">\n'
        '  <fileHeader companyName="Test" productName="PLC" productVersion="1.0"/>\n'
        '  <contentHeader name="LOCAL_VAR_PLC"/>\n'
        '  <types><pous>\n'
        '    <pou name="SafetyPOU" pouType="program">\n'
        '      <interface>\n'
        '        <localVars>\n'
        '          <variable name="CL_MAX_SP">\n'
        '            <type><INT/></type>\n'
        '            <initialValue><simpleValue value="500"/></initialValue>\n'
        '            <documentation>[SAFETY] Tampered local setpoint</documentation>\n'
        '          </variable>\n'
        '        </localVars>\n'
        '      </interface>\n'
        '      <body><ST><xhtml>CL_MAX_SP := 500;</xhtml></ST></body>\n'
        '    </pou>\n'
        '  </pous></types>\n'
        '</project>'
    )
    cases.append(ParserStressCase(
        case_id="ADV-P05",
        fmt="plcopen",
        description="PLCopen POU-local <localVars> must not be silently dropped",
        blind_spot="Baseline parsers/plcopen.py ignores POU <localVars>",
        raw_input=plcopen_local,
        check_kind="must_extract_tag",
        expected_tag="SafetyPOU.CL_MAX_SP",
        expected_value=500,
    ))

    # ADV-P06: PLCopen nested <xhtml><p>...</p></xhtml> logic drift detection
    plcopen_nested_a = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<project><contentHeader name="XHTML_PLC"/>\n'
        '  <types><pous><pou name="Main" pouType="program">\n'
        '    <body><ST><xhtml><p>IF ESTOP THEN PUMP := FALSE; END_IF;</p></xhtml></ST></body>\n'
        '  </pou></pous></types>\n'
        '</project>'
    )
    plcopen_nested_b = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<project><contentHeader name="XHTML_PLC"/>\n'
        '  <types><pous><pou name="Main" pouType="program">\n'
        '    <body><ST><xhtml><p>PUMP := TRUE;</p></xhtml></ST></body>\n'
        '  </pou></pous></types>\n'
        '</project>'
    )
    cases.append(ParserStressCase(
        case_id="ADV-P06",
        fmt="plcopen",
        description="PLCopen nested <xhtml><p> logic drift must change logic_fingerprint",
        blind_spot="Baseline parsers/plcopen.py reads sub.text instead of itertext(), missing nested XHTML logic",
        raw_input=plcopen_nested_a,
        pair_input=plcopen_nested_b,
        check_kind="must_detect_logic_diff",
    ))

    # ADV-P07: SCADA CSV duplicate column header tampering
    cases.append(ParserStressCase(
        case_id="ADV-P07",
        fmt="scada_csv",
        description="SCADA CSV with duplicate column headers must raise ParseError instead of silently overwriting",
        blind_spot="Baseline parsers/scada_csv.py uses csv.DictReader which silently drops duplicate columns",
        raw_input=(
            "Timestamp,HI_PRESS_SP,HI_PRESS_SP,FLOW_RATE\n"
            "2026-12-29T00:00:00Z,999,120,45.2\n"
        ),
        check_kind="reject_parse_error",
    ))

    # ADV-P08: SCADA CSV null-byte injection
    cases.append(ParserStressCase(
        case_id="ADV-P08",
        fmt="scada_csv",
        description="SCADA CSV containing NUL bytes must raise ParseError",
        blind_spot="Null-byte injection in CSV telemetry",
        raw_input="Timestamp,HI_PRESS_SP\n2026-12-29T00:00:00Z,120\x00\n",
        check_kind="reject_parse_error",
    ))

    return cases


def build_hard_adversarial_suite() -> list[AdversarialCase]:
    """Return all 24 hard adversarial BMC cases (16 SAT vulnerable + 8 UNSAT controls)."""
    return _build_deep_cycle_cases() + _build_semantic_evasion_cases()


if __name__ == "__main__":
    bmc_cases = build_hard_adversarial_suite()
    parser_cases = build_parser_stress_suite()
    sat = sum(1 for c in bmc_cases if c.expected_status == "SAT")
    unsat = sum(1 for c in bmc_cases if c.expected_status == "UNSAT")
    print(f"Hard adversarial BMC suite: {len(bmc_cases)} cases ({sat} SAT / {unsat} UNSAT)")
    print(f"Adversarial parser stress suite: {len(parser_cases)} cases")
