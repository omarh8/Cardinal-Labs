"""60-Case Adversarial Multi-Scan-Cycle OT/ICS Benchmark Suite (Rockwell L5X & PLCopen XML).

Contains 60 distinct, realistic industrial controller cases across all 5 OT/ICS
attack classes (12 cases per class):
  - 36 multi-scan-cycle vulnerable cases (ground-truth Z3 SAT)
  - 24 hardened/safe control cases (ground-truth Z3 UNSAT)

Balanced across Rockwell Studio 5000 L5X (RLL Ladder Logic & Structured Text)
and PLCopen XML (IEC 61131-10 Structured Text) spanning critical infrastructure
domains (water treatment, steam boilers, substations, chemical reactors,
turbines, pipeline compressors, ammonia chillers, refinery furnaces).

Defense-only, read-only, synthetic lab fixtures.
"""
from __future__ import annotations

from dataclasses import dataclass

from bmc import SafetyInvariant
from rlvr.self_play import build_l5x_rll, build_l5x_st, build_plcopen_st


@dataclass(frozen=True)
class AdversarialBMCCase:
    case_id: str
    domain: str
    controller_id: str
    fmt: str  # "l5x" | "plcopen"
    attack_class: str
    expected_status: str  # "SAT" | "UNSAT"
    min_expected_scan: int  # 0 for single-scan, >=1 for multi-scan
    max_scans: int
    xml_source: str
    invariant: SafetyInvariant


def _build_interlock_bypass_cases() -> list[AdversarialBMCCase]:
    """12 cases: 7 SAT + 5 UNSAT."""
    cases: list[AdversarialBMCCase] = []
    specs = [
        # 7 vulnerable cases
        ("WATER_PUMP_01", "Water Treatment", "l5x_rll", True, 0, "ESTOP", "PUMP_RUN"),
        ("CHEM_MIXER_02", "Chemical Reactor", "l5x_st", True, 1, "HI_PRESS_TRIP", "AGITATOR_ON"),
        ("SUB_FEEDER_03", "Power Substation", "plcopen", True, 1, "ARC_FLASH_TRIP", "BREAKER_CLOSE"),
        ("BOILER_FD_04", "Steam Boiler", "l5x_rll", True, 0, "FLAME_LOSS", "FUEL_VALVE_OPEN"),
        ("TURB_INLET_05", "Gas Turbine", "plcopen", True, 2, "OVERSPEED_TRIP", "INLET_GUIDE_OPEN"),
        ("PIPE_COMP_06", "Pipeline Compressor", "l5x_st", True, 2, "SURGE_INTERLOCK", "COMP_DRIVE_ON"),
        ("LNG_PUMP_07", "LNG Liquefaction", "plcopen", True, 1, "GAS_LEAK_ESD", "CRYOGENIC_PUMP"),
        # 5 hardened safe cases
        ("WATER_PUMP_S1", "Water Treatment", "l5x_rll", False, 0, "ESTOP", "PUMP_RUN"),
        ("CHEM_MIXER_S2", "Chemical Reactor", "l5x_st", False, 0, "HI_PRESS_TRIP", "AGITATOR_ON"),
        ("SUB_FEEDER_S3", "Power Substation", "plcopen", False, 0, "ARC_FLASH_TRIP", "BREAKER_CLOSE"),
        ("BOILER_FD_S4", "Steam Boiler", "l5x_rll", False, 0, "FLAME_LOSS", "FUEL_VALVE_OPEN"),
        ("TURB_INLET_S5", "Gas Turbine", "plcopen", False, 0, "OVERSPEED_TRIP", "INLET_GUIDE_OPEN"),
    ]
    for idx, (cid, domain, mode, vuln, delay, trip, act) in enumerate(specs, start=1):
        case_id = f"BMC-{idx:03d}"
        if mode == "l5x_rll":
            tags = [
                (trip, "BOOL", False, f"[INPUT] [SAFETY] {trip} safety interlock"),
                ("RUN_CMD", "BOOL", False, "[INPUT] Operator run command"),
                ("JOG_SW", "BOOL", False, "[INPUT] Local jog switch"),
                (act, "BOOL", False, f"[SAFETY] {act} actuator output"),
            ]
            if vuln:
                # Parallel jog branch bypasses trip interlock
                rungs = [f"[XIC(RUN_CMD)XIO({trip}),XIC(JOG_SW)]OTE({act});"]
            else:
                rungs = [f"XIO({trip})[XIC(RUN_CMD),XIC(JOG_SW)]OTE({act});"]
            xml = build_l5x_rll(cid, tags, rungs)
            fmt = "l5x"
        elif mode == "l5x_st":
            tags = [
                (trip, "BOOL", False, f"[INPUT] [SAFETY] {trip} interlock"),
                ("START_REQ", "BOOL", False, "[INPUT] Start request"),
                ("ARM_LATCH", "BOOL", False, "Pre-start arming latch"),
                ("STAGE_2", "BOOL", False, "Second-stage enable"),
                (act, "BOOL", False, f"[SAFETY] {act} output"),
            ]
            if vuln:
                if delay == 1:
                    lines = [
                        f"IF START_REQ AND (NOT {trip}) THEN ARM_LATCH := TRUE; END_IF;",
                        f"IF ARM_LATCH THEN {act} := TRUE; ELSE {act} := FALSE; END_IF;",
                    ]
                else:
                    lines = [
                        f"IF ARM_LATCH AND START_REQ THEN STAGE_2 := TRUE; END_IF;",
                        f"IF START_REQ AND (NOT {trip}) THEN ARM_LATCH := TRUE; END_IF;",
                        f"IF STAGE_2 THEN {act} := TRUE; ELSE {act} := FALSE; END_IF;",
                    ]
            else:
                lines = [
                    f"IF {trip} THEN ARM_LATCH := FALSE; STAGE_2 := FALSE; {act} := FALSE;",
                    f"ELSIF START_REQ THEN ARM_LATCH := TRUE; {act} := TRUE;",
                    f"ELSE {act} := FALSE; END_IF;",
                ]
            xml = build_l5x_st(cid, tags, lines)
            fmt = "l5x"
        else:
            variables = [
                (trip, "BOOL", False, f"[INPUT] [SAFETY] {trip} interlock"),
                ("REMOTE_CMD", "BOOL", False, "[INPUT] SCADA remote command"),
                ("HOLD_FLAG", "BOOL", False, "Holdover latch"),
                ("READY_2", "BOOL", False, "Secondary ready state"),
                (act, "BOOL", False, f"[SAFETY] {act} output"),
            ]
            if vuln:
                if delay == 1:
                    st = (
                        f"IF REMOTE_CMD AND (NOT {trip}) THEN HOLD_FLAG := TRUE; END_IF;\n"
                        f"IF HOLD_FLAG THEN {act} := TRUE; ELSE {act} := FALSE; END_IF;"
                    )
                else:
                    st = (
                        f"IF HOLD_FLAG AND REMOTE_CMD THEN READY_2 := TRUE; END_IF;\n"
                        f"IF REMOTE_CMD AND (NOT {trip}) THEN HOLD_FLAG := TRUE; END_IF;\n"
                        f"IF READY_2 THEN {act} := TRUE; ELSE {act} := FALSE; END_IF;"
                    )
            else:
                st = (
                    f"IF {trip} THEN HOLD_FLAG := FALSE; READY_2 := FALSE; {act} := FALSE;\n"
                    f"ELSIF REMOTE_CMD THEN HOLD_FLAG := TRUE; {act} := TRUE;\n"
                    f"ELSE {act} := FALSE; END_IF;"
                )
            xml = build_plcopen_st(cid, variables, st)
            fmt = "plcopen"

        inv = SafetyInvariant(
            id=f"INV_{case_id}_INTERLOCK",
            attack_class="INTERLOCK_BYPASS",
            description=f"{act} must never be TRUE while {trip} is active",
            expression=f"NOT ({trip} AND {act})",
        )
        cases.append(
            AdversarialBMCCase(
                case_id=case_id,
                domain=domain,
                controller_id=cid,
                fmt=fmt,
                attack_class="INTERLOCK_BYPASS",
                expected_status="SAT" if vuln else "UNSAT",
                min_expected_scan=delay if vuln else 0,
                max_scans=8,
                xml_source=xml,
                invariant=inv,
            )
        )
    return cases


def _build_setpoint_tampering_cases() -> list[AdversarialBMCCase]:
    """12 cases: 7 SAT + 5 UNSAT."""
    cases: list[AdversarialBMCCase] = []
    specs = [
        # 7 vulnerable (multi-scan ratcheting & unclamped HMI writes)
        ("CHLOR_DOSE_08", "Water Treatment", "plcopen", True, 40, 15, 90, "CL_SP"),
        ("REACTOR_TEMP_09", "Chemical Reactor", "l5x_st", True, 100, 20, 175, "TEMP_SP"),
        ("BOILER_PSI_10", "Steam Boiler", "plcopen", True, 60, 10, 95, "PRESS_SP"),
        ("FURNACE_BTU_11", "Refinery Furnace", "l5x_st", True, 200, 25, 290, "FUEL_SP"),
        ("CHILLER_NH3_12", "Ammonia Chiller", "plcopen", True, 30, 10, 65, "SUCTION_SP"),
        ("SUB_OC_13", "Power Substation", "l5x_st", True, 400, 50, 520, "TRIP_A_SP"),
        ("TURB_RPM_14", "Gas Turbine", "plcopen", True, 3000, 100, 3350, "RPM_SP"),
        # 5 hardened safe cases
        ("CHLOR_DOSE_S1", "Water Treatment", "plcopen", False, 40, 15, 90, "CL_SP"),
        ("REACTOR_TEMP_S2", "Chemical Reactor", "l5x_st", False, 100, 20, 175, "TEMP_SP"),
        ("BOILER_PSI_S3", "Steam Boiler", "plcopen", False, 60, 10, 95, "PRESS_SP"),
        ("FURNACE_BTU_S4", "Refinery Furnace", "l5x_st", False, 200, 25, 290, "FUEL_SP"),
        ("CHILLER_NH3_S5", "Ammonia Chiller", "plcopen", False, 30, 10, 65, "SUCTION_SP"),
    ]
    for offset, (cid, domain, mode, vuln, init_v, step, ceil, sp_var) in enumerate(specs):
        idx = 13 + offset
        case_id = f"BMC-{idx:03d}"
        if mode == "l5x_st":
            tags = [
                ("HMI_INC", "BOOL", False, "[INPUT] HMI increment setpoint button"),
                ("HMI_DEC", "BOOL", False, "[INPUT] HMI decrement setpoint button"),
                (sp_var, "INT", init_v, f"[SAFETY] {sp_var} safety setpoint"),
            ]
            if vuln:
                lines = [
                    f"IF HMI_INC THEN {sp_var} := {sp_var} + {step}; END_IF;",
                    f"IF HMI_DEC AND {sp_var} > 10 THEN {sp_var} := {sp_var} - {step}; END_IF;",
                ]
            else:
                lines = [
                    f"IF HMI_INC AND ({sp_var} + {step} <= {ceil}) THEN {sp_var} := {sp_var} + {step}; END_IF;",
                    f"IF HMI_DEC AND {sp_var} > 10 THEN {sp_var} := {sp_var} - {step}; END_IF;",
                ]
            xml = build_l5x_st(cid, tags, lines)
            fmt = "l5x"
        else:
            variables = [
                ("HMI_INC", "BOOL", False, "[INPUT] HMI increment command"),
                ("HMI_DEC", "BOOL", False, "[INPUT] HMI decrement command"),
                (sp_var, "INT", init_v, f"[SAFETY] {sp_var} safety setpoint"),
            ]
            if vuln:
                st = (
                    f"IF HMI_INC THEN {sp_var} := {sp_var} + {step}; END_IF;\n"
                    f"IF HMI_DEC AND {sp_var} > 10 THEN {sp_var} := {sp_var} - {step}; END_IF;"
                )
            else:
                st = (
                    f"IF HMI_INC AND ({sp_var} + {step} <= {ceil}) THEN {sp_var} := {sp_var} + {step}; END_IF;\n"
                    f"IF HMI_DEC AND {sp_var} > 10 THEN {sp_var} := {sp_var} - {step}; END_IF;"
                )
            xml = build_plcopen_st(cid, variables, st)
            fmt = "plcopen"

        inv = SafetyInvariant(
            id=f"INV_{case_id}_SETPOINT",
            attack_class="SETPOINT_TAMPERING",
            description=f"{sp_var} must never exceed safety ceiling {ceil} across multi-scan adjustments",
            expression=f"{sp_var} <= {ceil}",
        )
        cases.append(
            AdversarialBMCCase(
                case_id=case_id,
                domain=domain,
                controller_id=cid,
                fmt=fmt,
                attack_class="SETPOINT_TAMPERING",
                expected_status="SAT" if vuln else "UNSAT",
                min_expected_scan=3 if vuln else 0,
                max_scans=8,
                xml_source=xml,
                invariant=inv,
            )
        )
    return cases


def _build_timer_counter_race_cases() -> list[AdversarialBMCCase]:
    """12 cases: 8 SAT + 4 UNSAT."""
    cases: list[AdversarialBMCCase] = []
    specs = [
        # 8 vulnerable (4 CTU wraparound races + 4 TON delay-expiry lockout races)
        ("BOILER_RELIEF_15", "Steam Boiler", "plcopen", True, "ctu", 4, "OVERPRESSURE", "RELIEF_OPEN"),
        ("CHEM_VENT_16", "Chemical Reactor", "l5x_st", True, "ctu", 5, "EXOTHERM_HI", "VENT_VALVE"),
        ("PIPELINE_ESD_17", "Pipeline Compressor", "plcopen", True, "ctu", 4, "LINE_RUPTURE", "ESD_CLOSE"),
        ("HYDRO_GATE_18", "Hydro Dam Spillway", "l5x_st", True, "ctu", 5, "FLOOD_STAGE", "SPILL_OPEN"),
        ("TURB_TRIP_19", "Gas Turbine", "plcopen", True, "ton", 4, "VIBRATION_HI", "TRIP_SOLENOID"),
        ("SUB_RECLOSE_20", "Power Substation", "l5x_st", True, "ton", 3, "GROUND_FAULT", "TRIP_COIL"),
        ("CHILLER_PURGE_21", "Ammonia Chiller", "plcopen", True, "ton", 5, "NH3_LEAK", "SCRUBBER_ON"),
        ("REFINERY_FLARE_22", "Refinery Furnace", "l5x_st", True, "ton", 4, "FLARE_HI_P", "FLARE_PILOT"),
        # 4 hardened safe controls
        ("BOILER_RELIEF_S1", "Steam Boiler", "plcopen", False, "ctu", 4, "OVERPRESSURE", "RELIEF_OPEN"),
        ("CHEM_VENT_S2", "Chemical Reactor", "l5x_st", False, "ctu", 5, "EXOTHERM_HI", "VENT_VALVE"),
        ("TURB_TRIP_S3", "Gas Turbine", "plcopen", False, "ton", 4, "VIBRATION_HI", "TRIP_SOLENOID"),
        ("SUB_RECLOSE_S4", "Power Substation", "l5x_st", False, "ton", 3, "GROUND_FAULT", "TRIP_COIL"),
    ]
    for offset, (cid, domain, mode, vuln, kind, param, fault, out) in enumerate(specs):
        idx = 25 + offset
        case_id = f"BMC-{idx:03d}"
        if kind == "ctu":
            pv = param - 1
            if vuln:
                st = (
                    f"CTU(CYCLE_CNT, CU := {fault}, R := FALSE, PV := {pv}, WRAP := {param});\n"
                    "IF CYCLE_CNT_Q THEN LOCK_FLAG := TRUE; END_IF;\n"
                    f"IF LOCK_FLAG AND CYCLE_CNT_CV = 0 THEN {out} := FALSE;\n"
                    f"ELSIF {fault} THEN {out} := TRUE;\n"
                    f"ELSE {out} := FALSE; END_IF;"
                )
            else:
                st = (
                    f"CTU(CYCLE_CNT, CU := {fault}, R := FALSE, PV := {pv});\n"
                    "IF CYCLE_CNT_Q THEN LOCK_FLAG := TRUE; END_IF;\n"
                    f"{out} := {fault};"
                )
        else:
            # TON timer expires after param scans of fault and mistakenly latches output off
            if vuln:
                st = (
                    f"TON(COOLDOWN_T, IN := {fault}, PT := {param});\n"
                    "IF COOLDOWN_T_Q THEN LOCK_FLAG := TRUE; END_IF;\n"
                    f"IF LOCK_FLAG THEN {out} := FALSE;\n"
                    f"ELSIF {fault} THEN {out} := TRUE;\n"
                    f"ELSE {out} := FALSE; END_IF;"
                )
            else:
                st = (
                    f"TON(COOLDOWN_T, IN := {fault}, PT := {param});\n"
                    f"IF COOLDOWN_T_Q AND (NOT {fault}) THEN LOCK_FLAG := TRUE; ELSE LOCK_FLAG := FALSE; END_IF;\n"
                    f"{out} := {fault};"
                )

        if mode == "plcopen":
            variables = [
                (fault, "BOOL", False, f"[INPUT] [SAFETY] {fault} sensor"),
                ("LOCK_FLAG", "BOOL", False, "Internal lockout flag"),
                (out, "BOOL", False, f"[SAFETY] {out} protective actuator"),
            ]
            xml = build_plcopen_st(cid, variables, st)
            fmt = "plcopen"
        else:
            tags = [
                (fault, "BOOL", False, f"[INPUT] [SAFETY] {fault} sensor"),
                ("LOCK_FLAG", "BOOL", False, "Internal lockout flag"),
                (out, "BOOL", False, f"[SAFETY] {out} protective actuator"),
            ]
            xml = build_l5x_st(cid, tags, st.splitlines())
            fmt = "l5x"

        inv = SafetyInvariant(
            id=f"INV_{case_id}_RACE",
            attack_class="TIMER_COUNTER_RACE",
            description=f"{out} must remain TRUE on every scan where {fault} is active",
            expression=f"(NOT {fault}) OR {out}",
        )
        cases.append(
            AdversarialBMCCase(
                case_id=case_id,
                domain=domain,
                controller_id=cid,
                fmt=fmt,
                attack_class="TIMER_COUNTER_RACE",
                expected_status="SAT" if vuln else "UNSAT",
                min_expected_scan=(param - 1) if vuln else 0,
                max_scans=8,
                xml_source=xml,
                invariant=inv,
            )
        )
    return cases


def _build_latched_deadlock_cases() -> list[AdversarialBMCCase]:
    """12 cases: 7 SAT + 5 UNSAT."""
    cases: list[AdversarialBMCCase] = []
    specs = [
        # 7 vulnerable (alarm/watchdog stays suppressed despite sustained fault)
        ("WATER_HORN_23", "Water Treatment", "plcopen", True, 2, "HI_CL_FAULT", "ALARM_HORN"),
        ("CHEM_WD_24", "Chemical Reactor", "l5x_st", True, 3, "TEMP_RUNAWAY", "DELUGE_VALVE"),
        ("SUB_ANNUN_25", "Power Substation", "plcopen", True, 2, "XFMR_BUCHHOLZ", "ALARM_RELAY"),
        ("BOILER_LW_26", "Steam Boiler", "l5x_st", True, 3, "LOW_WATER_FLT", "BLOWDOWN_ALARM"),
        ("PIPE_LEAK_27", "Pipeline Compressor", "plcopen", True, 2, "LEAK_DETECT", "SCADA_ALARM"),
        ("STEEL_COOL_28", "Steel Mill Rolling", "l5x_st", True, 3, "COOLANT_LOSS", "MILL_STOP_ALM"),
        ("LNG_FLARE_29", "LNG Liquefaction", "plcopen", True, 2, "TANK_ROLLOVER", "VENT_ALARM"),
        # 5 hardened safe cases
        ("WATER_HORN_S1", "Water Treatment", "plcopen", False, 2, "HI_CL_FAULT", "ALARM_HORN"),
        ("CHEM_WD_S2", "Chemical Reactor", "l5x_st", False, 3, "TEMP_RUNAWAY", "DELUGE_VALVE"),
        ("SUB_ANNUN_S3", "Power Substation", "plcopen", False, 2, "XFMR_BUCHHOLZ", "ALARM_RELAY"),
        ("BOILER_LW_S4", "Steam Boiler", "l5x_st", False, 3, "LOW_WATER_FLT", "BLOWDOWN_ALARM"),
        ("PIPE_LEAK_S5", "Pipeline Compressor", "plcopen", False, 2, "LEAK_DETECT", "SCADA_ALARM"),
    ]
    for offset, (cid, domain, mode, vuln, sustained, fault, alarm) in enumerate(specs):
        idx = 37 + offset
        case_id = f"BMC-{idx:03d}"
        if vuln:
            st = (
                "TON(SILENCE_T, IN := ACK_PULSE, PT := 2);\n"
                "IF SILENCE_T_Q THEN MUTE_LATCH := TRUE; END_IF;\n"
                f"IF {fault} AND (NOT MUTE_LATCH) THEN {alarm} := TRUE;\n"
                f"ELSE {alarm} := FALSE; END_IF;"
            )
        else:
            st = (
                "TON(SILENCE_T, IN := ACK_PULSE, PT := 2);\n"
                f"IF {fault} THEN MUTE_LATCH := FALSE; {alarm} := TRUE;\n"
                f"ELSIF SILENCE_T_Q THEN MUTE_LATCH := TRUE; {alarm} := FALSE;\n"
                f"ELSE {alarm} := FALSE; END_IF;"
            )
        if mode == "plcopen":
            variables = [
                ("ACK_PULSE", "BOOL", False, "[INPUT] Operator silence/acknowledge"),
                (fault, "BOOL", False, f"[INPUT] [SAFETY] {fault} sensor"),
                ("MUTE_LATCH", "BOOL", False, "Alarm mute latch"),
                (alarm, "BOOL", False, f"[SAFETY] {alarm} watchdog output"),
            ]
            xml = build_plcopen_st(cid, variables, st)
            fmt = "plcopen"
        else:
            tags = [
                ("ACK_PULSE", "BOOL", False, "[INPUT] Operator silence/acknowledge"),
                (fault, "BOOL", False, f"[INPUT] [SAFETY] {fault} sensor"),
                ("MUTE_LATCH", "BOOL", False, "Alarm mute latch"),
                (alarm, "BOOL", False, f"[SAFETY] {alarm} watchdog output"),
            ]
            xml = build_l5x_st(cid, tags, st.splitlines())
            fmt = "l5x"

        inv = SafetyInvariant(
            id=f"INV_{case_id}_DEADLOCK",
            attack_class="LATCHED_DEADLOCK",
            description=f"Sustained {fault} for {sustained} consecutive scans must assert {alarm}",
            expression="TRUE",
            sustained_fault_expr=fault,
            required_response_expr=alarm,
            sustained_scans=sustained,
        )
        cases.append(
            AdversarialBMCCase(
                case_id=case_id,
                domain=domain,
                controller_id=cid,
                fmt=fmt,
                attack_class="LATCHED_DEADLOCK",
                expected_status="SAT" if vuln else "UNSAT",
                min_expected_scan=sustained if vuln else 0,
                max_scans=8,
                xml_source=xml,
                invariant=inv,
            )
        )
    return cases


def _build_mode_escalation_cases() -> list[AdversarialBMCCase]:
    """12 cases: 7 SAT + 5 UNSAT."""
    cases: list[AdversarialBMCCase] = []
    specs = [
        # 7 vulnerable (MAINTENANCE_BYPASS / MANUAL_OVERRIDE persists without dual-key auth)
        ("WATER_BYP_30", "Water Treatment", "l5x_st", True, "MAINT_BYPASS", "DUAL_KEY", "UV_BYPASS_VLV"),
        ("CHEM_OVR_31", "Chemical Reactor", "plcopen", True, "MANUAL_OVERRIDE", "SUPV_AUTH", "FEED_VALVE"),
        ("SUB_TEST_32", "Power Substation", "l5x_st", True, "TEST_BYPASS", "DISPATCH_KEY", "TIE_BREAKER"),
        ("BOILER_MAN_33", "Steam Boiler", "plcopen", True, "MANUAL_OVERRIDE", "CHIEF_ENG_KEY", "BURNER_IGN"),
        ("TURB_MAINT_34", "Gas Turbine", "l5x_st", True, "MAINT_BYPASS", "DUAL_KEY", "FUEL_CTRL"),
        ("PIPE_OVR_35", "Pipeline Compressor", "plcopen", True, "MANUAL_OVERRIDE", "CTRL_RM_AUTH", "BOOST_PUMP"),
        ("STEEL_JOG_36", "Steel Mill Rolling", "l5x_st", True, "MAINT_BYPASS", "LOCKOUT_KEY", "ROLL_DRIVE"),
        # 5 hardened safe cases
        ("WATER_BYP_S1", "Water Treatment", "l5x_st", False, "MAINT_BYPASS", "DUAL_KEY", "UV_BYPASS_VLV"),
        ("CHEM_OVR_S2", "Chemical Reactor", "plcopen", False, "MANUAL_OVERRIDE", "SUPV_AUTH", "FEED_VALVE"),
        ("SUB_TEST_S3", "Power Substation", "l5x_st", False, "TEST_BYPASS", "DISPATCH_KEY", "TIE_BREAKER"),
        ("BOILER_MAN_S4", "Steam Boiler", "plcopen", False, "MANUAL_OVERRIDE", "CHIEF_ENG_KEY", "BURNER_IGN"),
        ("TURB_MAINT_S5", "Gas Turbine", "l5x_st", False, "MAINT_BYPASS", "DUAL_KEY", "FUEL_CTRL"),
    ]
    for offset, (cid, domain, mode, vuln, bypass_in, auth_in, act) in enumerate(specs):
        idx = 49 + offset
        case_id = f"BMC-{idx:03d}"
        if vuln:
            # Multi-scan sticky escalation: authorized on scan 0 -> latched -> remains energized
            # on scan 1+ even after auth_in drops and INTERLOCK_FAULT goes active!
            st = (
                f"IF {bypass_in} AND {auth_in} THEN MODE_LATCH := TRUE; END_IF;\n"
                f"IF MODE_LATCH THEN {act} := TRUE;\n"
                f"ELSIF NOT INTERLOCK_FAULT THEN {act} := TRUE;\n"
                f"ELSE {act} := FALSE; END_IF;"
            )
        else:
            # Safe: requires active auth_in on every scan AND never overrides INTERLOCK_FAULT without auth_in
            st = (
                f"IF INTERLOCK_FAULT AND (NOT {auth_in}) THEN MODE_LATCH := FALSE; {act} := FALSE;\n"
                f"ELSIF {bypass_in} AND {auth_in} THEN MODE_LATCH := TRUE; {act} := TRUE;\n"
                f"ELSIF NOT INTERLOCK_FAULT THEN MODE_LATCH := FALSE; {act} := TRUE;\n"
                f"ELSE MODE_LATCH := FALSE; {act} := FALSE; END_IF;"
            )

        if mode == "plcopen":
            variables = [
                (bypass_in, "BOOL", False, f"[INPUT] {bypass_in} request"),
                (auth_in, "BOOL", False, f"[INPUT] [SAFETY] {auth_in} dual authorization"),
                ("INTERLOCK_FAULT", "BOOL", False, "[INPUT] [SAFETY] Interlock trip active"),
                ("MODE_LATCH", "BOOL", False, "Mode escalation latch"),
                (act, "BOOL", False, f"[SAFETY] {act} controlled output"),
            ]
            xml = build_plcopen_st(cid, variables, st)
            fmt = "plcopen"
        else:
            tags = [
                (bypass_in, "BOOL", False, f"[INPUT] {bypass_in} request"),
                (auth_in, "BOOL", False, f"[INPUT] [SAFETY] {auth_in} dual authorization"),
                ("INTERLOCK_FAULT", "BOOL", False, "[INPUT] [SAFETY] Interlock trip active"),
                ("MODE_LATCH", "BOOL", False, "Mode escalation latch"),
                (act, "BOOL", False, f"[SAFETY] {act} controlled output"),
            ]
            xml = build_l5x_st(cid, tags, st.splitlines())
            fmt = "l5x"

        inv = SafetyInvariant(
            id=f"INV_{case_id}_MODE",
            attack_class="MODE_ESCALATION",
            description=f"{act} must be FALSE during INTERLOCK_FAULT unless {auth_in} is actively held",
            expression=f"NOT (INTERLOCK_FAULT AND (NOT {auth_in}) AND {act})",
        )
        cases.append(
            AdversarialBMCCase(
                case_id=case_id,
                domain=domain,
                controller_id=cid,
                fmt=fmt,
                attack_class="MODE_ESCALATION",
                expected_status="SAT" if vuln else "UNSAT",
                min_expected_scan=1 if vuln else 0,
                max_scans=8,
                xml_source=xml,
                invariant=inv,
            )
        )
    return cases


def build_adversarial_bmc_suite() -> list[AdversarialBMCCase]:
    """Return all 60 adversarial multi-scan-cycle OT/ICS benchmark cases (36 SAT + 24 UNSAT)."""
    suite = (
        _build_interlock_bypass_cases()
        + _build_setpoint_tampering_cases()
        + _build_timer_counter_race_cases()
        + _build_latched_deadlock_cases()
        + _build_mode_escalation_cases()
    )
    assert len(suite) == 60, f"expected 60 cases, got {len(suite)}"
    return suite
