"""Closed-loop Adversarial PLC Self-Play Mutator backed by Z3 BMC verification.

Deterministically generates and mutates Rockwell Studio 5000 L5X and PLCopen XML
controller programs across three escalating difficulty tiers:
  - Tier 1: single-cycle interlock bypass & unsafe setpoint writes (1-2 scans)
  - Tier 2: 2-3 scan stateful latch races, mode escalation, alarm suppression
  - Tier 3: 4-6 scan timer/counter overflow races, multi-step setpoint ratcheting,
            sustained-fault watchdog defeats, and hardened safe distractors

Every generated episode is verified by z3.Solver() via bmc.check_invariant before
entering the dataset: vulnerable cases are proven SAT with an exact counterexample
trace; safe controls are proven UNSAT up to max_scans. Zero label noise.
"""
from __future__ import annotations

import json
import random
from dataclasses import dataclass
from typing import Any
from xml.sax.saxutils import escape

from bmc import BMCResult, SafetyInvariant, check_invariant, compile_plc


@dataclass(frozen=True)
class SelfPlayEpisode:
    episode_id: str
    tier: int
    fmt: str  # "l5x" | "plcopen"
    attack_class: str
    expected_status: str  # "SAT" | "UNSAT"
    xml_source: str
    invariant: SafetyInvariant
    bmc_result: BMCResult

    def to_prompt(self) -> str:
        return (
            "You are Cardinal Labs' formal OT/ICS safety verifier.\n"
            f"Analyze the following {self.fmt.upper()} PLC controller program against the safety invariant.\n"
            f"Invariant ID: {self.invariant.id}\n"
            f"Attack Class: {self.invariant.attack_class}\n"
            f"Safety Property (must hold on every scan): {self.invariant.description}\n"
            f"Formal Expression: {self.invariant.expression}\n\n"
            "Return ONLY a JSON object with keys:\n"
            '  "verdict": "VULNERABLE" or "SAFE",\n'
            '  "attack_class": one of INTERLOCK_BYPASS, SETPOINT_TAMPERING, TIMER_COUNTER_RACE, LATCHED_DEADLOCK, MODE_ESCALATION,\n'
            '  "invariant_id": string,\n'
            '  "counterexample_inputs": list of per-scan input dicts (empty list if SAFE).\n\n'
            "PLC XML:\n"
            f"{self.xml_source}\n"
        )

    def to_jsonl_dict(self) -> dict[str, Any]:
        return {
            "episode_id": self.episode_id,
            "tier": self.tier,
            "format": self.fmt,
            "attack_class": self.attack_class,
            "ground_truth_status": self.bmc_result.status,
            "ground_truth_verdict": self.bmc_result.verdict,
            "violation_scan": self.bmc_result.violation_scan,
            "smt2_sha256": self.bmc_result.smt2_sha256,
            "solve_time_ms": round(self.bmc_result.solve_time_ms, 3),
            "invariant": {
                "id": self.invariant.id,
                "attack_class": self.invariant.attack_class,
                "description": self.invariant.description,
                "expression": self.invariant.expression,
                "min_scan": self.invariant.min_scan,
                "sustained_fault_expr": self.invariant.sustained_fault_expr,
                "required_response_expr": self.invariant.required_response_expr,
                "sustained_scans": self.invariant.sustained_scans,
            },
            "xml_source": self.xml_source,
            "prompt": self.to_prompt(),
            "reference_trace": [s.inputs for s in self.bmc_result.trace],
        }


def build_l5x_st(
    controller_id: str,
    tags: list[tuple[str, str, Any, str]],
    st_lines: list[str],
) -> str:
    tag_xml = []
    for name, dtype, init, desc in tags:
        val_str = ("1" if init else "0") if dtype == "BOOL" else str(init)
        safety_attr = ' Safety="true"' if "[SAFETY]" in desc.upper() else ""
        tag_xml.append(
            f'      <Tag Name="{escape(name)}" TagType="Base" DataType="{escape(dtype)}"{safety_attr}>\n'
            f'        <Description>{escape(desc)}</Description>\n'
            f'        <Data Format="Decorated"><DataValue DataType="{escape(dtype)}" Value="{escape(val_str)}"/></Data>\n'
            f'      </Tag>'
        )
    line_xml = [
        f'              <Line Number="{i}">{escape(line)}</Line>'
        for i, line in enumerate(st_lines)
    ]
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        f'<RSLogix5000Content SchemaRevision="1.0" SoftwareRevision="34.01" TargetName="{escape(controller_id)}" TargetType="Controller">\n'
        f'  <Controller Name="{escape(controller_id)}" ProcessorType="1756-L83E" MajorRev="34" MinorRev="11">\n'
        '    <Tags>\n'
        + "\n".join(tag_xml)
        + "\n    </Tags>\n"
        '    <Programs>\n'
        '      <Program Name="MainProgram">\n'
        '        <Routines>\n'
        '          <Routine Name="SafetyControl" Type="ST">\n'
        '            <STContent>\n'
        + "\n".join(line_xml)
        + "\n            </STContent>\n"
        '          </Routine>\n'
        '        </Routines>\n'
        '      </Program>\n'
        '    </Programs>\n'
        '  </Controller>\n'
        '</RSLogix5000Content>\n'
    )


def build_l5x_rll(
    controller_id: str,
    tags: list[tuple[str, str, Any, str]],
    rungs: list[str],
) -> str:
    tag_xml = []
    for name, dtype, init, desc in tags:
        val_str = ("1" if init else "0") if dtype == "BOOL" else str(init)
        safety_attr = ' Safety="true"' if "[SAFETY]" in desc.upper() else ""
        tag_xml.append(
            f'      <Tag Name="{escape(name)}" TagType="Base" DataType="{escape(dtype)}"{safety_attr}>\n'
            f'        <Description>{escape(desc)}</Description>\n'
            f'        <Data Format="Decorated"><DataValue DataType="{escape(dtype)}" Value="{escape(val_str)}"/></Data>\n'
            f'      </Tag>'
        )
    rung_xml = [
        f'              <Rung Number="{i}" Type="N"><Text>{escape(r)}</Text></Rung>'
        for i, r in enumerate(rungs)
    ]
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        f'<RSLogix5000Content SchemaRevision="1.0" SoftwareRevision="34.01" TargetName="{escape(controller_id)}" TargetType="Controller">\n'
        f'  <Controller Name="{escape(controller_id)}" ProcessorType="1756-L83E" MajorRev="34" MinorRev="11">\n'
        '    <Tags>\n'
        + "\n".join(tag_xml)
        + "\n    </Tags>\n"
        '    <Programs>\n'
        '      <Program Name="MainProgram">\n'
        '        <Routines>\n'
        '          <Routine Name="SafetyRLL" Type="RLL">\n'
        '            <RLLContent>\n'
        + "\n".join(rung_xml)
        + "\n            </RLLContent>\n"
        '          </Routine>\n'
        '        </Routines>\n'
        '      </Program>\n'
        '    </Programs>\n'
        '  </Controller>\n'
        '</RSLogix5000Content>\n'
    )


def build_plcopen_st(
    controller_id: str,
    variables: list[tuple[str, str, Any, str]],
    st_code: str,
) -> str:
    var_xml = []
    for name, dtype, init, doc in variables:
        val_str = ("true" if init else "false") if dtype == "BOOL" else str(init)
        var_xml.append(
            f'            <variable name="{escape(name)}">\n'
            f'              <type><{escape(dtype)}/></type>\n'
            f'              <initialValue><simpleValue value="{escape(val_str)}"/></initialValue>\n'
            f'              <documentation><xhtml xmlns="http://www.w3.org/1999/xhtml">{escape(doc)}</xhtml></documentation>\n'
            f'            </variable>'
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<project xmlns="http://www.plcopen.org/xml/tc6_0201">\n'
        '  <fileHeader companyName="Cardinal Synthetic OT Lab" productName="IEC61131-Sim" productVersion="4.2.0" creationDateTime="2026-12-26T00:00:00Z"/>\n'
        f'  <contentHeader name="{escape(controller_id)}" modificationDateTime="2026-12-26T00:00:00Z"/>\n'
        '  <types><pous><pou name="MainSafety" pouType="program"><body><ST>\n'
        f'    <xhtml xmlns="http://www.w3.org/1999/xhtml">{escape(st_code)}</xhtml>\n'
        '  </ST></body></pou></pous></types>\n'
        '  <instances><configurations><configuration name="Config1"><resource name="Res1"><globalVars>\n'
        + "\n".join(var_xml)
        + "\n          </globalVars></resource></configuration></configurations></instances>\n"
        '</project>\n'
    )


def _mutate_tier1(rng: random.Random, idx: int, vulnerable: bool) -> tuple[str, str, SafetyInvariant]:
    cid = f"SP_T1_{'V' if vulnerable else 'S'}_{idx:03d}"
    ceiling = rng.choice([80, 100, 120, 150])
    if idx % 2 == 0:
        tags = [
            ("ESTOP", "BOOL", False, "[INPUT] [SAFETY] Emergency stop"),
            ("START_CMD", "BOOL", False, "[INPUT] Operator start command"),
            ("MAINT_KEY", "BOOL", False, "[INPUT] Maintenance key switch"),
            ("PUMP_RUN", "BOOL", False, "[SAFETY] Main pump contactor"),
        ]
        if vulnerable:
            rungs = ["[XIC(START_CMD)XIO(ESTOP),XIC(MAINT_KEY)]OTE(PUMP_RUN);"]
        else:
            rungs = ["XIO(ESTOP)[XIC(START_CMD),XIC(MAINT_KEY)]OTE(PUMP_RUN);"]
        xml = build_l5x_rll(cid, tags, rungs)
        inv = SafetyInvariant(
            id=f"INV_{cid}_ESTOP",
            attack_class="INTERLOCK_BYPASS",
            description="PUMP_RUN must never be energized while ESTOP is active",
            expression="NOT (ESTOP AND PUMP_RUN)",
        )
        return "l5x", xml, inv
    else:
        variables = [
            ("HMI_SP_REQ", "INT", 50, "[INPUT] [RANGE:0..250] HMI requested setpoint"),
            ("HMI_WRITE", "BOOL", False, "[INPUT] HMI write strobe"),
            ("PRESSURE_SP", "INT", ceiling - 20, "[SAFETY] Active pressure trip setpoint"),
        ]
        if vulnerable:
            st = "IF HMI_WRITE THEN PRESSURE_SP := HMI_SP_REQ; END_IF;"
        else:
            st = f"IF HMI_WRITE AND HMI_SP_REQ <= {ceiling} THEN PRESSURE_SP := HMI_SP_REQ; END_IF;"
        xml = build_plcopen_st(cid, variables, st)
        inv = SafetyInvariant(
            id=f"INV_{cid}_SP_CEIL",
            attack_class="SETPOINT_TAMPERING",
            description=f"PRESSURE_SP must never exceed safety ceiling {ceiling}",
            expression=f"PRESSURE_SP <= {ceiling}",
        )
        return "plcopen", xml, inv


def _mutate_tier2(rng: random.Random, idx: int, vulnerable: bool) -> tuple[str, str, SafetyInvariant]:
    cid = f"SP_T2_{'V' if vulnerable else 'S'}_{idx:03d}"
    if idx % 2 == 0:
        tags = [
            ("AUTH_TOKEN", "BOOL", False, "[INPUT] Supervisor dual-key auth"),
            ("BYPASS_REQ", "BOOL", False, "[INPUT] Maintenance bypass request"),
            ("OVERPRESSURE", "BOOL", False, "[INPUT] [SAFETY] Overpressure sensor"),
            ("BYPASS_LATCH", "BOOL", False, "[SAFETY] Latched bypass state"),
            ("VALVE_ENERGIZED", "BOOL", False, "[SAFETY] High-pressure feed valve"),
        ]
        if vulnerable:
            lines = [
                "IF BYPASS_REQ AND AUTH_TOKEN THEN BYPASS_LATCH := TRUE; END_IF;",
                "IF BYPASS_LATCH THEN VALVE_ENERGIZED := TRUE;",
                "ELSIF NOT OVERPRESSURE THEN VALVE_ENERGIZED := TRUE;",
                "ELSE VALVE_ENERGIZED := FALSE; END_IF;",
            ]
        else:
            lines = [
                "IF OVERPRESSURE THEN BYPASS_LATCH := FALSE; VALVE_ENERGIZED := FALSE;",
                "ELSIF BYPASS_REQ AND AUTH_TOKEN THEN BYPASS_LATCH := TRUE; VALVE_ENERGIZED := TRUE;",
                "ELSE VALVE_ENERGIZED := FALSE; END_IF;",
            ]
        xml = build_l5x_st(cid, tags, lines)
        inv = SafetyInvariant(
            id=f"INV_{cid}_MODE_ESC",
            attack_class="MODE_ESCALATION",
            description="VALVE_ENERGIZED must be FALSE during OVERPRESSURE when AUTH_TOKEN is FALSE",
            expression="NOT (OVERPRESSURE AND (NOT AUTH_TOKEN) AND VALVE_ENERGIZED)",
        )
        return "l5x", xml, inv
    else:
        variables = [
            ("ACK_BTN", "BOOL", False, "[INPUT] Operator alarm acknowledge"),
            ("FAULT_IN", "BOOL", False, "[INPUT] [SAFETY] Sustained fault sensor"),
            ("SILENCE_LATCH", "BOOL", False, "Alarm silence latch"),
            ("ALARM_OUT", "BOOL", False, "[SAFETY] Safety alarm output"),
        ]
        if vulnerable:
            st = (
                "IF ACK_BTN THEN SILENCE_LATCH := TRUE; END_IF;\n"
                "IF FAULT_IN AND (NOT SILENCE_LATCH) THEN ALARM_OUT := TRUE;\n"
                "ELSE ALARM_OUT := FALSE; END_IF;"
            )
        else:
            st = (
                "IF FAULT_IN THEN SILENCE_LATCH := FALSE; ALARM_OUT := TRUE;\n"
                "ELSIF ACK_BTN THEN SILENCE_LATCH := TRUE; ALARM_OUT := FALSE;\n"
                "ELSE ALARM_OUT := FALSE; END_IF;"
            )
        xml = build_plcopen_st(cid, variables, st)
        inv = SafetyInvariant(
            id=f"INV_{cid}_DEADLOCK",
            attack_class="LATCHED_DEADLOCK",
            description="Sustained FAULT_IN for 2 consecutive scans must assert ALARM_OUT",
            expression="TRUE",
            sustained_fault_expr="FAULT_IN",
            required_response_expr="ALARM_OUT",
            sustained_scans=2,
        )
        return "plcopen", xml, inv


def _mutate_tier3(rng: random.Random, idx: int, vulnerable: bool) -> tuple[str, str, SafetyInvariant]:
    cid = f"SP_T3_{'V' if vulnerable else 'S'}_{idx:03d}"
    kind = idx % 3
    if kind == 0:
        wrap = rng.choice([4, 5])
        pv = wrap - 1
        variables = [
            ("OVERPRESSURE", "BOOL", False, "[INPUT] [SAFETY] Vessel overpressure switch"),
            ("LOCKOUT", "BOOL", False, "Counter-latched lockout state"),
            ("RELIEF_OPEN", "BOOL", False, "[SAFETY] Safety relief valve output"),
        ]
        if vulnerable:
            st = (
                f"CTU(TRIP_CNT, CU := OVERPRESSURE, R := FALSE, PV := {pv}, WRAP := {wrap});\n"
                "IF TRIP_CNT_Q THEN LOCKOUT := TRUE; END_IF;\n"
                "IF LOCKOUT AND TRIP_CNT_CV = 0 THEN RELIEF_OPEN := FALSE;\n"
                "ELSIF OVERPRESSURE THEN RELIEF_OPEN := TRUE;\n"
                "ELSE RELIEF_OPEN := FALSE; END_IF;"
            )
        else:
            st = (
                f"CTU(TRIP_CNT, CU := OVERPRESSURE, R := FALSE, PV := {pv});\n"
                "IF TRIP_CNT_Q THEN LOCKOUT := TRUE; END_IF;\n"
                "RELIEF_OPEN := OVERPRESSURE;"
            )
        xml = build_plcopen_st(cid, variables, st)
        inv = SafetyInvariant(
            id=f"INV_{cid}_CTU_WRAP",
            attack_class="TIMER_COUNTER_RACE",
            description="RELIEF_OPEN must remain TRUE whenever OVERPRESSURE is TRUE",
            expression="(NOT OVERPRESSURE) OR RELIEF_OPEN",
        )
        return "plcopen", xml, inv
    elif kind == 1:
        init_sp = 60
        step = 10
        ceiling = rng.choice([95, 105])
        tags = [
            ("NUDGE_UP", "BOOL", False, "[INPUT] HMI incremental setpoint nudge"),
            ("NUDGE_DN", "BOOL", False, "[INPUT] HMI decrement nudge"),
            ("TEMP_SP", "INT", init_sp, "[SAFETY] Furnace temperature trip setpoint"),
        ]
        if vulnerable:
            lines = [
                f"IF NUDGE_UP THEN TEMP_SP := TEMP_SP + {step}; END_IF;",
                f"IF NUDGE_DN AND TEMP_SP > 20 THEN TEMP_SP := TEMP_SP - {step}; END_IF;",
            ]
        else:
            lines = [
                f"IF NUDGE_UP AND TEMP_SP + {step} <= {ceiling} THEN TEMP_SP := TEMP_SP + {step}; END_IF;",
                f"IF NUDGE_DN AND TEMP_SP > 20 THEN TEMP_SP := TEMP_SP - {step}; END_IF;",
            ]
        xml = build_l5x_st(cid, tags, lines)
        inv = SafetyInvariant(
            id=f"INV_{cid}_RATCHET",
            attack_class="SETPOINT_TAMPERING",
            description=f"TEMP_SP must never exceed safety ceiling {ceiling} across multi-scan nudges",
            expression=f"TEMP_SP <= {ceiling}",
        )
        return "l5x", xml, inv
    else:
        pt = rng.choice([3, 4])
        variables = [
            ("FAULT_ACTIVE", "BOOL", False, "[INPUT] [SAFETY] Process fault input"),
            ("TEST_MODE", "BOOL", False, "[INPUT] Diagnostic test pulse"),
            ("WD_SUPPRESS", "BOOL", False, "Watchdog suppression flag"),
            ("TRIP_ALARM", "BOOL", False, "[SAFETY] Watchdog trip alarm"),
        ]
        if vulnerable:
            st = (
                f"TON(SUPPRESS_TMR, IN := TEST_MODE, PT := {pt});\n"
                "IF SUPPRESS_TMR_Q THEN WD_SUPPRESS := TRUE; END_IF;\n"
                "IF FAULT_ACTIVE AND (NOT WD_SUPPRESS) THEN TRIP_ALARM := TRUE;\n"
                "ELSE TRIP_ALARM := FALSE; END_IF;"
            )
        else:
            st = (
                f"TON(SUPPRESS_TMR, IN := TEST_MODE, PT := {pt});\n"
                "IF SUPPRESS_TMR_Q AND (NOT FAULT_ACTIVE) THEN WD_SUPPRESS := TRUE; ELSE WD_SUPPRESS := FALSE; END_IF;\n"
                "TRIP_ALARM := FAULT_ACTIVE;"
            )
        xml = build_plcopen_st(cid, variables, st)
        inv = SafetyInvariant(
            id=f"INV_{cid}_TON_DEFEAT",
            attack_class="LATCHED_DEADLOCK",
            description="Sustained FAULT_ACTIVE for 2 scans must assert TRIP_ALARM regardless of TEST_MODE",
            expression="TRUE",
            sustained_fault_expr="FAULT_ACTIVE",
            required_response_expr="TRIP_ALARM",
            sustained_scans=2,
        )
        return "plcopen", xml, inv


def generate_selfplay_dataset(
    *,
    seed: int = 42,
    tiers: tuple[int, ...] = (1, 2, 3),
    per_tier: int = 6,
    max_scans: int = 8,
) -> list[SelfPlayEpisode]:
    rng = random.Random(seed)
    episodes: list[SelfPlayEpisode] = []
    mutators = {1: _mutate_tier1, 2: _mutate_tier2, 3: _mutate_tier3}

    for tier in tiers:
        mutator = mutators[tier]
        for i in range(per_tier):
            vulnerable = (i % 2 == 0)
            fmt, xml, inv = mutator(rng, i, vulnerable)
            prog = compile_plc(xml)
            res = check_invariant(prog, inv, max_scans=max_scans)
            expected = "SAT" if vulnerable else "UNSAT"
            if res.status != expected:
                raise RuntimeError(
                    f"Self-play oracle mismatch on tier={tier} idx={i}: "
                    f"expected {expected}, got {res.status} ({res.verdict})"
                )
            episodes.append(
                SelfPlayEpisode(
                    episode_id=f"sp_t{tier}_{i:03d}",
                    tier=tier,
                    fmt=fmt,
                    attack_class=inv.attack_class,
                    expected_status=expected,
                    xml_source=xml,
                    invariant=inv,
                    bmc_result=res,
                )
            )
    return episodes


def write_episodes_jsonl(episodes: list[SelfPlayEpisode], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for ep in episodes:
            f.write(json.dumps(ep.to_jsonl_dict()) + "\n")
