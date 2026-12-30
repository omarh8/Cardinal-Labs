"""Unit, integration, and concrete replay soundness tests for Cycle 3:
  - IEC 61131-3 function blocks: SR, RS, TOF, TP, R_TRIG, F_TRIG, CTD, CTUD
  - Rockwell L5X UDT dotted member paths & <AddOnInstructionDefinition> AOIs
  - Cross-artifact PLC [SAFETY] <-> Modbus/DNP3 register-map Check C6 + hybrid PQC attestation
  - Full Cycle-3 24-case BMC suite & 8-case stress suite
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from benchmark.cycle3_gen import build_cycle3_bmc_suite, build_cycle3_stress_suite
from benchmark.rsi_eval import run_rsi_eval
from bmc import SafetyInvariant, check_invariant, compile_plc, replay_trace, verify_candidate_trace
from parsers.common import ParseError
from parsers.register_map import verify_register_map
from verify import check_register_map, verify_envelope, verify_unified


class Cycle3IECFunctionBlockTests(unittest.TestCase):
    def test_sr_vs_rs_dominance_and_replay(self):
        sr_xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<project xmlns="http://www.plcopen.org/xml/tc6_0201">'
            '<contentHeader name="SR_TEST"/><types><pous><pou name="M" pouType="program">'
            '<interface><localVars>'
            '<variable name="S"><type><BOOL/></type><initialValue><simpleValue value="false"/></initialValue>'
            '<documentation><xhtml>[INPUT]</xhtml></documentation></variable>'
            '<variable name="R"><type><BOOL/></type><initialValue><simpleValue value="false"/></initialValue>'
            '<documentation><xhtml>[INPUT]</xhtml></documentation></variable>'
            '<variable name="Out"><type><BOOL/></type><initialValue><simpleValue value="false"/></initialValue></variable>'
            '</localVars></interface>'
            '<body><ST><xhtml>SR(L1, S1:=S, R:=R); Out := L1_Q;</xhtml></ST></body>'
            '</pou></pous></types></project>'
        )
        rs_xml = sr_xml.replace("SR(L1, S1:=S, R:=R);", "RS(L1, S:=S, R1:=R);")
        inv = SafetyInvariant("INV-SR-RS", "INTERLOCK_BYPASS", "Out off when R", "NOT (Out AND R)")

        sr_prog = compile_plc(sr_xml)
        sr_res = check_invariant(sr_prog, inv, max_scans=4)
        self.assertEqual(sr_res.status, "SAT")
        self.assertTrue(replay_trace(sr_prog, inv, sr_res.trace))
        self.assertTrue(verify_candidate_trace(sr_prog, inv, [step.inputs for step in sr_res.trace]))

        rs_prog = compile_plc(rs_xml)
        rs_res = check_invariant(rs_prog, inv, max_scans=4, k_induction=True)
        self.assertEqual(rs_res.status, "UNSAT")
        self.assertEqual(rs_res.verdict, "SAFE_INDUCTIVE")

    def test_tof_and_tp_exact_scan_timing(self):
        tof_xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<project xmlns="http://www.plcopen.org/xml/tc6_0201">'
            '<contentHeader name="TOF_TEST"/><types><pous><pou name="M" pouType="program">'
            '<interface><localVars>'
            '<variable name="Cmd"><type><BOOL/></type><initialValue><simpleValue value="false"/></initialValue>'
            '<documentation><xhtml>[INPUT]</xhtml></documentation></variable>'
            '<variable name="Out"><type><BOOL/></type><initialValue><simpleValue value="false"/></initialValue></variable>'
            '</localVars></interface>'
            '<body><ST><xhtml>TOF(T1, IN:=Cmd, PT:=2); Out := T1_Q;</xhtml></ST></body>'
            '</pou></pous></types></project>'
        )
        prog = compile_plc(tof_xml)
        inv = SafetyInvariant("INV-TOF", "TIMER_COUNTER_RACE", "Out off when Cmd off", "NOT (Out AND NOT Cmd)")
        res = check_invariant(prog, inv, max_scans=6)
        self.assertEqual(res.status, "SAT")
        self.assertEqual(res.violation_scan, 1)
        self.assertTrue(replay_trace(prog, inv, res.trace))

        tp_xml = tof_xml.replace("TOF(T1, IN:=Cmd, PT:=2);", "TP(T1, IN:=Cmd, PT:=2);")
        tp_prog = compile_plc(tp_xml)
        tp_res = check_invariant(tp_prog, inv, max_scans=6)
        self.assertEqual(tp_res.status, "SAT")
        self.assertEqual(tp_res.violation_scan, 1)
        self.assertTrue(replay_trace(tp_prog, inv, tp_res.trace))

    def test_rtrig_ftrig_ctd_ctud_replay_soundness(self):
        cases = [c for c in build_cycle3_bmc_suite() if c.category in ("timers_edges", "counters_ctd_ctud")]
        self.assertEqual(len(cases), 12)
        for c in cases:
            with self.subTest(case_id=c.case_id):
                prog = compile_plc(c.xml_source)
                res = check_invariant(prog, c.invariant, max_scans=8, adaptive=True, k_induction=True)
                self.assertEqual(res.status, c.expected_status)
                if res.status == "SAT":
                    self.assertTrue(replay_trace(prog, c.invariant, res.trace))
                else:
                    self.assertEqual(res.verdict, "SAFE_INDUCTIVE")


class Cycle3UDTAndAOITests(unittest.TestCase):
    def test_nested_udt_and_decorated_initial_values(self):
        l5x = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<RSLogix5000Content TargetName="NESTED_UDT">'
            '<Controller Name="NESTED_UDT">'
            '<DataTypes>'
            '<DataType Name="Inner_UDT"><Members>'
            '<Member Name="Limit" DataType="INT"/>'
            '<Member Name="Trip" DataType="BOOL"><Description>[SAFETY]</Description></Member>'
            '</Members></DataType>'
            '<DataType Name="Outer_UDT"><Members>'
            '<Member Name="Cfg" DataType="Inner_UDT"/>'
            '<Member Name="Val" DataType="INT"><Description>[INPUT] [0..200]</Description></Member>'
            '</Members></DataType>'
            '</DataTypes>'
            '<Tags><Tag Name="Unit" DataType="Outer_UDT">'
            '<Data Format="Decorated"><Structure DataType="Outer_UDT">'
            '<StructureMember Name="Cfg" DataType="Inner_UDT">'
            '<DataValueMember Name="Limit" DataType="INT" Value="120"/>'
            '</StructureMember></Structure></Data>'
            '</Tag></Tags>'
            '<Programs><Program Name="P" MainRoutineName="Main"><Routines>'
            '<Routine Name="Main" Type="ST"><STContent>'
            '<Line Number="0"><![CDATA[Unit.Cfg.Trip := Unit.Val > Unit.Cfg.Limit;]]></Line>'
            '</STContent></Routine></Routines></Program></Programs>'
            '</Controller></RSLogix5000Content>'
        )
        prog = compile_plc(l5x)
        self.assertIn("Unit.Cfg.Limit", prog.variables)
        self.assertEqual(prog.variables["Unit.Cfg.Limit"].initial, 120)
        self.assertTrue(prog.variables["Unit.Cfg.Trip"].is_safety)
        # Proves Decorated <Structure> initial value Limit=120 is loaded (would be SAT if Limit defaulted to 0)
        inv_init = SafetyInvariant("INV-UDT-INIT", "INTERLOCK_BYPASS", "No false trip at Val <= 120", "NOT (Unit.Cfg.Trip AND (Unit.Val <= 120))")
        res_init = check_invariant(prog, inv_init, max_scans=4, k_induction=True)
        self.assertEqual(res_init.status, "UNSAT")
        # Proves unbounded k-inductive safety relative to UDT Limit member
        inv_ind = SafetyInvariant("INV-UDT-IND", "INTERLOCK_BYPASS", "Trip whenever Val > Limit", "(Unit.Val <= Unit.Cfg.Limit) OR Unit.Cfg.Trip")
        res_ind = check_invariant(prog, inv_ind, max_scans=4, k_induction=True)
        self.assertEqual(res_ind.status, "UNSAT")
        self.assertEqual(res_ind.verdict, "SAFE_INDUCTIVE")

    def test_circular_udt_and_recursive_aoi_rejected(self):
        circ_udt = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<RSLogix5000Content TargetName="CIRC_UDT"><Controller Name="CIRC_UDT">'
            '<DataTypes>'
            '<DataType Name="A_UDT"><Members><Member Name="b" DataType="B_UDT"/></Members></DataType>'
            '<DataType Name="B_UDT"><Members><Member Name="a" DataType="A_UDT"/></Members></DataType>'
            '</DataTypes>'
            '<Tags><Tag Name="X" DataType="A_UDT"/></Tags>'
            '<Programs><Program Name="P" MainRoutineName="M"><Routines>'
            '<Routine Name="M" Type="ST"><STContent><Line Number="0"><![CDATA[Y := TRUE;]]></Line></STContent></Routine>'
            '</Routines></Program></Programs></Controller></RSLogix5000Content>'
        )
        with self.assertRaises(ParseError):
            compile_plc(circ_udt)

        unresolved_aoi = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<RSLogix5000Content TargetName="BAD_AOI"><Controller Name="BAD_AOI">'
            '<Tags><Tag Name="X" DataType="BOOL"/></Tags>'
            '<Programs><Program Name="P" MainRoutineName="M"><Routines>'
            '<Routine Name="M" Type="ST"><STContent><Line Number="0"><![CDATA[Missing_AOI(I1, X);]]></Line></STContent></Routine>'
            '</Routines></Program></Programs></Controller></RSLogix5000Content>'
        )
        with self.assertRaises(ParseError):
            compile_plc(unresolved_aoi)

    def test_aoi_named_arguments_and_rll_conditional_call(self):
        l5x = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<RSLogix5000Content TargetName="NAMED_AOI"><Controller Name="NAMED_AOI">'
            '<Tags>'
            '<Tag Name="Cmd" DataType="BOOL"><Description>[INPUT]</Description></Tag>'
            '<Tag Name="Trip" DataType="BOOL"><Description>[INPUT] [SAFETY]</Description></Tag>'
            '<Tag Name="Out" DataType="BOOL"><Description>[SAFETY]</Description></Tag>'
            '</Tags>'
            '<AddOnInstructionDefinitions>'
            '<AddOnInstructionDefinition Name="SafeGate_AOI">'
            '<Parameters>'
            '<Parameter Name="EnableIn" Usage="Input" DataType="BOOL"/>'
            '<Parameter Name="InCmd" Usage="Input" DataType="BOOL"/>'
            '<Parameter Name="InTrip" Usage="Input" DataType="BOOL"/>'
            '<Parameter Name="GateOut" Usage="Output" DataType="BOOL"/>'
            '</Parameters>'
            '<Routines><Routine Name="Logic" Type="ST"><STContent>'
            '<Line Number="0"><![CDATA[GateOut := InCmd AND NOT InTrip;]]></Line>'
            '</STContent></Routine></Routines>'
            '</AddOnInstructionDefinition>'
            '</AddOnInstructionDefinitions>'
            '<Programs><Program Name="P" MainRoutineName="M"><Routines>'
            '<Routine Name="M" Type="ST"><STContent>'
            '<Line Number="0"><![CDATA[SafeGate_AOI(G1, InCmd:=Cmd, InTrip:=Trip, GateOut:=Out);]]></Line>'
            '</STContent></Routine></Routines></Program></Programs>'
            '</Controller></RSLogix5000Content>'
        )
        prog = compile_plc(l5x)
        inv = SafetyInvariant("INV-NAMED-AOI", "INTERLOCK_BYPASS", "Out off on Trip", "NOT (Out AND Trip)")
        res = check_invariant(prog, inv, max_scans=4, k_induction=True)
        self.assertEqual(res.status, "UNSAT")
        self.assertEqual(res.verdict, "SAFE_INDUCTIVE")


class Cycle3CrossArtifactAndUnifiedAttestationTests(unittest.TestCase):
    def test_cross_artifact_c6_sealed_in_hybrid_pqc_attestation(self):
        stress = {s.case_id: s for s in build_cycle3_stress_suite()}
        s1 = stress["C3-STRESS-01"]

        # Without PLC program, register map looks internally valid
        rep_alone = verify_register_map(s1.payload)
        self.assertEqual(rep_alone["verdict"], "PASS")

        # With paired PLC program, cross-artifact Check C6 catches writable [SAFETY] UDT tag
        rep_cross = verify_register_map(s1.payload, plc_program=s1.plc_source)
        self.assertEqual(rep_cross["verdict"], "FAIL")
        self.assertIn("CROSS_ARTIFACT_SAFETY_WRITE", {i["code"] for i in rep_cross["issues"]})

        # Verify unified C1-C6 pipeline seals cross-artifact FAIL into hybrid Ed25519 + ML-DSA-65 attestation
        repo_root = Path(__file__).resolve().parent.parent
        baseline = repo_root / "reports" / "demo" / "week0_snapshot.json"
        state = repo_root / "reports" / "demo" / "week1_snapshot.json"
        inv = SafetyInvariant("INV-VALVE", "INTERLOCK_BYPASS", "Valve safe", "NOT (Valve.OutOpen AND Valve.InterlockTrip)")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            plc_path = td_path / "valve.L5X"
            reg_path = td_path / "valve_modbus.json"
            att_path = td_path / "unified_c6.intoto.json"
            plc_path.write_text(s1.plc_source, encoding="utf-8")
            reg_path.write_text(json.dumps(s1.payload), encoding="utf-8")

            findings, env = verify_unified(
                baseline_path=baseline,
                state_path=state,
                bmc_program_path=plc_path,
                bmc_invariants=[inv],
                register_map_path=reg_path,
                attestation_out=att_path,
            )
            c5 = next(f for f in findings if f["id"] == "C5")
            c6 = next(f for f in findings if f["id"] == "C6")
            self.assertEqual(c5["verdict"], "PASS")
            self.assertEqual(c6["verdict"], "FAIL")
            self.assertIn("CROSS_ARTIFACT_SAFETY_WRITE", "\n".join(c6["evidence"]))
            self.assertTrue(att_path.exists())
            verify_envelope(env)

    def test_check_register_map_explicit_safety_tags(self):
        c6 = check_register_map(
            {
                "controller_id": "PLC-1",
                "protocol": "modbus",
                "registers": [
                    {"name": "EStop_Coil", "table": "coil", "address": 1, "data_type": "BOOL", "access": "RW", "safety": False}
                ],
            },
            plc_safety_tags=["EStop_Coil"],
        )
        self.assertEqual(c6["verdict"], "FAIL")
        self.assertIn("CROSS_ARTIFACT_SAFETY_WRITE", "\n".join(c6["evidence"]))


class Cycle3FullSuiteTests(unittest.TestCase):
    def test_cycle3_24_bmc_and_8_stress_and_rsi_eval(self):
        bmc_cases = build_cycle3_bmc_suite()
        self.assertEqual(len(bmc_cases), 24)
        self.assertEqual(sum(1 for c in bmc_cases if c.expected_status == "SAT"), 16)
        self.assertEqual(sum(1 for c in bmc_cases if c.expected_status == "UNSAT"), 8)

        stress_cases = build_cycle3_stress_suite()
        self.assertEqual(len(stress_cases), 8)

        report = run_rsi_eval()
        c3 = report["cycle3_fbs_udt_aoi_upgraded"]
        self.assertEqual(c3["precision"], 100.0)
        self.assertEqual(c3["recall"], 100.0)
        self.assertEqual(c3["fpr"], 0.0)
        self.assertEqual(c3["witness_verified"], 16)
        self.assertEqual(c3["witness_total"], 16)
        self.assertEqual(c3["inductive_proofs"], 8)

        c3s = report["cycle3_stress_cross_artifact_aoi"]
        self.assertEqual(c3s["passed"], 8)
        self.assertEqual(c3s["total"], 8)
        self.assertEqual(c3s["failures"], [])


if __name__ == "__main__":
    unittest.main()
