"""Unit, integration, and witness-soundness tests for Cycle-2 upgrades:
  - IEC 61131-3 Structured Text (CASE, MIN, MAX, LIMIT, ABS, SEL, PREV, Line Number ordering)
  - Multi-routine L5X JSR call-graph inlining, uncalled routine isolation, cycle/missing-target rejection
  - Analog / PID integrator windup & PREV() rate-of-change invariants + k-induction
  - Modbus/DNP3 register-map verifier & unified verify.py Check C6 attestation
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import verify
from attestation import verify_envelope
from benchmark.cycle2_gen import build_cycle2_bmc_suite, build_cycle2_stress_suite
from benchmark.rsi_eval import run_rsi_eval
from bmc import SafetyInvariant, check_invariant, compile_l5x, compile_plc, parse_st_program, replay_trace
from parsers.common import ParseError
from parsers.register_map import verify_register_map

ROOT = Path(__file__).resolve().parent.parent


class TestStructuredTextFrontEnd(unittest.TestCase):
    def test_case_statement_single_multi_range_and_else(self) -> None:
        src = """
        CASE Mode OF
          0: Out := 10;
          1, 2: Out := 20;
          3..5: Out := 30;
          -2..-1: Out := -5;
          ELSE Out := 0;
        END_CASE;
        """
        stmts = parse_st_program(src)
        self.assertEqual(len(stmts), 1)

    def test_builtin_functions_and_line_number_sorting(self) -> None:
        l5x = """<?xml version="1.0" encoding="UTF-8"?>
<RSLogix5000Content SchemaRevision="1.0">
  <Controller Name="ST_ORDER_TEST">
    <Tags>
      <Tag Name="In_Val" DataType="INT" Usage="Input">
        <Description>[INPUT] [-50..150]</Description>
        <Data><DataValue DataType="INT" Value="0"/></Data>
      </Tag>
      <Tag Name="Flag" DataType="BOOL" Usage="Input">
        <Description>[INPUT]</Description>
        <Data><DataValue DataType="BOOL" Value="0"/></Data>
      </Tag>
      <Tag Name="Out_Val" DataType="INT">
        <Data><DataValue DataType="INT" Value="0"/></Data>
      </Tag>
    </Tags>
    <Programs>
      <Program Name="MainProgram" MainRoutineName="MainRoutine">
        <Routines>
          <Routine Name="MainRoutine" Type="ST">
            <STContent>
              <Line Number="1"><![CDATA[Out_Val := SEL(Flag, Out_Val, MIN(Out_Val, 80));]]></Line>
              <Line Number="0"><![CDATA[Out_Val := LIMIT(0, ABS(In_Val), 100);]]></Line>
            </STContent>
          </Routine>
        </Routines>
      </Program>
    </Programs>
  </Controller>
</RSLogix5000Content>"""
        prog = compile_l5x(l5x)
        inv = SafetyInvariant(
            id="INV_LINE_ORDER",
            attack_class="SETPOINT_TAMPERING",
            description="Out_Val in [0, 100] and <= 80 when Flag is TRUE",
            expression="(Out_Val >= 0) AND (Out_Val <= 100) AND ((NOT Flag) OR (Out_Val <= 80))",
        )
        res = check_invariant(prog, inv, max_scans=4, k_induction=True)
        self.assertEqual(res.status, "UNSAT")
        self.assertEqual(res.verdict, "SAFE_INDUCTIVE")


class TestMultiRoutineJSR(unittest.TestCase):
    def test_uncalled_routine_does_not_execute(self) -> None:
        cases = {c.case_id: c for c in build_cycle2_bmc_suite()}
        c = cases["C2-JSR-05"]
        prog = compile_plc(c.xml_source)
        res = check_invariant(prog, c.invariant, max_scans=6, k_induction=True)
        self.assertEqual(res.status, "UNSAT")
        self.assertEqual(res.verdict, "SAFE_INDUCTIVE")

    def test_circular_and_missing_jsr_raise_parse_error(self) -> None:
        stress = {s.case_id: s for s in build_cycle2_stress_suite()}
        with self.assertRaises(ParseError):
            compile_plc(stress["C2-STRESS-01"].payload)
        with self.assertRaises(ParseError):
            compile_plc(stress["C2-STRESS-02"].payload)


class TestAnalogPIDAndRateOfChange(unittest.TestCase):
    def test_rate_of_change_sat_and_concrete_replay(self) -> None:
        cases = {c.case_id: c for c in build_cycle2_bmc_suite()}
        for cid in ("C2-ROC-01", "C2-ROC-02", "C2-ROC-03", "C2-ROC-04"):
            c = cases[cid]
            prog = compile_plc(c.xml_source)
            res = check_invariant(prog, c.invariant, max_scans=8, adaptive=True, max_adaptive_scans=24, k_induction=True)
            self.assertEqual(res.status, "SAT", msg=f"{cid} should be SAT")
            self.assertTrue(replay_trace(prog, c.invariant, res.trace), msg=f"{cid} replay failed")

    def test_rate_of_change_safe_controls_proved_inductive(self) -> None:
        cases = {c.case_id: c for c in build_cycle2_bmc_suite()}
        for cid in ("C2-ROC-05", "C2-ROC-06"):
            c = cases[cid]
            prog = compile_plc(c.xml_source)
            res = check_invariant(prog, c.invariant, max_scans=8, k_induction=True)
            self.assertEqual(res.status, "UNSAT", msg=f"{cid} should be UNSAT")
            self.assertEqual(res.verdict, "SAFE_INDUCTIVE", msg=f"{cid} should be SAFE_INDUCTIVE")

    def test_pid_windup_deep_cycle_caught(self) -> None:
        cases = {c.case_id: c for c in build_cycle2_bmc_suite()}
        c = cases["C2-PID-01"]
        prog = compile_plc(c.xml_source)
        res = check_invariant(prog, c.invariant, max_scans=8, adaptive=True, max_adaptive_scans=24, k_induction=True)
        self.assertEqual(res.status, "SAT")
        self.assertGreaterEqual(res.violation_scan or 0, 8)
        self.assertTrue(replay_trace(prog, c.invariant, res.trace))


class TestRegisterMapAndUnifiedC6(unittest.TestCase):
    def test_all_register_map_stress_cases(self) -> None:
        for s in build_cycle2_stress_suite():
            if s.kind == "register_map_fail":
                rep = verify_register_map(s.payload)
                self.assertEqual(rep["verdict"], "FAIL", msg=s.case_id)
                codes = {i["code"] for i in rep["issues"]}
                self.assertIn(s.expected_issue_code, codes, msg=s.case_id)
            elif s.kind == "register_map_pass":
                rep = verify_register_map(s.payload)
                self.assertEqual(rep["verdict"], "PASS", msg=s.case_id)
                self.assertEqual(rep["issues"], [], msg=s.case_id)

    def test_invalid_modbus_address_range_and_ro_table_write(self) -> None:
        bad_map = {
            "controller_id": "PLC-BAD-RANGE",
            "protocol": "modbus",
            "registers": [
                {
                    "name": "OutOfRange_Reg",
                    "table": "holding_register",
                    "address": 50005,
                    "data_type": "INT16",
                    "access": "RO",
                },
                {
                    "name": "Writable_Discrete_In",
                    "table": "discrete_input",
                    "address": 10002,
                    "data_type": "BOOL",
                    "access": "RW",
                },
            ],
        }
        rep = verify_register_map(bad_map)
        self.assertEqual(rep["verdict"], "FAIL")
        codes = {i["code"] for i in rep["issues"]}
        self.assertIn("INVALID_ADDRESS_RANGE", codes)
        self.assertIn("INVALID_ACCESS_MODE", codes)

    def test_unified_c1_to_c6_attestation_and_cli(self) -> None:
        cases = {c.case_id: c for c in build_cycle2_bmc_suite()}
        stress = {s.case_id: s for s in build_cycle2_stress_suite()}

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            plc_path = tmp_dir / "st_safe.L5X"
            plc_path.write_text(cases["C2-ST-05"].xml_source, encoding="utf-8")

            reg_path = tmp_dir / "register_map_fail.json"
            reg_path.write_text(json.dumps(stress["C2-STRESS-04"].payload, indent=2), encoding="utf-8")

            att_path = tmp_dir / "unified_c1_c6.intoto.json"
            findings, env = verify.verify_unified(
                baseline_path=ROOT / "configs" / "golden_baseline.json",
                state_path=ROOT / "configs" / "state_after.json",
                bmc_program_path=plc_path,
                bmc_invariants=[cases["C2-ST-05"].invariant],
                register_map_path=reg_path,
                register_path=ROOT / "configs" / "moc_register.json",
                attestation_out=att_path,
            )
            by_id = {f["id"]: f for f in findings}
            self.assertIn("C5", by_id)
            self.assertIn("C6", by_id)
            self.assertEqual(by_id["C5"]["verdict"], "PASS")
            self.assertEqual(by_id["C6"]["verdict"], "FAIL")
            self.assertTrue(att_path.exists())
            # Hybrid Ed25519 + ML-DSA-65 verification passes
            verify_envelope(env)

            # CLI --register-map smoke test
            rc = verify.main([
                "--baseline", str(ROOT / "configs" / "golden_baseline.json"),
                "--state", str(ROOT / "configs" / "state_after.json"),
                "--register-map", str(reg_path),
                "--attestation-out", str(tmp_dir / "cli_c6.intoto.json"),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue((tmp_dir / "cli_c6.intoto.json").exists())


class TestCycle2FullSuiteEval(unittest.TestCase):
    def test_cycle2_suite_shape_and_rsi_eval(self) -> None:
        c2_cases = build_cycle2_bmc_suite()
        self.assertEqual(len(c2_cases), 24)
        self.assertEqual(sum(1 for c in c2_cases if c.expected_status == "SAT"), 16)
        self.assertEqual(sum(1 for c in c2_cases if c.expected_status == "UNSAT"), 8)
        self.assertEqual(len(build_cycle2_stress_suite()), 8)

        report = run_rsi_eval()
        c2 = report["cycle2_st_jsr_analog_upgraded"]
        c2s = report["cycle2_stress_and_register_map"]
        self.assertEqual(c2["precision"], 100.0)
        self.assertEqual(c2["recall"], 100.0)
        self.assertEqual(c2["fpr"], 0.0)
        self.assertEqual(c2["inductive_proofs"], 8)
        self.assertEqual(c2["witness_soundness"], 100.0)
        self.assertEqual(c2s["passed"], 8)
        self.assertEqual(c2s["failures"], [])


if __name__ == "__main__":
    unittest.main()
