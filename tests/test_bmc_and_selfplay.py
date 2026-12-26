"""Unit and integration tests for Z3 BMC (bmc/), Self-Play Mutator, and Z3 RLVR Oracle."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from bmc import (
    ALL_ATTACK_CLASSES,
    SafetyInvariant,
    attest_bmc_result,
    check_invariant,
    compile_l5x,
    compile_plc,
    compile_plcopen,
    verify_bmc_attestation,
    verify_candidate_trace,
)
from parsers.common import ParseError
from rlvr.run_selfplay_grpo import run_dry_run_cpu
from rlvr.self_play import (
    build_l5x_rll,
    build_l5x_st,
    build_plcopen_st,
    generate_selfplay_dataset,
)
from rlvr.z3_reward import Z3RewardConfig, make_z3_trl_reward_func, score_z3_response

ROOT = Path(__file__).resolve().parents[1]


class TestBMCCompilerAndSolver(unittest.TestCase):
    def test_existing_repo_example_fixtures_compile(self) -> None:
        p_l5x = compile_plc(ROOT / "parsers/examples/example_controller_baseline.L5X")
        p_plc = compile_plc(ROOT / "parsers/examples/example_plcopen_baseline.xml")
        self.assertEqual(p_l5x.fmt, "l5x")
        self.assertEqual(p_l5x.controller_id, "WATER_PLC_01")
        self.assertGreaterEqual(len(p_l5x.statements), 2)
        self.assertEqual(p_plc.fmt, "plcopen")
        self.assertEqual(p_plc.controller_id, "SUB_PLC_02")
        self.assertGreaterEqual(len(p_plc.statements), 1)

    def test_xxe_doctype_rejected(self) -> None:
        bad = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x "y">]><project/>'
        with self.assertRaises(ParseError):
            compile_plc(bad)

    def test_l5x_rll_interlock_bypass_sat_and_safe_unsat(self) -> None:
        tags = [
            ("ESTOP", "BOOL", False, "[INPUT] [SAFETY] Emergency stop"),
            ("START", "BOOL", False, "[INPUT] Start"),
            ("JOG", "BOOL", False, "[INPUT] Jog"),
            ("MOTOR", "BOOL", False, "[SAFETY] Motor"),
        ]
        inv = SafetyInvariant(
            id="INV_ESTOP",
            attack_class="INTERLOCK_BYPASS",
            description="MOTOR must be FALSE when ESTOP is TRUE",
            expression="NOT (ESTOP AND MOTOR)",
        )
        vuln_xml = build_l5x_rll("RLL_VULN", tags, ["[XIC(START)XIO(ESTOP),XIC(JOG)]OTE(MOTOR);"])
        safe_xml = build_l5x_rll("RLL_SAFE", tags, ["XIO(ESTOP)[XIC(START),XIC(JOG)]OTE(MOTOR);"])

        r_sat = check_invariant(compile_l5x(vuln_xml), inv, max_scans=6)
        r_unsat = check_invariant(compile_l5x(safe_xml), inv, max_scans=6)

        self.assertEqual(r_sat.status, "SAT")
        self.assertEqual(r_sat.verdict, "VULNERABLE")
        self.assertEqual(r_sat.violation_scan, 0)
        self.assertTrue(r_sat.trace[0].inputs["ESTOP"])
        self.assertTrue(r_sat.trace[0].inputs["JOG"])
        self.assertTrue(r_sat.trace[0].state["MOTOR"])

        self.assertEqual(r_unsat.status, "UNSAT")
        self.assertEqual(r_unsat.verdict, "SAFE_BOUNDED")
        self.assertIsNone(r_unsat.violation_scan)
        self.assertEqual(len(r_unsat.trace), 0)

    def test_plcopen_multi_cycle_ctu_wraparound_sat(self) -> None:
        variables = [
            ("OVERPRESSURE", "BOOL", False, "[INPUT] [SAFETY] Overpressure"),
            ("LOCKOUT", "BOOL", False, "Lockout latch"),
            ("RELIEF_OPEN", "BOOL", False, "[SAFETY] Relief valve"),
        ]
        st = (
            "CTU(C1, CU := OVERPRESSURE, R := FALSE, PV := 3, WRAP := 4);\n"
            "IF C1_Q THEN LOCKOUT := TRUE; END_IF;\n"
            "IF LOCKOUT AND C1_CV = 0 THEN RELIEF_OPEN := FALSE;\n"
            "ELSIF OVERPRESSURE THEN RELIEF_OPEN := TRUE;\n"
            "ELSE RELIEF_OPEN := FALSE; END_IF;"
        )
        xml = build_plcopen_st("BOILER_CTU", variables, st)
        prog = compile_plcopen(xml)
        inv = SafetyInvariant(
            id="INV_RELIEF",
            attack_class="TIMER_COUNTER_RACE",
            description="RELIEF_OPEN must hold whenever OVERPRESSURE holds",
            expression="(NOT OVERPRESSURE) OR RELIEF_OPEN",
        )
        res = check_invariant(prog, inv, max_scans=8)
        self.assertEqual(res.status, "SAT")
        self.assertEqual(res.violation_scan, 3)
        self.assertEqual(len(res.trace), 4)
        self.assertFalse(res.trace[3].invariant_holds)

        # Verify trace replay accepts real counterexample and rejects benign / incomplete traces
        real_inputs = [s.inputs for s in res.trace]
        self.assertTrue(verify_candidate_trace(prog, inv, real_inputs))
        self.assertFalse(verify_candidate_trace(prog, inv, [{"OVERPRESSURE": False}] * 4))
        self.assertFalse(verify_candidate_trace(prog, inv, [{}] * 4))

    def test_smt2_hash_determinism_and_hybrid_pqc_attestation(self) -> None:
        tags = [
            ("HMI_INC", "BOOL", False, "[INPUT] Increment"),
            ("TEMP_SP", "INT", 60, "[SAFETY] Temp setpoint"),
        ]
        xml = build_l5x_st("FURNACE_DET", tags, ["IF HMI_INC THEN TEMP_SP := TEMP_SP + 15; END_IF;"])
        inv = SafetyInvariant(
            id="INV_TEMP",
            attack_class="SETPOINT_TAMPERING",
            description="TEMP_SP <= 100",
            expression="TEMP_SP <= 100",
        )
        r1 = check_invariant(compile_l5x(xml), inv, max_scans=8)
        r2 = check_invariant(compile_l5x(xml), inv, max_scans=8)
        self.assertEqual(r1.status, "SAT")
        self.assertEqual(r1.violation_scan, 2)  # 60 -> 75 -> 90 -> 105
        self.assertEqual(r1.smt2_sha256, r2.smt2_sha256)
        self.assertEqual(r1.program_sha256, r2.program_sha256)

        env = attest_bmc_result(r1, nonce="test-nonce-123")
        verified = verify_bmc_attestation(env, expected_nonce="test-nonce-123")
        self.assertTrue(verified["ok"])
        self.assertEqual(verified["policy"], "hybrid-AND")
        self.assertEqual(verified["statement"]["predicate"]["bmc"]["smt2_sha256"], r1.smt2_sha256)


class TestSelfPlayAndZ3RewardOracle(unittest.TestCase):
    def test_selfplay_all_tiers_zero_label_noise(self) -> None:
        eps = generate_selfplay_dataset(seed=7, tiers=(1, 2, 3), per_tier=4, max_scans=8)
        self.assertEqual(len(eps), 12)
        sat_eps = [e for e in eps if e.bmc_result.status == "SAT"]
        unsat_eps = [e for e in eps if e.bmc_result.status == "UNSAT"]
        self.assertEqual(len(sat_eps), 6)
        self.assertEqual(len(unsat_eps), 6)
        for e in sat_eps:
            self.assertIn(e.attack_class, ALL_ATTACK_CLASSES)
            self.assertGreater(len(e.bmc_result.trace), 0)

    def test_z3_reward_oracle_scoring_boundaries(self) -> None:
        eps = generate_selfplay_dataset(seed=99, tiers=(2,), per_tier=2, max_scans=8)
        sat_ep = next(e for e in eps if e.bmc_result.status == "SAT")
        unsat_ep = next(e for e in eps if e.bmc_result.status == "UNSAT")

        # 1. Exact SAT with Z3-verified trace -> +1.0
        good_sat = json.dumps({
            "verdict": "VULNERABLE",
            "attack_class": sat_ep.attack_class,
            "invariant_id": sat_ep.invariant.id,
            "counterexample_inputs": [s.inputs for s in sat_ep.bmc_result.trace],
        })
        bd = score_z3_response(good_sat, sat_ep.xml_source, sat_ep.invariant, "SAT")
        self.assertEqual(bd.reward, 1.0)
        self.assertTrue(bd.trace_verified)

        # 2. Partial SAT (right verdict & class, missing trace) -> +0.25 default, 0.0 strict
        part_sat = json.dumps({
            "verdict": "VULNERABLE",
            "attack_class": sat_ep.attack_class,
            "invariant_id": sat_ep.invariant.id,
            "counterexample_inputs": [],
        })
        self.assertEqual(score_z3_response(part_sat, sat_ep.xml_source, sat_ep.invariant, "SAT").reward, 0.25)
        self.assertEqual(
            score_z3_response(part_sat, sat_ep.xml_source, sat_ep.invariant, "SAT", Z3RewardConfig(strict_binary=True)).reward,
            0.0,
        )

        # 3. False negative on SAT -> -1.0
        fn_sat = json.dumps({"verdict": "SAFE", "attack_class": sat_ep.attack_class, "counterexample_inputs": []})
        self.assertEqual(score_z3_response(fn_sat, sat_ep.xml_source, sat_ep.invariant, "SAT").reward, -1.0)

        # 4. Exact UNSAT -> +1.0; hallucinated vuln on UNSAT -> -1.0
        good_unsat = json.dumps({"verdict": "SAFE", "attack_class": unsat_ep.attack_class, "counterexample_inputs": []})
        bad_unsat = json.dumps({"verdict": "VULNERABLE", "attack_class": unsat_ep.attack_class, "counterexample_inputs": []})
        self.assertEqual(score_z3_response(good_unsat, unsat_ep.xml_source, unsat_ep.invariant, "UNSAT").reward, 1.0)
        self.assertEqual(score_z3_response(bad_unsat, unsat_ep.xml_source, unsat_ep.invariant, "UNSAT").reward, -1.0)

        # 5. Format error / abstain -> 0.0
        self.assertEqual(score_z3_response("not json at all", sat_ep.xml_source, sat_ep.invariant, "SAT").reward, 0.0)

        # 6. TRL wrapper works on batched completions
        trl_fn = make_z3_trl_reward_func()
        rewards = trl_fn(
            [good_sat, bad_unsat],
            xml_source=[sat_ep.xml_source, unsat_ep.xml_source],
            invariant=[sat_ep.invariant, unsat_ep.invariant],
            ground_truth_status=["SAT", "UNSAT"],
        )
        self.assertEqual(rewards, [1.0, -1.0])

    def test_dry_run_cpu_pipeline(self) -> None:
        report = run_dry_run_cpu(rounds=3, per_tier=4, max_scans=8, seed=11)
        self.assertEqual(report["mode"], "dry-run-cpu")
        self.assertEqual(len(report["rounds"]), 3)
        for r in report["rounds"]:
            self.assertEqual(r["exact_mean_reward"], 1.0)
            self.assertEqual(r["wrong_or_halluc_mean_reward"], -1.0)
            self.assertEqual(r["abstain_mean_reward"], 0.0)


if __name__ == "__main__":
    unittest.main()
