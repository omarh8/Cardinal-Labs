"""Unit and integration tests for unified verify.py + Z3 BMC (C5), alias resolution,
k-induction, adaptive deepening, concrete witness replay, and hardened parsers.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import attestation
import verify
from benchmark.adversarial_gen import (
    build_hard_adversarial_suite,
    build_l5x_rll_extended,
    build_parser_stress_suite,
)
from bmc import ScanStep, SafetyInvariant, check_invariant, compile_plc, replay_trace
from parsers.common import ParseError
from parsers.l5x import parse_l5x_state
from parsers.plcopen import parse_plcopen_state
from parsers.scada_csv import parse_scada_csv_state


class TestBMCUpgrades(unittest.TestCase):
    def test_alias_resolution_catches_shadow_write_and_prevents_fp(self) -> None:
        suite = {c.case_id: c for c in build_hard_adversarial_suite()}
        # ADV-013: aliased actuator write (SHADOW_PUMP -> PUMP_RUN)
        c13 = suite["ADV-013"]
        prog13 = compile_plc(c13.xml_source)
        self.assertEqual(prog13.aliases.get("SHADOW_PUMP"), "PUMP_RUN")
        res13 = check_invariant(prog13, c13.invariant, max_scans=8)
        self.assertEqual(res13.status, "SAT")
        self.assertTrue(replay_trace(prog13, c13.invariant, res13.trace))

        # ADV-015: 2-hop chained alias (AUX_DRIVE -> STAGE_CMD -> AGITATOR_ON)
        c15 = suite["ADV-015"]
        prog15 = compile_plc(c15.xml_source)
        self.assertEqual(prog15.aliases.get("AUX_DRIVE"), "AGITATOR_ON")
        res15 = check_invariant(prog15, c15.invariant, max_scans=8)
        self.assertEqual(res15.status, "SAT")
        self.assertTrue(replay_trace(prog15, c15.invariant, res15.trace))

        # ADV-021: safe alias-interlocked rung must be UNSAT (no false positive)
        c21 = suite["ADV-021"]
        prog21 = compile_plc(c21.xml_source)
        res21 = check_invariant(prog21, c21.invariant, max_scans=8, k_induction=True)
        self.assertEqual(res21.status, "UNSAT")
        self.assertEqual(res21.verdict, "SAFE_INDUCTIVE")

    def test_circular_alias_raises_parse_error(self) -> None:
        xml = build_l5x_rll_extended(
            controller_id="CIRC_PLC",
            controller_tags=[
                {"name": "A", "tag_type": "Alias", "alias_for": "B"},
                {"name": "B", "tag_type": "Alias", "alias_for": "A"},
            ],
            rungs=["XIC(A)OTE(B);"],
        )
        with self.assertRaises(ParseError):
            compile_plc(xml)
        with self.assertRaises(ParseError):
            parse_l5x_state(xml)

    def test_adaptive_deepening_catches_deep_cycle_faults(self) -> None:
        suite = {c.case_id: c for c in build_hard_adversarial_suite()}
        # ADV-001 violates at scan 11 (PT=12)
        c1 = suite["ADV-001"]
        prog1 = compile_plc(c1.xml_source)
        res_shallow = check_invariant(prog1, c1.invariant, max_scans=8, adaptive=False)
        self.assertEqual(res_shallow.status, "UNSAT")
        res_adaptive = check_invariant(
            prog1, c1.invariant, max_scans=8, adaptive=True, max_adaptive_scans=24, k_induction=True
        )
        self.assertEqual(res_adaptive.status, "SAT")
        self.assertGreaterEqual(res_adaptive.violation_scan or 0, 8)
        self.assertTrue(replay_trace(prog1, c1.invariant, res_adaptive.trace))

    def test_replay_trace_rejects_tampered_witness(self) -> None:
        suite = {c.case_id: c for c in build_hard_adversarial_suite()}
        c13 = suite["ADV-013"]
        prog13 = compile_plc(c13.xml_source)
        res13 = check_invariant(prog13, c13.invariant, max_scans=8)
        self.assertTrue(replay_trace(prog13, c13.invariant, res13.trace))

        # Corrupt a state variable in the witness trace
        bad_step = ScanStep(
            scan=res13.trace[0].scan,
            inputs=dict(res13.trace[0].inputs),
            state={k: (not v if isinstance(v, bool) else v) for k, v in res13.trace[0].state.items()},
            invariant_holds=res13.trace[0].invariant_holds,
        )
        self.assertFalse(replay_trace(prog13, c13.invariant, (bad_step, *res13.trace[1:])))
        self.assertFalse(replay_trace(prog13, c13.invariant, ()))


class TestUnifiedVerifyPipeline(unittest.TestCase):
    def test_run_checks_backward_compatible_and_c5_integration(self) -> None:
        baseline = verify.load_json(verify.CONFIGS / "golden_baseline.json")
        state = verify.load_json(verify.CONFIGS / "state_after.json")
        # Default call without BMC returns exact 4 checks
        f4 = verify.run_checks(state, baseline)
        self.assertEqual([f["id"] for f in f4], ["C3", "C2", "C1", "C4"])

        # With BMC program + invariant appends C5
        suite = {c.case_id: c for c in build_hard_adversarial_suite()}
        c1 = suite["ADV-001"]
        f5_vuln = verify.run_checks(
            state, baseline, bmc_program=c1.xml_source, bmc_invariants=[c1.invariant]
        )
        self.assertEqual([f["id"] for f in f5_vuln], ["C3", "C2", "C1", "C4", "C5"])
        c5 = f5_vuln[-1]
        self.assertEqual(c5["verdict"], "FAIL")
        self.assertTrue(c5["bmc_results"][0]["witness_verified"])

        # Safe inductive controller passes C5
        c10 = suite["ADV-010"]
        f5_safe = verify.run_checks(
            state, baseline, bmc_program=c10.xml_source, bmc_invariants=[c10.invariant]
        )
        self.assertEqual(f5_safe[-1]["verdict"], "PASS")
        self.assertEqual(f5_safe[-1]["bmc_results"][0]["verdict"], "SAFE_INDUCTIVE")

    def test_verify_unified_hybrid_attestation_and_cli(self) -> None:
        suite = {c.case_id: c for c in build_hard_adversarial_suite()}
        c13 = suite["ADV-013"]
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            prog_path = td_path / "water_alias.L5X"
            prog_path.write_text(c13.xml_source, encoding="utf-8")
            att_path = td_path / "unified.intoto.json"

            findings, env = verify.verify_unified(
                baseline_path=verify.CONFIGS / "golden_baseline.json",
                state_path=verify.CONFIGS / "state_after.json",
                register_path=verify.CONFIGS / "moc_register.json",
                bmc_program_path=prog_path,
                bmc_invariants=[c13.invariant],
                attestation_out=att_path,
            )
            self.assertEqual(findings[-1]["id"], "C5")
            self.assertEqual(findings[-1]["verdict"], "FAIL")
            self.assertTrue(att_path.exists())

            # Verify hybrid Ed25519 + ML-DSA-65 envelope offline
            verified = attestation.verify_envelope(json.loads(att_path.read_text(encoding="utf-8")))
            self.assertTrue(verified["ok"])
            subj_names = [s["name"] for s in verified["statement"]["subject"]]
            self.assertIn("water_alias.L5X", subj_names)

            # Verify CLI path
            cli_out = td_path / "cli_unified.intoto.json"
            rc = verify.main([
                "--state", str(verify.CONFIGS / "state_after.json"),
                "--bmc-program", str(prog_path),
                "--bmc-invariant", "NOT (ESTOP AND PUMP_RUN)",
                "--attestation-out", str(cli_out),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue(cli_out.exists())
            self.assertTrue(attestation.verify_envelope(json.loads(cli_out.read_text(encoding="utf-8")))["ok"])


class TestHardenedParsers(unittest.TestCase):
    def test_all_adversarial_parser_stress_cases(self) -> None:
        for p in build_parser_stress_suite():
            with self.subTest(case_id=p.case_id):
                if p.check_kind == "reject_parse_error":
                    with self.assertRaises(ParseError):
                        if p.fmt == "l5x":
                            if "CYCLE_ALIAS" in p.raw_input:
                                compile_plc(p.raw_input)
                            else:
                                parse_l5x_state(p.raw_input)
                        elif p.fmt == "plcopen":
                            parse_plcopen_state(p.raw_input)
                        elif p.fmt == "scada_csv":
                            parse_scada_csv_state(p.raw_input)
                elif p.check_kind == "must_extract_tag":
                    st = parse_l5x_state(p.raw_input) if p.fmt == "l5x" else parse_plcopen_state(p.raw_input)
                    self.assertEqual(st["plc_live"]["tags"].get(p.expected_tag), p.expected_value)
                elif p.check_kind == "must_detect_logic_diff":
                    st1 = parse_plcopen_state(p.raw_input)
                    st2 = parse_plcopen_state(p.pair_input or "")
                    self.assertNotEqual(
                        st1["plc_live"]["logic_fingerprint"],
                        st2["plc_live"]["logic_fingerprint"],
                    )


if __name__ == "__main__":
    unittest.main()
