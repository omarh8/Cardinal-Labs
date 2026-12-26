"""Tests for the 60-case adversarial multi-scan-cycle benchmark & murder-board runner."""
from __future__ import annotations

import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from benchmark.adversarial_bmc_suite import build_adversarial_bmc_suite
from benchmark.murder_board import main as murder_board_main
from benchmark.murder_board import run_cardinal_z3
from bmc import ALL_ATTACK_CLASSES, compile_plc, verify_candidate_trace


class TestAdversarialBMCSuiteAndMurderBoard(unittest.TestCase):
    def test_suite_structure_and_balance(self) -> None:
        suite = build_adversarial_bmc_suite()
        self.assertEqual(len(suite), 60)
        self.assertEqual(len({c.case_id for c in suite}), 60)
        self.assertEqual(len({c.controller_id for c in suite}), 60)

        status_counts = Counter(c.expected_status for c in suite)
        self.assertEqual(status_counts["SAT"], 36)
        self.assertEqual(status_counts["UNSAT"], 24)

        class_counts = Counter(c.attack_class for c in suite)
        for cls in ALL_ATTACK_CLASSES:
            self.assertEqual(class_counts[cls], 12, f"expected 12 cases for {cls}")

        fmt_counts = Counter(c.fmt for c in suite)
        self.assertGreaterEqual(fmt_counts["l5x"], 25)
        self.assertGreaterEqual(fmt_counts["plcopen"], 25)

    def test_cardinal_z3_scores_100_percent_and_all_traces_replay(self) -> None:
        suite = build_adversarial_bmc_suite()
        row, pairs = run_cardinal_z3(suite, attest_all=False)
        self.assertEqual(row["cases"], 60)
        self.assertEqual(row["tp"], 36)
        self.assertEqual(row["tn"], 24)
        self.assertEqual(row["fp"], 0)
        self.assertEqual(row["fn"], 0)
        self.assertEqual(row["precision"], 1.0)
        self.assertEqual(row["recall"], 1.0)
        self.assertEqual(row["f1"], 1.0)
        self.assertEqual(row["fpr"], 0.0)
        self.assertEqual(row["verified_traces"], 36)
        self.assertEqual(row["attested_proofs"], 5)

        # Independently replay every single SAT counterexample through Z3
        for case, res in pairs:
            self.assertEqual(res.status, case.expected_status, f"mismatch on {case.case_id}")
            if case.expected_status == "SAT":
                prog = compile_plc(case.xml_source)
                cand = [s.inputs for s in res.trace]
                self.assertTrue(
                    verify_candidate_trace(prog, case.invariant, cand, max_scans=case.max_scans),
                    f"trace replay failed on {case.case_id}",
                )

    def test_murder_board_cli_json_export_without_api_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "scorecard.json"
            murder_board_main(["--json-out", str(out_path)])
            self.assertTrue(out_path.exists())
            data = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(len(data["cases"]), 60)
            self.assertEqual(data["scorecard"][0]["system"], "Cardinal Z3 BMC (CPU)")
            self.assertEqual(data["scorecard"][0]["precision"], 1.0)
            # Frontier rows must be transparently SKIPPED, never mocked
            frontier_rows = [r for r in data["scorecard"] if r["system"].startswith("Frontier:")]
            self.assertEqual(len(frontier_rows), 3)
            for r in frontier_rows:
                self.assertTrue(r["status"].startswith("SKIPPED"))


if __name__ == "__main__":
    unittest.main()
