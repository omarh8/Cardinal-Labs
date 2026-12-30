"""Tests for the hard adversarial generator and closed-loop RSI evaluation runner."""
from __future__ import annotations

import unittest

from benchmark.adversarial_gen import build_hard_adversarial_suite, build_parser_stress_suite
from benchmark.rsi_eval import run_rsi_eval


class TestRSIEval(unittest.TestCase):
    def test_hard_adversarial_suite_shape(self) -> None:
        bmc_cases = build_hard_adversarial_suite()
        self.assertEqual(len(bmc_cases), 24)
        self.assertEqual(sum(1 for c in bmc_cases if c.expected_status == "SAT"), 16)
        self.assertEqual(sum(1 for c in bmc_cases if c.expected_status == "UNSAT"), 8)
        self.assertEqual(len(build_parser_stress_suite()), 8)

    def test_closed_loop_baseline_vs_upgraded_gains(self) -> None:
        report = run_rsi_eval()
        mb = report["murder_board_60"]
        hb = report["hard_adversarial_baseline"]
        hu = report["hard_adversarial_upgraded"]
        ps = report["parser_stress"]

        # Murder Board stays 100% precision/recall with 100% witness replay
        self.assertEqual(mb["precision"], 100.0)
        self.assertEqual(mb["recall"], 100.0)
        self.assertEqual(mb["fpr"], 0.0)
        self.assertEqual(mb["witness_soundness"], 100.0)

        # Baseline demonstrably misses deep-cycle faults and has alias false positives
        self.assertEqual(hb["deep_cycle_recall"], 0.0)
        self.assertGreater(hb["fpr"], 0.0)

        # Upgraded closes every blind spot with 100% witness replay soundness
        self.assertEqual(hu["precision"], 100.0)
        self.assertEqual(hu["recall"], 100.0)
        self.assertEqual(hu["deep_cycle_recall"], 100.0)
        self.assertEqual(hu["fpr"], 0.0)
        self.assertEqual(hu["witness_soundness"], 100.0)
        self.assertEqual(hu["inductive_proofs"], 8)

        # All parser stress cases pass
        self.assertEqual(ps["passed"], ps["total"])
        self.assertEqual(ps["failures"], [])


if __name__ == "__main__":
    unittest.main()
