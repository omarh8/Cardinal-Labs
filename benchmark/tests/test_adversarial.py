"""Tests for the adversarial OT/ICS evaluation (benchmark/adversarial_eval.py)."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for p in (str(ROOT), str(ROOT / "benchmark")):
    if p not in sys.path:
        sys.path.insert(0, p)

import adversarial_eval  # noqa: E402


class AdversarialEvalTests(unittest.TestCase):
    def test_deterministic_and_separates_verify_from_reference_c7(self):
        r1 = adversarial_eval.run_evaluation()
        r2 = adversarial_eval.run_evaluation()
        self.assertEqual(r1, r2)

        s = r1["summary"]
        # C3+MOC apples-to-apples separation (Experiment B)
        self.assertEqual(s["c3_apples_to_apples"]["total"], 13)
        self.assertEqual(s["c3_apples_to_apples"]["verify_c3_correct"], 13)
        self.assertLess(s["c3_apples_to_apples"]["reference_c7_correct"], 13)
        self.assertEqual(s["c3_apples_to_apples"]["reference_c7_crashes"], 2)

        # Full verifier + oracle overall
        self.assertEqual(s["all_cases"]["total"], 24)
        self.assertEqual(s["all_cases"]["verify_full_correct"], 22)
        self.assertGreater(s["all_cases"]["verify_full_correct"], s["all_cases"]["reference_c7_correct"])

        # Compliant controls: zero false positives for both
        self.assertEqual(s["compliant_controls"]["verify_full_correct"], 2)
        self.assertEqual(s["compliant_controls"]["reference_c7_correct"], 2)

        # Honest shared misses (ADV-21, ADV-22): both miss at default 600s tolerance
        self.assertEqual(s["honest_shared_misses"]["verify_full_correct"], 0)
        self.assertEqual(s["honest_shared_misses"]["reference_c7_correct"], 0)

        # Abstention calibration
        self.assertEqual(s["abstention_cases"]["verify_full_correct"], 2)
        self.assertEqual(s["abstention_cases"]["reference_c7_correct"], 0)

    def test_cli_json_and_out_dir(self):
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run(
                [sys.executable, "benchmark/adversarial_eval.py", "--json", "--out-dir", d],
                cwd=ROOT, capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            parsed = json.loads(p.stdout)
            self.assertEqual(parsed["summary"]["all_cases"]["total"], 24)
            self.assertTrue((Path(d) / "adversarial.json").exists())
            self.assertTrue((Path(d) / "adversarial.md").exists())


if __name__ == "__main__":
    unittest.main()
