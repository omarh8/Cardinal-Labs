"""Tests for rlvr/cloud/ GPU launch scripts and parsers/ industrial format parsers.

Defense-only, read-only. All example fixtures are synthetic reference-format files.
"""
from __future__ import annotations

import ast
import json
import os
import py_compile
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import verify  # noqa: E402
from parsers import (  # noqa: E402
    ParseError,
    parse_l5x_baseline,
    parse_l5x_state,
    parse_plcopen_baseline,
    parse_plcopen_state,
    parse_scada_csv_baseline,
    parse_scada_csv_state,
)
from parsers.verify_export import verify_export_files  # noqa: E402

EXAMPLES = ROOT / "parsers" / "examples"


class CloudScriptTests(unittest.TestCase):
    def test_runpod_start_syntax_and_flags(self):
        script = ROOT / "rlvr" / "cloud" / "runpod_start.sh"
        self.assertTrue(script.exists())
        self.assertTrue(os.access(script, os.X_OK), "runpod_start.sh should be executable")
        p = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        text = script.read_text(encoding="utf-8")
        for needle in ("set -euo pipefail", "MODEL", "NUM_GPUS", "TUNING", "OUTPUT_DIR",
                       "SFT_CHECKPOINT", "HF_TOKEN", "rlvr/train_grpo.py", "rlvr/eval_ablation.py"):
            self.assertIn(needle, text)

    def test_modal_train_syntax_and_graceful_without_modal(self):
        script = ROOT / "rlvr" / "cloud" / "modal_train.py"
        self.assertTrue(script.exists())
        py_compile.compile(str(script), doraise=True)
        tree = ast.parse(script.read_text(encoding="utf-8"))
        # Must not have a bare top-level 'import modal' outside try/except
        top_imports = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
        top_mods = {a.name.split(".")[0] for n in top_imports for a in n.names}
        self.assertNotIn("modal", top_mods)
        try:
            import modal  # noqa: F401
        except ImportError:
            p = subprocess.run([sys.executable, str(script)], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(p.returncode, 3)
            self.assertIn("pip install modal", p.stderr)

    def test_core_requirements_remain_lightweight(self):
        req = (ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
        for forbidden in ("torch", "trl", "transformers", "peft", "modal", "defusedxml", "pandas"):
            self.assertNotIn(forbidden, req)


class L5XParserTests(unittest.TestCase):
    def test_l5x_clean_and_drifted_end_to_end(self):
        base = parse_l5x_baseline(EXAMPLES / "example_controller_baseline.L5X")
        clean = parse_l5x_state(EXAMPLES / "example_controller_baseline.L5X")
        drifted = parse_l5x_state(EXAMPLES / "example_controller_drifted.L5X")

        self.assertEqual(base["controller_id"], "WATER_PLC_01")
        self.assertEqual(base["firmware"], "34.11")
        self.assertIn("CL_DOSING_SP", base["safety_relevant_tags"])
        self.assertEqual(base["tags"]["CL_DOSING_SP"], 2.0)
        self.assertNotEqual(base["logic_fingerprint"], drifted["plc_live"]["logic_fingerprint"])

        c_clean = {f["id"]: f["verdict"] for f in verify.run_checks(clean, base, [])}
        c_drift = {f["id"]: f["verdict"] for f in verify.run_checks(drifted, base, [])}
        self.assertEqual((c_clean["C1"], c_clean["C2"], c_clean["C3"]), ("PASS", "PASS", "PASS"))
        self.assertEqual(c_drift["C3"], "FAIL")

    def test_l5x_rejects_xxe_and_malformed(self):
        xxe = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><RSLogix5000Content/>'
        with self.assertRaises(ParseError):
            parse_l5x_state(xxe)
        with self.assertRaises(ParseError):
            parse_l5x_state("<NotL5X/>")
        with self.assertRaises(ParseError):
            parse_l5x_state("<RSLogix5000Content></RSLogix5000Content>")
        with self.assertRaises(ParseError):
            parse_l5x_state("<broken")


class PLCopenParserTests(unittest.TestCase):
    def test_plcopen_clean_and_drifted_end_to_end(self):
        base = parse_plcopen_baseline(EXAMPLES / "example_plcopen_baseline.xml")
        clean = parse_plcopen_state(EXAMPLES / "example_plcopen_baseline.xml")
        drifted = parse_plcopen_state(EXAMPLES / "example_plcopen_drifted.xml")

        self.assertEqual(base["controller_id"], "SUB_PLC_02")
        self.assertEqual(base["firmware"], "4.1.2")
        self.assertEqual(base["tags"]["TRIP_LIMIT_A"], 450.0)
        self.assertEqual(drifted["plc_live"]["tags"]["TRIP_LIMIT_A"], 900.0)

        c_clean = {f["id"]: f["verdict"] for f in verify.run_checks(clean, base, [])}
        c_drift = {f["id"]: f["verdict"] for f in verify.run_checks(drifted, base, [])}
        self.assertEqual(c_clean["C3"], "PASS")
        self.assertEqual(c_drift["C3"], "FAIL")

    def test_plcopen_rejects_xxe_and_wrong_root(self):
        xxe = '<!DOCTYPE project [<!ENTITY a "b">]><project/>'
        with self.assertRaises(ParseError):
            parse_plcopen_state(xxe)
        with self.assertRaises(ParseError):
            parse_plcopen_state("<wrongRoot/>")


class ScadaCsvParserTests(unittest.TestCase):
    def test_scada_csv_wide_clean_and_drifted(self):
        base = parse_scada_csv_baseline(EXAMPLES / "example_scada_baseline.csv")
        clean = parse_scada_csv_state(EXAMPLES / "example_scada_baseline.csv")
        drifted = parse_scada_csv_state(EXAMPLES / "example_scada_drifted.csv")

        self.assertNotIn("Normal/Attack", base["tags"])
        self.assertEqual(base["tags"]["CL_DOSING_SP"], 2.0)
        self.assertEqual(drifted["plc_live"]["tags"]["CL_DOSING_SP"], 4.8)

        self.assertEqual(verify.check_logic_and_setpoint_integrity(clean, base, [])["verdict"], "PASS")
        self.assertEqual(verify.check_logic_and_setpoint_integrity(drifted, base, [])["verdict"], "FAIL")

    def test_scada_csv_long_format_and_errors(self):
        long_csv = "timestamp,tag,value\n2026-11-15T00:00:00Z,CL_DOSING_SP,2.0\n2026-11-15T01:00:00Z,CL_DOSING_SP,2.4\n"
        st = parse_scada_csv_state(long_csv)
        self.assertEqual(st["plc_live"]["tags"]["CL_DOSING_SP"], 2.4)
        with self.assertRaises(ParseError):
            parse_scada_csv_state("Timestamp,CL_DOSING_SP\n")

    def test_verify_export_cli_all_formats(self):
        pairs = [
            ("l5x", "example_controller_baseline.L5X", "example_controller_drifted.L5X"),
            ("plcopen", "example_plcopen_baseline.xml", "example_plcopen_drifted.xml"),
            ("scada_csv", "example_scada_baseline.csv", "example_scada_drifted.csv"),
        ]
        for fmt, bname, sname in pairs:
            res = verify_export_files(fmt, EXAMPLES / bname, EXAMPLES / sname)
            self.assertEqual(res["verdicts"]["C3"], "FAIL", fmt)
            p = subprocess.run(
                [sys.executable, "-m", "parsers.verify_export", "--format", fmt,
                 "--baseline", str(EXAMPLES / bname), "--state", str(EXAMPLES / sname), "--json"],
                cwd=ROOT, capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(p.stdout)["verdicts"]["C3"], "FAIL")


if __name__ == "__main__":
    unittest.main()
