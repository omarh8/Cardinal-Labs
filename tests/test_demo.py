"""Tests for the narrated demo (cardinal_demo.py). Run: python3 -m unittest -v"""
from __future__ import annotations

import io
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cardinal_demo as demo  # noqa: E402
from attestation import verify_envelope, make_run_attestation, AttestationError  # noqa: E402
from verify import CONFIGS, load_json, run_checks  # noqa: E402

ANSI = re.compile(r"\x1b\[[0-9;]*m")


class StoryDataTests(unittest.TestCase):
    def setUp(self):
        self.baseline = load_json(CONFIGS / "golden_baseline.json")
        self.week0 = demo.baseline_snapshot(self.baseline)
        self.week1 = demo.changed_snapshot(self.week0)

    def test_week0_matches_baseline(self):
        c3 = run_checks(self.week0, self.baseline)[0]
        self.assertEqual(c3["verdict"], "PASS")
        self.assertEqual(c3["weekly_report"]["drifts"], [])
        self.assertTrue(self.week0["simulated"])

    def test_week1_reconciles_against_moc(self):
        c3 = run_checks(self.week1, self.baseline)[0]
        self.assertEqual(c3["verdict"], "FAIL")
        status = {d["item"]: d["moc_status"] for d in c3["weekly_report"]["drifts"]}
        self.assertEqual(status, {
            "logic_fingerprint": "UNAPPROVED",
            "HI_LEVEL_SP": "UNAPPROVED",
            "PUMP_STOP_SP": "MOC-MATCHED",
        })

    def test_changed_snapshot_does_not_mutate_week0(self):
        self.assertEqual(self.week0["plc_live"]["tags"]["HI_LEVEL_SP"], 90.0)
        self.assertEqual(self.week0["change_log"], [])

    def test_coverage_is_honest(self):
        findings = run_checks(self.week1, self.baseline)
        self.assertEqual(demo.definitive_coverage(findings), (3, 4))


class TamperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        baseline_path = CONFIGS / "golden_baseline.json"
        baseline = load_json(baseline_path)
        state_path = CONFIGS / "fleet" / "site_b_integrity_gap.json"
        state = load_json(state_path)
        cls.env = make_run_attestation(
            run_label="unit", baseline_path=baseline_path, input_paths=[state_path],
            findings=run_checks(state, baseline), site_id="t", controller_id="t",
            baseline_id="MOC-0001", baseline_version="1.0",
        )
        cls.files = {baseline_path.name: baseline_path, state_path.name: state_path}

    def test_genuine_record_verifies(self):
        self.assertEqual(demo.try_verify(self.env), (True, "verified"))

    def test_forged_pass_is_rejected(self):
        forged = demo.forge_pass_verdict(self.env)
        self.assertNotEqual(forged["payload"], self.env["payload"])
        with self.assertRaises(AttestationError):
            verify_envelope(forged)

    def test_stripped_pq_signature_is_rejected(self):
        ok, reason = demo.try_verify(demo.strip_pq_signature(self.env))
        self.assertFalse(ok)
        self.assertIn("REQUIRED_ALGS", reason)

    def test_subject_digests(self):
        self.assertTrue(all(ok for _, ok in demo.check_subject_digests(self.env, self.files)))
        swapped = dict(self.files)
        swapped["site_b_integrity_gap.json"] = CONFIGS / "fleet" / "site_c_ok.json"
        results = dict(demo.check_subject_digests(self.env, swapped))
        self.assertFalse(results["site_b_integrity_gap.json"])


class EndToEndTests(unittest.TestCase):
    def test_full_story_fast(self):
        buf = io.StringIO()
        result = demo.run_demo(buf, color=False, pace=0.0)
        text = buf.getvalue()
        self.assertEqual(result["week0_verdict"], "PASS")
        self.assertEqual(result["c3_verdict"], "FAIL")
        self.assertEqual((result["unapproved"], result["approved"]), (2, 1))
        self.assertTrue(all(not t["accepted"] for t in result["tamper"]))
        self.assertEqual(len(result["tamper"]), 3)
        self.assertNotIn("\x1b[", text)
        for phrase in ("STEP 5/5", "UNAPPROVED", "REJECTED", "simulated", "github.com/omarh8/Cardinal-Labs"):
            self.assertIn(phrase, text)
        html = Path(result["report_path"]).read_text()
        self.assertIn("SIMULATED LAB DATA", html)
        self.assertIn("3/4 checks (75%)", html)

    def test_color_output_strips_to_same_text(self):
        plain, colored = io.StringIO(), io.StringIO()
        demo.run_demo(plain, color=False, pace=0.0)
        demo.run_demo(colored, color=True, pace=0.0)
        self.assertIn("\x1b[", colored.getvalue())
        strip = lambda s: ANSI.sub("", s).splitlines()
        self.assertEqual(len(strip(colored.getvalue())), len(strip(plain.getvalue())))

    def test_cli_exit_code_and_timeline(self):
        import contextlib, json, tempfile
        with tempfile.TemporaryDirectory() as d:
            tl = Path(d) / "timeline.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(demo.main(["--fast", "--no-color", "--timeline", str(tl)]), 0)
            events = [e["event"] for e in json.loads(tl.read_text())]
        for ev in ("start", "baseline", "change", "detect", "attest", "tamper", "summary", "end"):
            self.assertIn(ev, events)

    def test_narrow_width_wraps(self):
        buf = io.StringIO()
        demo.run_demo(buf, color=True, pace=0.0, width=50)
        for line in buf.getvalue().splitlines():
            self.assertLessEqual(demo.visible_len(line), 50, line)


class VideoModeTests(unittest.TestCase):
    def test_video_mode_clears_between_beats(self):
        buf = io.StringIO()
        result = demo.run_demo(buf, color=False, pace=0.0, clear_steps=True)
        self.assertEqual(buf.getvalue().count("\x1b[H\x1b[2J"), 6)  # 5 steps + summary
        self.assertEqual(result["c3_verdict"], "FAIL")


class WrapTests(unittest.TestCase):
    def test_wrap_ansi_keeps_words_and_codes(self):
        text = "  [1;32m✔[0m PUMP_STOP_SP: 80.0 → 78.0  [32mapproved · MOC-0042[0m"
        lines = demo.wrap_ansi(text, 24)
        self.assertGreater(len(lines), 1)
        self.assertTrue(all(demo.visible_len(l) <= 24 for l in lines))
        self.assertEqual(ANSI.sub("", " ".join(l.strip() for l in lines)).split(),
                         ANSI.sub("", text).split())

    def test_wrap_none_is_identity(self):
        self.assertEqual(demo.wrap_ansi("abc def", None), ["abc def"])



class Step2CountTests(unittest.TestCase):
    """The Step 2/5 header count must match the changes it lists."""

    WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6}

    @staticmethod
    def listed_changes(week0: dict, week1: dict) -> list[str]:
        a, b = week0["plc_live"], week1["plc_live"]
        items = [t for t in a["tags"] if a["tags"][t] != b["tags"].get(t)]
        if a["logic_fingerprint"] != b["logic_fingerprint"]:
            items.append("logic_fingerprint")
        return items

    def test_step2_header_count_matches_listed_changes(self):
        baseline = load_json(CONFIGS / "golden_baseline.json")
        week0 = demo.baseline_snapshot(baseline)
        week1 = demo.changed_snapshot(week0)
        listed = self.listed_changes(week0, week1)
        self.assertEqual(len(listed), 3)
        buf = io.StringIO()
        demo.run_demo(buf, color=False, pace=0.0)
        text = buf.getvalue()
        header = next(l for l in text.splitlines() if "STEP 2/5" in l)
        m = re.search(r"\b(one|two|three|four|five|six|\d+) changes? on the controller", header)
        self.assertIsNotNone(m, header)
        stated = int(m.group(1)) if m.group(1).isdigit() else self.WORDS[m.group(1)]
        self.assertEqual(stated, len(listed), header)
        self.assertNotIn("two changes", header)
        # approval split in the header matches the change log
        approved = sum(1 for c in week1["change_log"] if c.get("moc"))
        unapproved = len(week1["change_log"]) - approved
        split = re.search(r"(one|two|three) approved, (one|two|three) not", header)
        if split:
            self.assertEqual(self.WORDS[split.group(1)], approved)
            self.assertEqual(self.WORDS[split.group(2)], unapproved)
        # every listed change appears between STEP 2 and STEP 3
        block = text.split("STEP 2/5", 1)[1].split("STEP 3/5", 1)[0]
        printed = [l for l in block.splitlines() if l.strip().startswith("·")]
        self.assertEqual(len(printed), len(listed), block)


if __name__ == "__main__":
    unittest.main()
