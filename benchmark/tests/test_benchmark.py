"""Tests for Cardinal-Bench. Run from the repository root:

    python3 -m unittest discover -s benchmark/tests -v
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
REPO = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO))

from cardinal_bench import SCHEMA_ID  # noqa: E402
from cardinal_bench.detectors import DETECTORS, state_at, eval_time  # noqa: E402
from cardinal_bench.generator import (  # noqa: E402
    ALL_CLASSES, build_case, generate, read_jsonl_gz, write_jsonl_gz,
)
from cardinal_bench.metrics import score, wilson  # noqa: E402
from cardinal_bench.reference_c7 import check_c3_c7  # noqa: E402
from cardinal_bench.validate import SchemaError, validate_case  # noqa: E402
import verify  # noqa: E402

DATA = HERE / "data" / "cardinal-bench-v1.jsonl.gz"
MANIFEST = json.loads((HERE / "data" / "MANIFEST.json").read_text())


class GeneratorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = read_jsonl_gz(DATA)

    def test_regeneration_is_byte_identical(self):
        with tempfile.TemporaryDirectory() as d:
            digest = write_jsonl_gz(generate(MANIFEST["master_seed"]), Path(d) / "x.jsonl.gz")
        self.assertEqual(digest, MANIFEST["sha256"])

    def test_sizes_and_labels(self):
        self.assertEqual(len(self.cases), 950)
        per = Counter(c["class"] for c in self.cases)
        for cls in ALL_CLASSES:
            self.assertEqual(per[cls], 100 if cls == "CLEAN" else 50, cls)
        labels = Counter(c["truth"]["label"] for c in self.cases)
        self.assertEqual(labels, {"VIOLATION": 600, "COMPLIANT": 350})

    def test_every_case_validates(self):
        for c in self.cases:
            validate_case(c)
        bad = dict(self.cases[0]); bad["schema"] = "x"
        with self.assertRaises(SchemaError):
            validate_case(bad)
        self.assertEqual(self.cases[0]["schema"], SCHEMA_ID)

    def test_snapshot_zero_matches_baseline_for_every_detector(self):
        for c in self.cases:
            for name, det in DETECTORS.items():
                flag, _ = det(c, 0, None)
                self.assertFalse(flag, f"{name} flagged t=0 of {c['case_id']}")

    def test_unobservable_faults_leave_exports_unchanged(self):
        hidden = [c for c in self.cases if not c["truth"]["observable_in_exports"]]
        self.assertTrue(hidden)
        for c in hidden:
            self.assertEqual(c["class"], "F7")
            self.assertEqual(len(c["exports"]), 1)

    def test_seeds_are_independent_of_order(self):
        a = build_case("F10", 7)
        b = next(c for c in self.cases if c["case_id"] == "F10-007")
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))


class DetectorBehaviourTests(unittest.TestCase):
    """Pin the behaviours that the paper reports (Section 9.7)."""

    @classmethod
    def setUpClass(cls):
        cls.by_id = {c["case_id"]: c for c in read_jsonl_gz(DATA)}

    def _last(self, c):
        k = len(c["snapshots"]) - 1
        return state_at(c, k), eval_time(c, k)

    def test_v061_reconciles_out_of_scope_reference(self):
        c = next(x for x in self.by_id.values() if x["class"] == "F10" and x["truth"]["variant"].startswith("object"))
        st, t = self._last(c)
        r = verify.check_logic_and_setpoint_integrity_v070(st, c["baseline"])  # the flawed v0.7.0 C3
        self.assertEqual(r["verdict"], "PASS")
        self.assertTrue(all(d["moc_status"] == "MOC-MATCHED" for d in r["weekly_report"]["drifts"]))
        fixed = verify.check_logic_and_setpoint_integrity(st, c["baseline"], c["moc_register"], as_of=t)
        self.assertEqual(fixed["verdict"], "FAIL")  # v0.7.1 resolves the reference and checks its scope
        ref = check_c3_c7(st, c["baseline"], c["moc_register"], t)
        self.assertEqual(ref["verdict"], "FAIL")
        self.assertIn("object-not-in-scope", ref["entries"][0]["failed"])

    def test_v061_rejects_replacement_in_kind_without_moc_field(self):
        c = self.by_id["B5-000"]
        st, t = self._last(c)
        self.assertEqual(verify.check_logic_and_setpoint_integrity_v070(st, c["baseline"])["verdict"], "FAIL")
        self.assertEqual(check_c3_c7(st, c["baseline"], c["moc_register"], t)["verdict"], "PASS")
        fixed = verify.check_logic_and_setpoint_integrity(st, c["baseline"], c["moc_register"], as_of=t)
        self.assertEqual(fixed["verdict"], "PASS")  # v0.7.1 accepts a valid replacement-in-kind record

    def test_temporary_record_fails_only_after_expiry(self):
        c = next(x for x in self.by_id.values() if x["truth"]["variant"] == "temporary-not-reverted")
        start = c["truth"]["violation_start_h"]
        for k, s in enumerate(c["snapshots"]):
            st = state_at(c, k)
            v = check_c3_c7(st, c["baseline"], c["moc_register"], eval_time(c, k))["verdict"]
            if s["t_h"] < c["injected_at_h"]:
                self.assertEqual(v, "PASS")
            elif s["t_h"] < start:
                self.assertEqual(v, "PASS", s["t_h"])
            else:
                self.assertEqual(v, "FAIL", s["t_h"])


class MetricTests(unittest.TestCase):
    def test_wilson_known_values(self):
        self.assertEqual(wilson(5, 10), [0.2366, 0.7634])
        self.assertEqual(wilson(0, 10), [0.0, 0.2775])
        self.assertIsNone(wilson(0, 0))

    def test_committed_results_reproduce(self):
        doc = json.loads((HERE / "results" / "results-v1.json").read_text())
        self.assertEqual(doc["data_sha256"], MANIFEST["sha256"])
        cases = read_jsonl_gz(DATA)
        for want in doc["results"]:
            got = score(cases, want["detector"], want["cadence"])
            got["note"] = want["note"]
            self.assertEqual(json.loads(json.dumps(got, sort_keys=True)), want,
                             f"{want['detector']} {want['cadence']}")


class FixedVerifierTests(unittest.TestCase):
    """v0.7.1-defense: C3 resolves MOC references against the case's register."""

    @classmethod
    def setUpClass(cls):
        cls.cases = read_jsonl_gz(DATA)
        cls.doc = json.loads((HERE / "results" / "results-v1-verifier-0.7.1.json").read_text())

    def test_committed_v071_results_reproduce(self):
        self.assertEqual(self.doc["data_sha256"], MANIFEST["sha256"])
        for want in self.doc["results"]:
            got = score(self.cases, want["detector"], want["cadence"])
            got["note"] = want["note"]
            self.assertEqual(json.loads(json.dumps(got, sort_keys=True)), want,
                             f"{want['detector']} {want['cadence']}")

    def test_v070_rows_are_carried_over_unchanged(self):
        old = {(r["detector"], r["cadence"]): r
               for r in json.loads((HERE / "results" / "results-v1.json").read_text())["results"]}
        for r in self.doc["v070_reference_rows"]:
            self.assertEqual(r, old[(r["detector"], r["cadence"])])

    def test_false_reconciliation_and_rejection_after_the_fix(self):
        for name in ("c3-v0.7.1", "verifier-c1-c3-v0.7.1"):
            r = next(x for x in self.doc["results"] if x["detector"] == name and x["cadence"] == "daily")
            fr, rj = r["moc_false_reconciliation"], r["moc_false_rejection"]
            self.assertEqual((fr["k"], fr["n"]), (2, 90))
            self.assertEqual((rj["k"], rj["n"]), (0, 150))
        r0 = next(x for x in self.doc["results"] if x["detector"] == "c3-v0.7.1-tol0" and x["cadence"] == "daily")
        self.assertEqual((r0["moc_false_reconciliation"]["k"], r0["moc_false_rejection"]["k"]), (1, 3))

    def test_every_unauthorized_referenced_entry_is_checked_against_the_register(self):
        # F10 (valid record, wrong object, value or origin) is now detected in every case.
        r = next(x for x in self.doc["results"] if x["detector"] == "c3-v0.7.1" and x["cadence"] == "daily")
        self.assertEqual(r["per_class"]["F10"]["detection_rate"], 1.0)
        self.assertEqual(r["per_class"]["B5"]["false_positive_rate"], 0.0)

    def test_fixed_c3_is_clean_on_snapshot_zero(self):
        from cardinal_bench.detectors import DETECTORS_V071
        for c in self.cases:
            for name, det in DETECTORS_V071.items():
                self.assertFalse(det(c, 0, None)[0], f"{name} {c['case_id']}")


class TestVectorTests(unittest.TestCase):
    def test_vectors_reproduce_with_real_verifier(self):
        sys.path.insert(0, str(REPO / "spec" / "test-vectors"))
        import generate_vectors as G
        doc = G.build()
        stored = json.loads((REPO / "spec" / "test-vectors" / "vectors-v1.json").read_text())
        self.assertEqual(json.loads(json.dumps(doc, sort_keys=True)), stored)
        results = {v["id"]: v["result"] for v in stored["vectors"]}
        self.assertEqual(results.pop("TV-1"), "ACCEPT")
        self.assertEqual(results.pop("TV-1n"), "ACCEPT")
        self.assertTrue(all(r == "REJECT" for r in results.values()))


if __name__ == "__main__":
    unittest.main()
