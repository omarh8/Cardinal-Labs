"""Tests for the RLVR reward environment and harness (rlvr/).

Defense-only, read-only. All episodes are synthetic (Cardinal-Bench generator)
or the repository's simulated demo configs.
"""
from __future__ import annotations

import ast
import copy
import json
import py_compile
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import verify  # noqa: E402
from rlvr import env, episodes, schema, smoke_train  # noqa: E402
from rlvr.schema import ClaimFormatError, parse_claim  # noqa: E402


def claim(verdict, findings=None, evidence=None, tagged=True):
    obj = {"verdict": verdict}
    if findings is not None:
        obj["findings"] = findings
    if evidence is not None:
        obj["evidence"] = evidence
    s = json.dumps(obj)
    return f"<claim>{s}</claim>" if tagged else s


def cite(ep, source="baseline", key="controller_id"):
    return {"source": source, "path": "/" + key, "value": ep[source][key]}


def oracle_claim(ep):
    o = env.oracle(ep)
    if not o["decidable"]:
        return claim("INSUFFICIENT_EVIDENCE")
    if o["verdict"] == "PASS":
        return claim("PASS", evidence=[cite(ep)])
    return claim("FAIL", o["failing_checks"], [cite(ep)])


SPLITS = episodes.generate_all()
ALL = [e for s in episodes.SPLITS for e in SPLITS[s]]


class ClaimParsingTests(unittest.TestCase):
    def test_valid_pass_fail_and_untagged_json(self):
        c = parse_claim(claim("PASS", evidence=[{"source": "state", "path": "/a", "value": 1}]))
        self.assertEqual(c.verdict, "PASS")
        c = parse_claim("Reasoning first.\n" + claim("FAIL", ["C3", "C1"],
                                                    [{"source": "baseline", "path": "", "value": {}}]))
        self.assertEqual(c.findings, ("C1", "C3"))
        c = parse_claim(claim("PASS", evidence=[{"source": "state", "path": "/a", "value": 1}], tagged=False))
        self.assertEqual(len(c.evidence), 1)

    def test_explicit_abstention(self):
        for text in (claim("INSUFFICIENT_EVIDENCE"), '{"verdict": "INSUFFICIENT_EVIDENCE", "evidence": []}'):
            self.assertTrue(parse_claim(text).is_abstention)

    def test_conversational_completion(self):
        msg = [{"role": "assistant", "content": claim("INSUFFICIENT_EVIDENCE")}]
        self.assertTrue(parse_claim(msg).is_abstention)

    def test_malformed_outputs_rejected(self):
        bad = {
            "empty": "",
            "invalid-json": "The controller looks fine.",
            "invalid-json": "<claim>{verdict: PASS}</claim>",
            "not-object": "<claim>[1, 2]</claim>",
            "bad-verdict": '{"verdict": "MAYBE"}',
            "missing-verdict": '{"evidence": []}',
            "unknown-field": '{"verdict": "PASS", "confidence": 0.9, "evidence": [{"source": "state", "path": "", "value": 1}]}',
            "duplicate-key": '{"verdict": "PASS", "verdict": "FAIL"}',
            "missing-findings": '{"verdict": "FAIL", "evidence": [{"source": "state", "path": "", "value": 1}]}',
            "bad-findings": '{"verdict": "FAIL", "findings": ["C4"], "evidence": [{"source": "state", "path": "", "value": 1}]}',
            "unexpected-findings": '{"verdict": "PASS", "findings": ["C1"], "evidence": [{"source": "state", "path": "", "value": 1}]}',
            "missing-evidence": '{"verdict": "PASS", "evidence": []}',
            "bad-evidence": '{"verdict": "PASS", "evidence": [{"source": "truth", "path": "/x", "value": 1}]}',
            "evidence-path": '{"verdict": "PASS", "evidence": [{"source": "state", "path": "x", "value": 1}]}',
            "unexpected-evidence": '{"verdict": "INSUFFICIENT_EVIDENCE", "evidence": [{"source": "state", "path": "", "value": 1}]}',
            "claim-block": "<claim>{\"verdict\": \"INSUFFICIENT_EVIDENCE\"}</claim><claim>{}</claim>",
            "trailing-text": "<claim>{\"verdict\": \"INSUFFICIENT_EVIDENCE\"}</claim> done",
        }
        for code, text in bad.items():
            with self.subTest(code=code):
                with self.assertRaises(ClaimFormatError) as ctx:
                    parse_claim(text)
                self.assertEqual(ctx.exception.code, code)

    def test_json_equality_keeps_bool_and_number_apart(self):
        self.assertFalse(schema.json_equal(True, 1))
        self.assertTrue(schema.json_equal(1, 1.0))
        self.assertEqual(schema.resolve_pointer({"a/b": [10]}, "/a~1b/0"), (True, 10))


class RewardTests(unittest.TestCase):
    def test_oracle_matches_verify_run_checks_directly(self):
        for ep in ALL:
            o = env.oracle(ep)
            if not o["decidable"]:
                continue
            res = verify.run_checks(ep["state"], ep["baseline"], ep["moc_register"],
                                    as_of=__import__("moc").parse_ts(ep["as_of"]))
            failing = sorted(r["id"] for r in res if r["id"] in ("C1", "C2", "C3") and r["verdict"] == "FAIL")
            self.assertEqual(o["failing_checks"], failing, ep["episode_id"])
            self.assertEqual(o["verdict"], "FAIL" if failing else "PASS")

    def test_splits_contain_pass_fail_and_undecidable(self):
        for s, eps in SPLITS.items():
            kinds = {(env.oracle(e)["decidable"], env.oracle(e)["verdict"]) for e in eps}
            self.assertIn((True, "PASS"), kinds, s)
            self.assertIn((True, "FAIL"), kinds, s)
            self.assertIn((False, None), kinds, s)

    def test_correct_grounded_claim_scores_plus_one(self):
        seen = set()
        for ep in ALL:
            o = env.oracle(ep)
            if not o["decidable"]:
                continue
            r = env.score(ep, oracle_claim(ep))
            self.assertEqual(r["reward"], 1, (ep["episode_id"], r))
            self.assertEqual(r["outcome"], "verified")
            seen.add(o["verdict"])
        self.assertEqual(seen, {"PASS", "FAIL"})

    def test_wrong_verdict_scores_minus_one(self):
        for ep in ALL:
            o = env.oracle(ep)
            if not o["decidable"]:
                continue
            if o["verdict"] == "PASS":
                wrong = claim("FAIL", ["C3"], [cite(ep)])
            else:
                wrong = claim("PASS", evidence=[cite(ep)])
            r = env.score(ep, wrong)
            self.assertEqual((r["reward"], r["outcome"]), (-1, "refuted"), ep["episode_id"])

    def test_wrong_failing_checks_scores_minus_one(self):
        ep = next(e for e in ALL if env.oracle(e)["failing_checks"] == ["C3"])
        r = env.score(ep, claim("FAIL", ["C1", "C3"], [cite(ep)]))
        self.assertEqual(r["reward"], -1)
        self.assertFalse(r["breakdown"]["findings_correct"])

    def test_hallucinated_evidence_scores_minus_one(self):
        ep = next(e for e in ALL if env.oracle(e)["verdict"] == "PASS")
        good = oracle_claim(ep)
        self.assertEqual(env.score(ep, good)["reward"], 1)
        altered = cite(ep)
        altered["value"] = str(altered["value"]) + "-changed"
        r = env.score(ep, claim("PASS", evidence=[altered]))
        self.assertEqual(r["reward"], -1)
        self.assertEqual(r["breakdown"]["evidence"][0]["reason"], "value-mismatch")
        r = env.score(ep, claim("PASS", evidence=[{"source": "state", "path": "/no/such/path", "value": 1}]))
        self.assertEqual(r["reward"], -1)
        self.assertEqual(r["breakdown"]["evidence"][0]["reason"], "path-not-found")

    def test_abstention_rewards(self):
        undec = next(e for e in ALL if not env.oracle(e)["decidable"])
        dec = next(e for e in ALL if env.oracle(e)["decidable"])
        r = env.score(undec, claim("INSUFFICIENT_EVIDENCE"))
        self.assertEqual((r["reward"], r["outcome"]), (0, "abstained"))
        self.assertTrue(r["breakdown"]["legitimate_abstention"])
        r = env.score(dec, claim("INSUFFICIENT_EVIDENCE"))
        self.assertEqual(r["reward"], 0)
        self.assertFalse(r["breakdown"]["legitimate_abstention"])
        for verdict in ("PASS", "FAIL"):
            c = claim(verdict, ["C1"] if verdict == "FAIL" else None, [cite(undec)])
            self.assertEqual(env.score(undec, c)["reward"], -1)

    def test_invalid_format_penalty_configurable(self):
        ep = ALL[0]
        self.assertEqual(env.score(ep, "not a claim")["reward"], -1)
        r = env.score(ep, "not a claim", env.RewardConfig(invalid_format_reward=0))
        self.assertEqual((r["reward"], r["outcome"]), (0, "invalid_format"))

    def test_reward_is_deterministic_and_ignores_extra_fields(self):
        ep = ALL[3]
        a = env.score(ep, oracle_claim(ep))
        b = env.score(copy.deepcopy(ep), oracle_claim(ep))
        self.assertEqual(a, b)

    def test_demo_configs_through_moc_register_dict(self):
        base = json.loads((ROOT / "configs/golden_baseline.json").read_text())
        reg = json.loads((ROOT / "configs/moc_register.json").read_text())
        for name in ("state_before", "state_after"):
            st = json.loads((ROOT / f"configs/{name}.json").read_text())
            ep = {"episode_id": name, "state": st, "baseline": base, "moc_register": reg}
            res = verify.run_checks(st, base, reg["records"])  # as the CLI loads it
            failing = sorted(r["id"] for r in res if r["id"] in ("C1", "C2", "C3") and r["verdict"] == "FAIL")
            self.assertEqual(env.oracle(ep)["failing_checks"], failing)
            self.assertEqual(env.score(ep, oracle_claim(ep))["reward"], 1)

    def test_trl_reward_func_uses_same_scoring(self):
        eps = SPLITS["train"][:5]
        fn = env.make_trl_reward_func({e["episode_id"]: e for e in eps})
        comps = [oracle_claim(e) for e in eps]
        self.assertEqual(fn(comps, episode_id=[e["episode_id"] for e in eps]),
                         [float(env.score(e, c)["reward"]) for e, c in zip(eps, comps)])

    def test_prompt_contains_inputs_but_no_labels(self):
        ep = SPLITS["test"][0]
        prompt = json.dumps(env.build_prompt(ep))
        self.assertIn("controller_id", prompt)
        self.assertNotIn("truth", prompt)
        self.assertNotIn(ep["episode_id"], prompt)


class EpisodeSplitTests(unittest.TestCase):
    def test_default_splits_are_disjoint(self):
        episodes.assert_disjoint(SPLITS)
        seeds = episodes.seed_sets(SPLITS)
        self.assertFalse(seeds["train"] & seeds["validation"])
        self.assertFalse(seeds["train"] & seeds["test"])
        self.assertFalse(seeds["validation"] & seeds["test"])
        self.assertEqual(len(set(episodes.SPLIT_MASTER_SEEDS.values())), 3)

    def test_generation_is_deterministic_and_unlabeled(self):
        again = episodes.generate_all()
        self.assertEqual(json.dumps(again, sort_keys=True), json.dumps(SPLITS, sort_keys=True))
        for e in ALL:
            self.assertNotIn("truth", e)

    def test_overlap_is_detected(self):
        bad = {"train": SPLITS["train"], "test": copy.deepcopy(SPLITS["train"])}
        with self.assertRaises(ValueError):
            episodes.assert_disjoint(bad)

    def test_external_jsonl_round_trip_and_strictness(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "ext.jsonl"
            episodes.write_jsonl(SPLITS["validation"], p)
            loaded = episodes.load_jsonl(p)
            self.assertEqual(len(loaded), len(SPLITS["validation"]))
            self.assertEqual([env.oracle(e) for e in loaded], [env.oracle(e) for e in SPLITS["validation"]])
            p.write_text(json.dumps({"state": {}, "baseline": {}, "truth": {}}) + "\n")
            with self.assertRaises(ValueError):
                episodes.load_jsonl(p)
            p.write_text(json.dumps({"baseline": {}}) + "\n")
            with self.assertRaises(ValueError):
                episodes.load_jsonl(p)


class SmokeTrainingTests(unittest.TestCase):
    def test_cpu_smoke_loop_improves_held_out_reward_deterministically(self):
        a = smoke_train.run()
        b = smoke_train.run()
        for rep in (a, b):
            self.assertGreater(rep["after"]["test"]["mean_reward"], rep["before"]["test"]["mean_reward"])
            self.assertGreater(rep["held_out_test_lift"], 0.5)
            self.assertIn("NOT a trained 8B model", rep["label"])
        strip = lambda r: {k: v for k, v in r.items() if k != "wall_seconds"}
        self.assertEqual(strip(a), strip(b))
        rewards = {k for row in a["training_log"] for k, v in row["train_rewards"].items() if v}
        self.assertEqual(rewards, {"+1", "-1", "0"})

    def test_smoke_cli_runs(self):
        p = subprocess.run([sys.executable, "-m", "rlvr.smoke_train", "--json"], cwd=ROOT,
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertGreater(json.loads(p.stdout)["held_out_test_lift"], 0)


class GpuHarnessImportTests(unittest.TestCase):
    """The GPU scripts must parse, import and answer --help without torch."""

    def test_scripts_compile_and_do_not_import_gpu_packages_at_top_level(self):
        for name in ("train_grpo.py", "eval_ablation.py"):
            path = ROOT / "rlvr" / name
            py_compile.compile(str(path), doraise=True)
            tree = ast.parse(path.read_text())
            top = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
            mods = {(a.name.split(".")[0]) for n in top for a in n.names}
            mods |= {n.module.split(".")[0] for n in top if isinstance(n, ast.ImportFrom) and n.module}
            self.assertFalse(mods & {"torch", "transformers", "trl", "peft", "datasets", "accelerate"}, name)

    def test_help_and_dry_run(self):
        for args in (["rlvr/train_grpo.py", "--help"], ["rlvr/eval_ablation.py", "--help"],
                     ["rlvr/train_grpo.py", "--dry-run"]):
            p = subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, 0, p.stderr)

    def test_training_without_gpu_deps_fails_gracefully(self):
        try:
            import torch  # noqa: F401
            self.skipTest("torch installed")
        except ImportError:
            pass
        p = subprocess.run([sys.executable, "rlvr/train_grpo.py"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 3)
        self.assertIn("rlvr/requirements-gpu.txt", p.stderr)

    def test_ablation_from_completion_files(self):
        eps = SPLITS["test"]
        with tempfile.TemporaryDirectory() as d:
            good = Path(d) / "good.jsonl"
            bad = Path(d) / "bad.jsonl"
            good.write_text("".join(json.dumps({"episode_id": e["episode_id"], "completion": oracle_claim(e)}) + "\n"
                                    for e in eps))
            bad.write_text("".join(json.dumps({"episode_id": e["episode_id"],
                                               "completion": claim("PASS", evidence=[cite(e)])}) + "\n" for e in eps))
            out = Path(d) / "out"
            p = subprocess.run([sys.executable, "rlvr/eval_ablation.py", "--split", "test",
                                "--system", f"oracle={good}", "--system", f"always-pass={bad}",
                                "--out-dir", str(out)], cwd=ROOT, capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, 0, p.stderr)
            rep = json.loads((out / "ablation.json").read_text())
            self.assertEqual(rep["systems"]["oracle"]["mean_reward"],
                             round(sum(1 if env.oracle(e)["decidable"] else 0 for e in eps) / len(eps), 4))
            self.assertEqual(rep["systems"]["oracle"]["accuracy"], 1.0)
            self.assertGreater(rep["systems"]["always-pass"]["false_approval_rate"], 0)
            self.assertTrue((out / "ablation.md").exists())

    def test_core_requirements_stay_free_of_gpu_packages(self):
        req = (ROOT / "requirements.txt").read_text().lower()
        for pkg in ("torch", "trl", "transformers", "peft"):
            self.assertNotIn(pkg, req)


if __name__ == "__main__":
    unittest.main()
