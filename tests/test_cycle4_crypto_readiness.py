"""RSI Cycle 4: Check C4 cryptographic migration readiness, parser signing
provenance, and hybrid Ed25519 + ML-DSA-65 attestation hardening.

Includes the frozen Cycle-4 suite (benchmark/cycle4_gen.py) plus harder
follow-up cases found while auditing the fix.
"""
from __future__ import annotations

import base64
import copy
import json
import unittest
from pathlib import Path

import attestation as A
import crypto_policy as CP
from benchmark.cycle4_gen import build_cycle4_suite, evaluate_cycle4
from benchmark.rsi_eval import run_rsi_eval
from parsers.common import build_canonical_baseline, build_canonical_state
from parsers.l5x import parse_l5x_state
from verify import build_crypto_inventory, check_firmware_signing_readiness as c4

ROOT = Path(__file__).resolve().parent.parent


def _golden() -> dict:
    return json.loads((ROOT / "configs" / "golden_baseline.json").read_text(encoding="utf-8"))


class FrozenCycle4SuiteTests(unittest.TestCase):
    def test_frozen_suite_is_deterministic_and_complete(self):
        a = [c.case_id for c in build_cycle4_suite()]
        b = [c.case_id for c in build_cycle4_suite()]
        self.assertEqual(a, b)
        self.assertEqual(len(a), len(set(a)))
        self.assertGreaterEqual(len(a), 120)

    def test_frozen_suite_all_pass(self):
        rep = evaluate_cycle4()
        self.assertEqual(rep["failures"], [])
        self.assertEqual(rep["passed"], rep["total"])
        self.assertEqual(rep["missed_risks"], 0)
        self.assertEqual(rep["false_warnings"], 0)
        self.assertEqual(rep["unknown_handled"], rep["unknown_cases"])

    def test_rsi_eval_reports_cycle4_separately(self):
        rep = run_rsi_eval()
        self.assertIn("cycle4_crypto_readiness", rep)
        self.assertEqual(rep["cycle4_crypto_readiness"]["accuracy"], 100.0)
        for key in ("murder_board_60", "hard_adversarial_upgraded",
                    "cycle2_st_jsr_analog_upgraded", "cycle3_fbs_udt_aoi_upgraded"):
            self.assertEqual(rep[key]["recall"], 100.0, key)
            self.assertEqual(rep[key]["fpr"], 0.0, key)


class C4AdvisoryAndCompatibilityTests(unittest.TestCase):
    def test_c4_stays_advisory_for_every_tier(self):
        base = _golden()
        for scheme in ("Ed25519", "DSA", "RSA-2048", "ML-DSA-65", "unknown", None, 7):
            r = c4({"plc_live": {"fw_signing": scheme}}, base)
            self.assertEqual(r["verdict"], "ADVISORY", scheme)
            self.assertEqual(r["role"], "annual-advisory")

    def test_golden_fixture_legacy_evidence_prefixes_preserved(self):
        base = _golden()
        state = json.loads((ROOT / "configs" / "state_after.json").read_text(encoding="utf-8"))
        r = c4(state, base)
        self.assertEqual(r["evidence"][:6], [
            "firmware 3.5.19",
            "signing scheme: ECDSA-P256",
            "quantum-vulnerable under NIST IR 8547 / CNSA 2.0 planning: True",
            "update path known to accept a post-quantum signature: False",
            "migration targets (advisory): LMS-SHA256/192, ML-DSA-87",
            "CNSA 2.0 selects SP 800-208 stateful hash-based schemes for software/firmware signing; "
            "NSA recommends LMS with SHA-256/192; ML-DSA is the general-purpose standardized signature",
        ])
        self.assertEqual(r["migration_tier"], "ACCELERATED")
        self.assertEqual(r["warnings"], [])

    def test_unknown_is_never_reported_as_not_vulnerable(self):
        for scheme in ("", None, "unknown", "mystery-sig", "Ed25519-fake", ["Ed25519"]):
            r = c4({"plc_live": {"fw_signing": scheme}}, {})
            self.assertEqual(r["migration_tier"], "UNKNOWN", scheme)
            self.assertIsNone(r["quantum_vulnerable"], scheme)
            self.assertTrue(r["warnings"], scheme)
            self.assertIn("quantum-vulnerable under NIST IR 8547 / CNSA 2.0 planning: unknown",
                          r["evidence"])


class HarderFollowUpClassifierTests(unittest.TestCase):
    CASES = [
        ("ML-DSA-65 or Ed25519", None, "ACCELERATED", True),
        ("ml-dsa-65 OR ecdsa-p384", None, "LONG_TERM", True),
        ("Ed25519/ML-DSA-65", None, "UNKNOWN", None),
        ("Ed25519/ML-DSA-65", "require_both", "POST_QUANTUM", False),
        ("ML-DSA-65/Ed25519", "accept_either", "ACCELERATED", True),
        ("Ed25519 with ML-DSA-65", None, "UNKNOWN", None),
        ("Ed25519 with ML-DSA-65", "AND", "POST_QUANTUM", False),
        ("ecdsa-with-SHA256", None, "ACCELERATED", True),
        ("sha384WithECDSA", None, "ACCELERATED", True),
        ("sha256WithRSAEncryption", None, "LONG_TERM", True),
        ("ECDSA-P256 SHA256", None, "ACCELERATED", True),
        ("Ed25519ph", None, "ACCELERATED", True),
        ("ECDSA", None, "ACCELERATED", True),
        ("RSA-512", None, "LONG_TERM", True),
        ("DH Group 14", None, "LONG_TERM", True),
        ("MODP-2048", None, "LONG_TERM", True),
        ("MODP-1024", None, "URGENT", True),
        ("LMS-SHA256/192", None, "POST_QUANTUM", False),
        ("XMSSMT-SHA2_20/2_256", None, "POST_QUANTUM", False),
        ("SPHINCS+", None, "POST_QUANTUM", False),
        ("Ed25519-fake", None, "UNKNOWN", None),
        ("not ML-DSA-65", None, "UNKNOWN", None),
        ("sha256", None, "UNKNOWN", None),
    ]

    def test_harder_names(self):
        for name, policy, tier, vuln in self.CASES:
            with self.subTest(name=name, policy=policy):
                r = CP.classify_algorithm(name, policy)
                self.assertEqual(r["tier"], tier)
                self.assertIs(r["quantum_vulnerable"], vuln)

    def test_or_hybrid_with_explicit_require_both(self):
        # An explicit require_both policy overrides the textual "or".
        r = CP.classify_algorithm("ML-DSA-65 or Ed25519", "require_both")
        self.assertEqual(r["tier"], "POST_QUANTUM")

    def test_strict_bool_edge_values(self):
        for v in (None, "maybe", 2, -1, "", [], {}, 1.0, "truthy", float("nan")):
            self.assertEqual(CP.parse_strict_bool(v), (None, False), v)
        for v, exp in ((True, True), (False, False), (1, True), (0, False),
                       (" TRUE ", True), ("No", False), ("n", False), ("y", True)):
            self.assertEqual(CP.parse_strict_bool(v), (exp, True), v)

    def test_malformed_update_path_never_true_in_summary(self):
        r = c4({"plc_live": {"fw_signing": "ECDSA-P256", "update_path_accepts_pqc": "false"}}, _golden())
        self.assertIs(r["update_path_accepts_pqc"], False)
        self.assertIn("not known to accept", r["summary"])
        r = c4({"plc_live": {"fw_signing": "ECDSA-P256", "update_path_accepts_pqc": "maybe"}}, _golden())
        self.assertIsNone(r["update_path_accepts_pqc"])
        self.assertNotIn("but update path accepts", r["summary"])

    def test_explicit_live_unknown_does_not_fall_back_to_baseline(self):
        r = c4({"plc_live": {"fw_signing": "unknown"}}, _golden())
        self.assertEqual(r["migration_tier"], "UNKNOWN")
        self.assertEqual(r["signing_provenance"], "observed")

    def test_non_dict_plc_live_falls_back_with_provenance(self):
        r = c4({"plc_live": "corrupt"}, _golden())
        self.assertEqual(r["signing_provenance"], "baseline_fallback")
        self.assertEqual(r["verdict"], "ADVISORY")


class ParserProvenanceTests(unittest.TestCase):
    def test_default_import_records_unknown(self):
        d = parse_l5x_state(ROOT / "parsers" / "examples" / "example_controller_baseline.L5X")
        self.assertEqual(d["plc_live"]["fw_signing"], "unknown")
        self.assertEqual(d["plc_live"]["fw_signing_provenance"], "default_unknown")
        r = c4(d, {})
        self.assertEqual(r["signing_provenance"], "default_unknown")
        self.assertEqual(r["migration_tier"], "UNKNOWN")

    def test_explicit_signing_metadata_is_observed(self):
        kw = dict(controller_id="c", site_id="s", vendor="v", label="l",
                  logic_fingerprint="f", firmware="1", tags={})
        d = build_canonical_state(**kw, fw_signing="ML-DSA-65")
        self.assertEqual(d["plc_live"]["fw_signing"], "ML-DSA-65")
        self.assertEqual(d["plc_live"]["fw_signing_provenance"], "observed")
        b = build_canonical_baseline(controller_id="c", site_id="s", plant="p",
                                     logic_fingerprint="f", firmware="1", tags={},
                                     fw_signing="ECDSA-P384")
        self.assertEqual(b["fw_signing_provenance"], "observed")
        self.assertEqual(b["pqc_target_schemes"], list(CP.DEFAULT_PQC_TARGET_SCHEMES))

    def test_default_targets_consistent(self):
        import verify
        self.assertEqual(list(verify.DEFAULT_PQC_TARGET_SCHEMES), list(CP.DEFAULT_PQC_TARGET_SCHEMES))
        r = c4({}, {})
        line = next(e for e in r["evidence"] if e.startswith("migration targets"))
        self.assertEqual(line.split(":", 1)[1].strip().split(", "), list(CP.DEFAULT_PQC_TARGET_SCHEMES))


class InventoryTests(unittest.TestCase):
    def test_inventory_orders_priority(self):
        rep = build_crypto_inventory([
            {"asset_id": "pq", "fw_signing": "ML-DSA-87"},
            {"asset_id": "lt", "fw_signing": "RSA-3072"},
            {"asset_id": "acc", "fw_signing": "ed25519"},
            {"asset_id": "urg", "fw_signing": "DSA"},
            {"asset_id": "unk"},
        ])
        self.assertTrue(rep["read_only"])
        self.assertEqual(rep["migration_priority"], ["urg", "acc", "unk", "lt"])
        self.assertEqual(rep["tier_counts"]["POST_QUANTUM"], 1)


class AttestationHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        A.ensure_demo_keys()
        b = ROOT / "configs" / "golden_baseline.json"
        s = ROOT / "configs" / "state_after.json"
        cls.e1 = A.make_run_attestation(run_label="c4-a", baseline_path=b, input_paths=[s], findings=[],
                                       site_id="s", controller_id="c", baseline_id="b", baseline_version="1")
        cls.e2 = A.make_run_attestation(run_label="c4-b", baseline_path=b, input_paths=[s], findings=[],
                                       site_id="s", controller_id="c", baseline_id="b", baseline_version="1")

    @staticmethod
    def _i(env, alg):
        return [i for i, s in enumerate(env["signatures"]) if s.get("alg") == alg][0]

    def test_genuine(self):
        self.assertTrue(A.verify_envelope(copy.deepcopy(self.e1))["ok"])

    def test_cross_payload_signature_swap_both_directions(self):
        for alg in ("ed25519", "ML-DSA-65"):
            env = copy.deepcopy(self.e1)
            env["signatures"][self._i(env, alg)]["sig"] = self.e2["signatures"][self._i(self.e2, alg)]["sig"]
            with self.assertRaises(A.AttestationError):
                A.verify_envelope(env)

    def test_signature_components_swapped_between_algorithms(self):
        env = copy.deepcopy(self.e1)
        a, b = self._i(env, "ed25519"), self._i(env, "ML-DSA-65")
        env["signatures"][a]["sig"], env["signatures"][b]["sig"] = (
            env["signatures"][b]["sig"], env["signatures"][a]["sig"])
        with self.assertRaises(A.AttestationError):
            A.verify_envelope(env)

    def test_malformed_inputs_raise_attestation_error_only(self):
        bad = []
        e = copy.deepcopy(self.e1); e["signatures"][0] = None; bad.append(e)
        e = copy.deepcopy(self.e1); e["signatures"][1] = ["ML-DSA-65"]; bad.append(e)
        e = copy.deepcopy(self.e1); e["signatures"][self._i(e, "ML-DSA-65")]["publicKey"] = {"k": 1}; bad.append(e)
        e = copy.deepcopy(self.e1); e["signatures"][self._i(e, "ed25519")]["sig"] = None; bad.append(e)
        e = copy.deepcopy(self.e1); e["signatures"] = {"ed25519": {}}; bad.append(e)
        bad.append("envelope")
        bad.append(None)
        for env in bad:
            with self.assertRaises(A.AttestationError):
                A.verify_envelope(env)

    def test_noncanonical_base64_signature_rejected(self):
        env = copy.deepcopy(self.e1)
        i = self._i(env, "ML-DSA-65")
        sig = env["signatures"][i]["sig"]
        env["signatures"][i]["sig"] = sig[:20] + "\r\n" + sig[20:]
        with self.assertRaises(A.AttestationError):
            A.verify_envelope(env)

    def test_payload_base64_with_whitespace_rejected(self):
        env = copy.deepcopy(self.e1)
        env["payload"] = env["payload"][:8] + " " + env["payload"][8:]
        with self.assertRaises(A.AttestationError):
            A.verify_envelope(env)
        self.assertEqual(base64.b64decode(self.e1["payload"]), base64.b64decode(env["payload"]))


if __name__ == "__main__":
    unittest.main()
