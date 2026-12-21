"""Canonicalization golden vectors & seeded determinism/security fuzz harness.

Verifies:
  1. Golden RFC 8785 (JCS) + DSSE PAE test vectors (spec/canonical_vectors.json).
  2. Key/order invariance across 200 randomized PLC configs, baselines, and MoC registers.
  3. 1-bit tamper soundness across DSSE payload, subject digest, Ed25519, and ML-DSA-65.
  4. Parser XXE, billion-laughs, and malformed input hardening (L5X, PLCopen, SCADA CSV).
  5. Zero-network and read-only execution invariant.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import random
import socket
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import attestation as att
import merkle_log as ml
import moc
import verify
from parsers import (
    ParseError,
    parse_l5x_state,
    parse_plcopen_state,
    parse_scada_csv_state,
)

_BASE_TEMPLATE = json.loads((ROOT / "configs" / "golden_baseline.json").read_text(encoding="utf-8"))
_STATE_TEMPLATE = json.loads((ROOT / "configs" / "state_before.json").read_text(encoding="utf-8"))


def _shuffle_dict(obj, rng: random.Random):
    """Recursively shuffle all dict key orders without altering semantics."""
    if isinstance(obj, dict):
        items = list(obj.items())
        rng.shuffle(items)
        return {k: _shuffle_dict(v, rng) for k, v in items}
    if isinstance(obj, list):
        return [_shuffle_dict(x, rng) for x in obj]
    return obj


def _random_case(rng: random.Random, idx: int) -> tuple[dict, dict, dict]:
    """Generate a deterministic randomized (baseline, state, moc_register) triple."""
    baseline = copy.deepcopy(_BASE_TEMPLATE)
    state = copy.deepcopy(_STATE_TEMPLATE)
    cid = f"PLC-{idx:04d}"
    baseline["baseline_id"] = f"BASE-{idx:04d}"
    state["controller_id"] = cid

    cl_base = round(rng.uniform(0.8, 3.5), 2)
    hi_base = round(rng.uniform(75.0, 95.0), 2)
    baseline["tags"]["CL_DOSING_SP"] = cl_base
    baseline["tags"]["HI_LEVEL_SP"] = hi_base
    state["plc_live"]["tags"]["CL_DOSING_SP"] = cl_base
    state["plc_live"]["tags"]["HI_LEVEL_SP"] = hi_base

    drifted = rng.random() < 0.5
    records = []
    change_log = []
    if drifted:
        live_cl = round(cl_base + rng.choice([0.5, 1.25, -0.3]), 2)
        state["plc_live"]["tags"]["CL_DOSING_SP"] = live_cl
        approved = rng.random() < 0.5
        moc_id = f"MOC-2026-{idx:04d}"
        change_log.append({
            "ts": "2026-12-15T12:00:00Z",
            "source": "10.10.20.5",
            "tag": "CL_DOSING_SP",
            "from": cl_base,
            "to": live_cl,
            "moc": moc_id if approved else None,
        })
        if approved:
            rec = {
                "id": moc_id,
                "kind": "moc",
                "status": "approved",
                "approver": "plant-eng@example.invalid",
                "approved_at": "2026-12-15T10:00:00Z",
                "window": {"start": "2026-12-15T11:00:00Z", "end": "2026-12-15T14:00:00Z"},
                "scope": {
                    "assets": [cid],
                    "objects": [{"type": "tag", "id": "CL_DOSING_SP", "target": {"exact": live_cl}}],
                    "permitted_origins": ["10.10.20.5"],
                },
            }
            rec["digest"] = moc.seal(rec)
            records.append(rec)
    state["change_log"] = change_log
    moc_register = {"register_id": f"REG-{idx:04d}", "records": records}
    return baseline, state, moc_register


class CanonicalVectorTests(unittest.TestCase):
    def test_golden_rfc8785_and_dsse_pae_vectors(self):
        vec_path = ROOT / "spec" / "canonical_vectors.json"
        doc = json.loads(vec_path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(doc["jcs_vectors"]), 5)
        self.assertGreaterEqual(len(doc["dsse_pae_vectors"]), 3)

        for v in doc["jcs_vectors"]:
            actual = att.jcs_dumps(v["input"])
            self.assertEqual(actual.decode("utf-8"), v["expected_jcs_utf8"], v["id"])
            self.assertEqual(actual.hex(), v["expected_jcs_hex"], v["id"])
            self.assertEqual(hashlib.sha256(actual).hexdigest(), v["expected_sha256"], v["id"])

        for v in doc["dsse_pae_vectors"]:
            body = v["body_utf8"].encode("utf-8")
            self.assertEqual(len(body), v["body_byte_len"], v["id"])
            pae = att.dsse_pae(v["payload_type"], body)
            self.assertEqual(pae.decode("utf-8"), v["expected_pae_utf8"], v["id"])
            self.assertEqual(hashlib.sha256(pae).hexdigest(), v["expected_pae_sha256"], v["id"])


class DeterminismFuzzTests(unittest.TestCase):
    def test_key_order_invariance_200_cases(self):
        rng = random.Random(20261221)
        for i in range(200):
            baseline, state, reg = _random_case(rng, i)
            b_shuf = _shuffle_dict(baseline, rng)
            s_shuf = _shuffle_dict(state, rng)
            r_shuf = _shuffle_dict(reg, rng)

            j1, j2 = att.jcs_dumps(state), att.jcs_dumps(s_shuf)
            self.assertEqual(j1, j2)
            self.assertEqual(att.sha256_bytes(j1), att.sha256_bytes(j2))
            self.assertEqual(
                att.dsse_pae(att.PAYLOAD_TYPE, j1),
                att.dsse_pae(att.PAYLOAD_TYPE, j2),
            )

            f1 = verify.run_checks(state, baseline, reg)
            f2 = verify.run_checks(s_shuf, b_shuf, r_shuf)
            self.assertEqual([x["verdict"] for x in f1], [x["verdict"] for x in f2])
            self.assertEqual([x["id"] for x in f1], [x["id"] for x in f2])

    def test_one_bit_tamper_soundness_ed25519_and_mldsa65(self):
        att.ensure_demo_keys()
        baseline_path = ROOT / "configs" / "golden_baseline.json"
        state_path = ROOT / "configs" / "state_before.json"
        findings = verify.run_checks(
            verify.load_json(state_path), verify.load_json(baseline_path)
        )
        baseline_obj = verify.load_json(baseline_path)
        state_obj = verify.load_json(state_path)
        env = att.make_run_attestation(
            run_label="fuzz-tamper-check",
            baseline_path=baseline_path,
            input_paths=[state_path],
            findings=findings,
            site_id=state_obj["site_id"],
            controller_id=state_obj["controller_id"],
            baseline_id=baseline_obj["baseline_id"],
            baseline_version=str(baseline_obj.get("baseline_version", "1.0")),
        )
        att.verify_envelope(env)

        # 1) Flip 1 bit in DSSE payload bytes (covers statement & subject digests)
        raw_payload = bytearray(base64.b64decode(env["payload"]))
        for pos in (0, len(raw_payload) // 2, len(raw_payload) - 1):
            mut = bytearray(raw_payload)
            mut[pos] ^= 0x01
            tampered = copy.deepcopy(env)
            tampered["payload"] = base64.b64encode(bytes(mut)).decode("ascii")
            with self.assertRaises(att.AttestationError):
                att.verify_envelope(tampered)

        # 2) Flip 1 bit in Ed25519 signature (64 B) and ML-DSA-65 signature (3,309 B)
        for sig_idx, sig_entry in enumerate(env["signatures"]):
            raw_sig = bytearray(base64.b64decode(sig_entry["sig"]))
            for pos in (0, len(raw_sig) // 2, len(raw_sig) - 1):
                mut = bytearray(raw_sig)
                mut[pos] ^= 0x80
                tampered = copy.deepcopy(env)
                tampered["signatures"][sig_idx]["sig"] = base64.b64encode(bytes(mut)).decode("ascii")
                with self.assertRaises(att.AttestationError):
                    att.verify_envelope(tampered)

        # 3) Mutate payloadType (authenticated by DSSE PAE)
        tampered = copy.deepcopy(env)
        tampered["payloadType"] = "application/json"
        with self.assertRaises(att.AttestationError):
            att.verify_envelope(tampered)

    def test_parser_xxe_billion_laughs_and_malformed_fuzz(self):
        xxe_payloads = [
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><RSLogix5000Content><Controller Name="&xxe;"/></RSLogix5000Content>',
            '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]><project>&lol2;</project>',
            "<RSLogix5000Content><Controller Name=\"unclosed\">",
            "\x00\xff\xfe<not-xml>",
            "",
        ]
        for payload in xxe_payloads:
            for fn in (parse_l5x_state, parse_plcopen_state):
                try:
                    out = fn(payload)
                    self.assertNotIn("root:x:0:0", json.dumps(out))
                except (ParseError, ValueError):
                    pass

        malformed_csvs = [
            "",
            "only_header_no_rows\n",
            "ts,tag1,tag2\n2026-12-21T00:00:00Z,NaN,inf\n",
            "\x00,\x01,\x02\n",
        ]
        for csv_text in malformed_csvs:
            try:
                parse_scada_csv_state(csv_text)
            except (ParseError, ValueError):
                pass

    def test_zero_network_and_readonly_execution_guard(self):
        def _forbid(*args, **kwargs):
            raise RuntimeError("outbound network forbidden during offline verification")

        baseline_path = ROOT / "configs" / "golden_baseline.json"
        state_path = ROOT / "configs" / "state_before.json"
        moc_path = ROOT / "configs" / "moc_register.json"
        before_hashes = {
            p: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in (baseline_path, state_path, moc_path)
        }

        with (
            mock.patch.object(socket, "socket", side_effect=_forbid),
            mock.patch.object(socket, "create_connection", side_effect=_forbid),
        ):
            baseline = verify.load_json(baseline_path)
            state = verify.load_json(state_path)
            reg = verify.load_json(moc_path)
            findings = verify.run_checks(state, baseline, reg)
            self.assertEqual(len(findings), 4)
            tree = ml.MerkleTree.from_leaves([att.jcs_dumps(f) for f in findings])
            proof = tree.inclusion_proof(0)
            self.assertTrue(ml.verify_inclusion(att.jcs_dumps(findings[0]), 0, 4, proof, tree.root))

        for p, digest in before_hashes.items():
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest)


if __name__ == "__main__":
    unittest.main()
