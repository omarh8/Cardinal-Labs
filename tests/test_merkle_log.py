"""Unit & exhaustive property tests for merkle_log.py (RFC 6962)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import merkle_log as ml


def _reference_mth(leaves: list[bytes]) -> bytes:
    """Direct recursive RFC 6962 §2.1 reference implementation for cross-checking."""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1 << ((n - 1).bit_length() - 1)
    return hashlib.sha256(
        b"\x01" + _reference_mth(leaves[:k]) + _reference_mth(leaves[k:])
    ).digest()


class MerkleLogTests(unittest.TestCase):
    def test_empty_and_single_leaf_roots(self):
        empty = ml.MerkleTree.from_leaves([])
        self.assertEqual(empty.size, 0)
        self.assertEqual(empty.root, hashlib.sha256(b"").digest())

        single = ml.MerkleTree.from_leaves([b"plc-01"])
        self.assertEqual(single.size, 1)
        self.assertEqual(single.root, hashlib.sha256(b"\x00plc-01").digest())
        self.assertEqual(single.inclusion_proof(0), [])
        self.assertTrue(ml.verify_inclusion(b"plc-01", 0, 1, [], single.root))

    def test_root_matches_recursive_reference_for_n_0_to_65(self):
        leaves = [f"leaf-{i}".encode("ascii") for i in range(65)]
        for n in range(0, 66):
            tree = ml.MerkleTree.from_leaves(leaves[:n])
            self.assertEqual(tree.root, _reference_mth(leaves[:n]), f"root mismatch at N={n}")

    def test_inclusion_proofs_exhaustive_n_1_to_65(self):
        leaves = [f"attestation-{i:03d}".encode("ascii") for i in range(65)]
        for n in range(1, 66):
            tree = ml.MerkleTree.from_leaves(leaves[:n])
            max_len = (n - 1).bit_length() if n > 1 else 0
            for idx in range(n):
                proof = tree.inclusion_proof(idx)
                self.assertLessEqual(len(proof), max_len)
                self.assertTrue(
                    ml.verify_inclusion(leaves[idx], idx, n, proof, tree.root),
                    f"inclusion failed for N={n}, idx={idx}",
                )
                self.assertTrue(
                    ml.verify_inclusion(
                        leaves[idx], idx, n, [p.hex() for p in proof], tree.root_hex
                    )
                )

    def test_consistency_proofs_exhaustive_all_pairs_up_to_32(self):
        leaves = [f"fleet-record-{i:03d}".encode("ascii") for i in range(32)]
        trees = [ml.MerkleTree.from_leaves(leaves[:n]) for n in range(33)]
        for new_n in range(1, 33):
            for old_n in range(0, new_n + 1):
                proof = trees[new_n].consistency_proof(old_n)
                self.assertTrue(
                    ml.verify_consistency(
                        old_n, new_n, trees[old_n].root, trees[new_n].root, proof
                    ),
                    f"consistency failed for old={old_n}, new={new_n}",
                )

    def test_second_preimage_domain_separation(self):
        a = ml.hash_leaf(b"left-plc")
        b = ml.hash_leaf(b"right-plc")
        internal = ml.hash_children(a, b)
        forged_leaf_1 = ml.hash_leaf(b"\x01" + a + b)
        forged_leaf_2 = ml.hash_leaf(a + b)
        self.assertNotEqual(internal, forged_leaf_1)
        self.assertNotEqual(internal, forged_leaf_2)

        real_tree = ml.MerkleTree.from_leaves([b"left-plc", b"right-plc"])
        forged_tree = ml.MerkleTree.from_leaves([a + b])
        self.assertEqual(real_tree.root, internal)
        self.assertNotEqual(real_tree.root, forged_tree.root)

    def test_single_bit_flip_rejection_in_leaf_proof_and_root(self):
        leaves = [f"env-{i}".encode("ascii") for i in range(19)]
        tree = ml.MerkleTree.from_leaves(leaves)
        idx = 11
        proof = tree.inclusion_proof(idx)
        self.assertTrue(ml.verify_inclusion(leaves[idx], idx, len(leaves), proof, tree.root))

        bad_leaf = bytearray(leaves[idx])
        bad_leaf[0] ^= 0x01
        self.assertFalse(ml.verify_inclusion(bytes(bad_leaf), idx, len(leaves), proof, tree.root))

        for i in range(len(proof)):
            bad_proof = list(proof)
            mut = bytearray(bad_proof[i])
            mut[-1] ^= 0x80
            bad_proof[i] = bytes(mut)
            self.assertFalse(
                ml.verify_inclusion(leaves[idx], idx, len(leaves), bad_proof, tree.root)
            )

        bad_root = bytearray(tree.root)
        bad_root[15] ^= 0x04
        self.assertFalse(
            ml.verify_inclusion(leaves[idx], idx, len(leaves), proof, bytes(bad_root))
        )

        old_tree = ml.MerkleTree.from_leaves(leaves[:10])
        cproof = tree.consistency_proof(10)
        self.assertTrue(ml.verify_consistency(10, 19, old_tree.root, tree.root, cproof))
        bad_old = bytearray(old_tree.root)
        bad_old[0] ^= 0x01
        self.assertFalse(ml.verify_consistency(10, 19, bytes(bad_old), tree.root, cproof))
        bad_cproof = list(cproof)
        mut = bytearray(bad_cproof[0])
        mut[0] ^= 0x01
        bad_cproof[0] = bytes(mut)
        self.assertFalse(ml.verify_consistency(10, 19, old_tree.root, tree.root, bad_cproof))

    def test_fleet_envelopes_and_cli_roundtrip(self):
        att_dir = ROOT / "reports" / "attestations"
        files = sorted(att_dir.glob("*.intoto.json"))
        if len(files) < 2:
            # Attestations are generated by the demo and not committed, so a
            # fresh checkout (e.g. CI) has none. Produce them the same way
            # ./run_demo.sh does before exercising the CLI roundtrip.
            for args in ([], ["--fleet"]):
                subprocess.run(
                    [sys.executable, str(ROOT / "verify.py"), *args],
                    capture_output=True,
                    text=True,
                    check=True,
                )
            files = sorted(att_dir.glob("*.intoto.json"))
        self.assertGreaterEqual(len(files), 2)
        envelopes = [json.loads(f.read_text(encoding="utf-8")) for f in files]
        tree = ml.MerkleTree.from_envelopes(envelopes)
        self.assertEqual(tree.size, len(files))

        with tempfile.TemporaryDirectory() as td:
            proof_path = Path(td) / "proof.json"
            proc_prove = subprocess.run(
                [sys.executable, str(ROOT / "merkle_log.py"), "prove", "--index", "1", *[str(f) for f in files]],
                capture_output=True,
                text=True,
                check=True,
            )
            proof_doc = json.loads(proc_prove.stdout)
            self.assertEqual(proof_doc["root"], tree.root_hex)
            proof_path.write_text(proc_prove.stdout, encoding="utf-8")

            proc_verify = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "merkle_log.py"),
                    "verify-inclusion",
                    "--leaf",
                    str(files[1]),
                    "--proof",
                    str(proof_path),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertTrue(json.loads(proc_verify.stdout)["verified"])


if __name__ == "__main__":
    unittest.main()
