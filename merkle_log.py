"""Content-addressed RFC 6962 Merkle Attestation Log for Cardinal Verifier.

Provides O(log N) offline inclusion proofs and append-only consistency proofs
over canonical DSSE attestation envelopes (or arbitrary byte records) for
plant-wide fleet runs.

Domain separation (RFC 6962 §2.1):
  - Empty tree:    MTH({})         = SHA-256(b"")
  - Leaf node:     MTH({d(0)})     = SHA-256(0x00 || d(0))
  - Internal node: MTH(D[0:n])     = SHA-256(0x01 || MTH(D[0:k]) || MTH(D[k:n]))
    where k is the largest power of 2 strictly less than n.

The 0x00 / 0x01 domain prefix makes the tree structurally immune to
second-preimage attacks (a 65-byte leaf starting with 0x01 hashes as
SHA-256(0x00 || 0x01 || a || b), never colliding with an internal node
SHA-256(0x01 || a || b)).

Standard-library only (hashlib, json, argparse, pathlib, time).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path
from typing import Any, Sequence

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
EMPTY_TREE_HASH = hashlib.sha256(b"").digest()


def hash_leaf(data: bytes) -> bytes:
    """RFC 6962 §2.1 leaf hash: SHA-256(0x00 || leaf_bytes)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"leaf data must be bytes, got {type(data).__name__}")
    return hashlib.sha256(LEAF_PREFIX + bytes(data)).digest()


def hash_children(left: bytes, right: bytes) -> bytes:
    """RFC 6962 §2.1 internal node hash: SHA-256(0x01 || left || right)."""
    if len(left) != 32 or len(right) != 32:
        raise ValueError("internal node children must be 32-byte SHA-256 digests")
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    """Largest power of 2 strictly less than n (requires n > 1)."""
    return 1 << ((n - 1).bit_length() - 1)


def _to_digest(value: bytes | str) -> bytes:
    if isinstance(value, str):
        raw = bytes.fromhex(value)
    elif isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
    else:
        raise TypeError(f"digest must be bytes or hex str, got {type(value).__name__}")
    if len(raw) != 32:
        raise ValueError(f"expected 32-byte SHA-256 digest, got {len(raw)} bytes")
    return raw


def canonicalize_envelope(envelope: dict[str, Any]) -> bytes:
    """Canonicalize a DSSE attestation envelope for Merkle leaf hashing.

    Uses RFC 8785 JCS via rfc8785 when installed (matching attestation.py),
    falling back to deterministic compact UTF-8 JSON otherwise.
    """
    try:
        import rfc8785  # type: ignore
        return rfc8785.dumps(envelope)
    except ImportError:
        return json.dumps(
            envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")


class MerkleTree:
    """Immutable RFC 6962 Merkle Tree with O(N) build and O(log N) proofs.

    Internally stores complete power-of-two aligned subtree levels:
      levels[h][i] = MTH(D[i * 2^h : (i + 1) * 2^h])
    so any complete power-of-two subtree lookup is O(1) and any right-edge
    subtree MTH(D[lo:hi]) takes at most O(log(hi - lo)) hashes.
    """

    __slots__ = ("_size", "_levels", "_root")

    def __init__(self, levels: list[list[bytes]], size: int) -> None:
        self._levels = levels
        self._size = size
        self._root = EMPTY_TREE_HASH if size == 0 else self._subtree_hash(0, size)

    @classmethod
    def from_leaves(cls, leaves: Sequence[bytes]) -> "MerkleTree":
        """Build an RFC 6962 Merkle tree from raw leaf byte records."""
        n = len(leaves)
        if n == 0:
            return cls([], 0)
        level0 = [hash_leaf(leaf) for leaf in leaves]
        levels: list[list[bytes]] = [level0]
        cur = level0
        while len(cur) > 1:
            pairs = len(cur) >> 1
            nxt = [hash_children(cur[2 * i], cur[2 * i + 1]) for i in range(pairs)]
            levels.append(nxt)
            cur = nxt
        return cls(levels, n)

    @classmethod
    def from_envelopes(cls, envelopes: Sequence[dict[str, Any]]) -> "MerkleTree":
        """Build a Merkle tree over canonicalized DSSE attestation envelopes."""
        return cls.from_leaves([canonicalize_envelope(env) for env in envelopes])

    @property
    def size(self) -> int:
        return self._size

    @property
    def root(self) -> bytes:
        return self._root

    @property
    def root_hex(self) -> str:
        return self._root.hex()

    def leaf_hash(self, index: int) -> bytes:
        if index < 0 or index >= self._size:
            raise IndexError(f"leaf index {index} out of range [0, {self._size})")
        return self._levels[0][index]

    def _subtree_hash(self, lo: int, hi: int) -> bytes:
        """Compute MTH(D[lo:hi]) in O(log(hi - lo)) using cached power-of-two levels."""
        span = hi - lo
        if span <= 0:
            return EMPTY_TREE_HASH
        if span & (span - 1) == 0:
            h = span.bit_length() - 1
            return self._levels[h][lo >> h]
        k = _largest_power_of_two_less_than(span)
        h = k.bit_length() - 1
        left = self._levels[h][lo >> h]
        right = self._subtree_hash(lo + k, hi)
        return hash_children(left, right)

    def inclusion_proof(self, index: int) -> list[bytes]:
        """Return RFC 6962 §2.1.1 Merkle audit path for leaf at index.

        Proof length is at most ceil(log2(size)) 32-byte digests.
        """
        if index < 0 or index >= self._size:
            raise IndexError(f"leaf index {index} out of range [0, {self._size})")
        path: list[bytes] = []
        self._audit_path(index, 0, self._size, path)
        return path

    def _audit_path(self, m: int, lo: int, hi: int, out: list[bytes]) -> None:
        span = hi - lo
        if span <= 1:
            return
        k = _largest_power_of_two_less_than(span)
        if m < k:
            self._audit_path(m, lo, lo + k, out)
            out.append(self._subtree_hash(lo + k, hi))
        else:
            self._audit_path(m - k, lo + k, hi, out)
            out.append(self._subtree_hash(lo, lo + k))

    def consistency_proof(self, old_size: int) -> list[bytes]:
        """Return RFC 6962 §2.1.2 append-only consistency proof from old_size to self.size."""
        if old_size < 0 or old_size > self._size:
            raise ValueError(
                f"old_size ({old_size}) must satisfy 0 <= old_size <= tree.size ({self._size})"
            )
        if old_size == 0 or old_size == self._size:
            return []
        proof: list[bytes] = []
        self._subproof(old_size, 0, self._size, True, proof)
        return proof

    def _subproof(
        self, m: int, lo: int, hi: int, start_from_old_root: bool, out: list[bytes]
    ) -> None:
        span = hi - lo
        if m == span:
            if not start_from_old_root:
                out.append(self._subtree_hash(lo, hi))
            return
        k = _largest_power_of_two_less_than(span)
        if m <= k:
            self._subproof(m, lo, lo + k, start_from_old_root, out)
            out.append(self._subtree_hash(lo + k, hi))
        else:
            self._subproof(m - k, lo + k, hi, False, out)
            out.append(self._subtree_hash(lo, lo + k))


def verify_inclusion(
    leaf: bytes,
    index: int,
    tree_size: int,
    proof: Sequence[bytes | str],
    root: bytes | str,
) -> bool:
    """Verify an RFC 6962 §2.1.1 / RFC 9162 §2.1.3.2 Merkle inclusion proof."""
    if tree_size <= 0 or index < 0 or index >= tree_size:
        return False
    try:
        expected_root = _to_digest(root)
        nodes = [_to_digest(p) for p in proof]
    except (TypeError, ValueError):
        return False

    fn = index
    sn = tree_size - 1
    r = hash_leaf(leaf)

    for p in nodes:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = hash_children(p, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = hash_children(r, p)
        fn >>= 1
        sn >>= 1

    return sn == 0 and r == expected_root


def verify_consistency(
    old_size: int,
    new_size: int,
    old_root: bytes | str,
    new_root: bytes | str,
    proof: Sequence[bytes | str],
) -> bool:
    """Verify an RFC 6962 §2.1.2 / RFC 9162 §2.1.4.2 append-only consistency proof."""
    if old_size < 0 or new_size < 0 or old_size > new_size:
        return False
    try:
        first_hash = _to_digest(old_root)
        second_hash = _to_digest(new_root)
        nodes = [_to_digest(p) for p in proof]
    except (TypeError, ValueError):
        return False

    if old_size == 0:
        return first_hash == EMPTY_TREE_HASH and len(nodes) == 0
    if old_size == new_size:
        return first_hash == second_hash and len(nodes) == 0
    if not nodes:
        return False

    if (old_size & (old_size - 1)) == 0:
        nodes = [first_hash, *nodes]

    fn = old_size - 1
    sn = new_size - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    fr = nodes[0]
    sr = nodes[0]

    for c in nodes[1:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = hash_children(c, fr)
            sr = hash_children(c, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = hash_children(sr, c)
        fn >>= 1
        sn >>= 1

    return sn == 0 and fr == first_hash and sr == second_hash


def _load_leaf_files(paths: Sequence[Path]) -> tuple[list[bytes], list[str]]:
    leaves: list[bytes] = []
    names: list[str] = []
    for p in paths:
        raw = p.read_bytes()
        if p.suffix == ".json":
            try:
                obj = json.loads(raw.decode("utf-8"))
                if isinstance(obj, dict) and "payload" in obj and "payloadType" in obj:
                    raw = canonicalize_envelope(obj)
            except Exception:
                pass
        leaves.append(raw)
        names.append(str(p))
    return leaves, names


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="merkle_log.py",
        description="RFC 6962 content-addressed Merkle attestation log for Cardinal Verifier.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build", help="Build Merkle root over attestation/leaf files")
    p_build.add_argument("files", nargs="+", type=Path, help="Ordered leaf/envelope files")

    p_prove = sub.add_parser("prove", help="Emit JSON inclusion proof for a leaf index")
    p_prove.add_argument("--index", type=int, required=True, help="0-based leaf index")
    p_prove.add_argument("files", nargs="+", type=Path, help="Ordered leaf/envelope files")

    p_vi = sub.add_parser("verify-inclusion", help="Verify a JSON inclusion proof offline")
    p_vi.add_argument("--leaf", type=Path, required=True, help="Leaf/envelope file")
    p_vi.add_argument("--proof", type=Path, required=True, help="JSON proof file from prove")

    p_vc = sub.add_parser("verify-consistency", help="Verify a JSON consistency proof offline")
    p_vc.add_argument("--proof", type=Path, required=True, help="JSON consistency proof file")

    p_bench = sub.add_parser("bench", help="Benchmark Merkle build and proof latency")
    p_bench.add_argument(
        "--sizes",
        default="1000,10000,50000",
        help="Comma-separated leaf counts (default: 1000,10000,50000)",
    )

    args = parser.parse_args(argv)

    if args.cmd == "build":
        leaves, names = _load_leaf_files(args.files)
        tree = MerkleTree.from_leaves(leaves)
        out = {
            "spec": "RFC-6962-SHA256",
            "tree_size": tree.size,
            "root": tree.root_hex,
            "leaves": [
                {"index": i, "path": names[i], "leaf_hash": tree.leaf_hash(i).hex()}
                for i in range(tree.size)
            ],
        }
        print(json.dumps(out, indent=2))
        return 0

    if args.cmd == "prove":
        leaves, names = _load_leaf_files(args.files)
        tree = MerkleTree.from_leaves(leaves)
        proof = tree.inclusion_proof(args.index)
        out = {
            "spec": "RFC-6962-SHA256",
            "index": args.index,
            "path": names[args.index],
            "tree_size": tree.size,
            "root": tree.root_hex,
            "leaf_hash": tree.leaf_hash(args.index).hex(),
            "proof": [h.hex() for h in proof],
            "proof_bytes": len(proof) * 32,
        }
        print(json.dumps(out, indent=2))
        return 0

    if args.cmd == "verify-inclusion":
        leaves, _ = _load_leaf_files([args.leaf])
        doc = json.loads(args.proof.read_text(encoding="utf-8"))
        ok = verify_inclusion(
            leaves[0],
            int(doc["index"]),
            int(doc["tree_size"]),
            doc["proof"],
            doc["root"],
        )
        print(json.dumps({"verified": ok, "root": doc["root"], "index": doc["index"]}))
        return 0 if ok else 1

    if args.cmd == "verify-consistency":
        doc = json.loads(args.proof.read_text(encoding="utf-8"))
        ok = verify_consistency(
            int(doc["old_size"]),
            int(doc["new_size"]),
            doc["old_root"],
            doc["new_root"],
            doc["proof"],
        )
        print(
            json.dumps(
                {
                    "verified": ok,
                    "old_size": doc["old_size"],
                    "new_size": doc["new_size"],
                }
            )
        )
        return 0 if ok else 1

    if args.cmd == "bench":
        sizes = [int(s.strip()) for s in args.sizes.split(",") if s.strip()]
        rows = []
        for n in sizes:
            leaves = [f"cardinal-attestation-leaf-{i:08d}".encode("ascii") for i in range(n)]
            t0 = time.perf_counter()
            tree = MerkleTree.from_leaves(leaves)
            build_ms = (time.perf_counter() - t0) * 1000.0
            idx = n // 2
            proof = tree.inclusion_proof(idx)
            iters = 1000
            t1 = time.perf_counter()
            for _ in range(iters):
                assert verify_inclusion(leaves[idx], idx, n, proof, tree.root)
            inc_us = ((time.perf_counter() - t1) / iters) * 1e6
            old_n = max(1, n // 2)
            old_tree = MerkleTree.from_leaves(leaves[:old_n])
            cproof = tree.consistency_proof(old_n)
            t2 = time.perf_counter()
            for _ in range(iters):
                assert verify_consistency(old_n, n, old_tree.root, tree.root, cproof)
            con_us = ((time.perf_counter() - t2) / iters) * 1e6
            rows.append(
                {
                    "leaves": n,
                    "build_ms": round(build_ms, 3),
                    "inclusion_proof_hashes": len(proof),
                    "inclusion_proof_bytes": len(proof) * 32,
                    "inclusion_verify_us": round(inc_us, 2),
                    "consistency_proof_hashes": len(cproof),
                    "consistency_proof_bytes": len(cproof) * 32,
                    "consistency_verify_us": round(con_us, 2),
                }
            )
        print(json.dumps(rows, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
