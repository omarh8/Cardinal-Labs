#!/usr/bin/env python3
"""Measure hybrid signing cost with the verifier's own libraries.

Signs and verifies the PAE of test vector TV-1 (spec/test-vectors) N times
with the test-only keys, using hedged (randomized) ML-DSA-65 signing as the
verifier does, and reports median and interquartile range. Machine-dependent;
results/signing-v1.json records the platform.

  python3 benchmark/scripts/measure_signing.py [--n 100]
"""
from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
REPO = HERE.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "spec" / "test-vectors"))

import attestation as A  # noqa: E402
from dilithium_py.ml_dsa import ML_DSA_65  # noqa: E402
import generate_vectors as G  # noqa: E402


def q(xs, p):
    xs = sorted(xs)
    k = (len(xs) - 1) * p
    lo = int(k)
    hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def summary(xs):
    ms = [x * 1000 for x in xs]
    return {"n": len(ms), "median_ms": round(statistics.median(ms), 3),
            "p25_ms": round(q(ms, 0.25), 3), "p75_ms": round(q(ms, 0.75), 3),
            "min_ms": round(min(ms), 3), "max_ms": round(max(ms), 3)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=100)
    a = ap.parse_args(argv)
    ed, ml_pk, ml_sk = G.keys()
    body = A.jcs_dumps(G.statement())
    pae = A.dsse_pae(A.PAYLOAD_TYPE, body)
    es, ev, ms, mv = [], [], [], []
    for _ in range(a.n):
        t0 = time.perf_counter(); s = ed.sign(pae); t1 = time.perf_counter()
        ed.public_key().verify(s, pae); t2 = time.perf_counter()
        es.append(t1 - t0); ev.append(t2 - t1)
        t0 = time.perf_counter(); sig = ML_DSA_65.sign(ml_sk, pae); t1 = time.perf_counter()
        ok = ML_DSA_65.verify(ml_pk, pae, sig); t2 = time.perf_counter()
        assert ok
        ms.append(t1 - t0); mv.append(t2 - t1)
    doc = {"python": platform.python_version(), "machine": platform.machine(),
           "cpu_count": __import__("os").cpu_count(), "pae_bytes": len(pae),
           "libraries": {"cryptography": __import__("cryptography").__version__, "dilithium-py": "1.5.1"},
           "ed25519": {"sign": summary(es), "verify": summary(ev), "sig_bytes": 64},
           "ml_dsa_65": {"sign": summary(ms), "verify": summary(mv), "sig_bytes": len(sig),
                         "pk_bytes": len(ml_pk), "sk_bytes": len(ml_sk)}}
    out = HERE / "results" / "signing-v1.json"
    out.write_text(json.dumps(doc, indent=2) + "\n")
    print(json.dumps(doc, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
