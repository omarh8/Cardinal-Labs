#!/usr/bin/env python3
"""Generate Cardinal-Bench v1 deterministically.

  python3 benchmark/scripts/generate.py [--seed 20261210] [--per-class 50] [--clean 100]

Writes benchmark/data/cardinal-bench-v1.jsonl.gz, benchmark/data/MANIFEST.json
and three expanded sample cases under benchmark/data/sample/.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))

from cardinal_bench import BENCH_VERSION, SCHEMA_ID  # noqa: E402
from cardinal_bench.generator import (  # noqa: E402
    CASES_PER_CLASS, CLEAN_CASES, MASTER_SEED, SNAPSHOT_HOURS, generate, write_jsonl_gz,
)
from cardinal_bench.validate import validate_case  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=MASTER_SEED)
    ap.add_argument("--per-class", type=int, default=CASES_PER_CLASS)
    ap.add_argument("--clean", type=int, default=CLEAN_CASES)
    ap.add_argument("--out", default=str(HERE / "data"))
    a = ap.parse_args(argv)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    cases = generate(a.seed, a.per_class, a.clean)
    for c in cases:
        validate_case(c)
    path = out / "cardinal-bench-v1.jsonl.gz"
    digest = write_jsonl_gz(cases, path)
    labels = Counter(c["truth"]["label"] for c in cases)
    manifest = {
        "schema": SCHEMA_ID,
        "bench_version": BENCH_VERSION,
        "master_seed": a.seed,
        "cases": len(cases),
        "per_class": dict(Counter(c["class"] for c in cases)),
        "labels": dict(labels),
        "unobservable_violations": sum(1 for c in cases if c["truth"]["label"] == "VIOLATION"
                                       and not c["truth"]["observable_in_exports"]),
        "snapshots_per_case": len(SNAPSHOT_HOURS),
        "snapshot_hours": SNAPSHOT_HOURS,
        "distinct_exports": sum(len(c["exports"]) for c in cases),
        "file": path.name,
        "sha256": digest,
    }
    (out / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
    sample = out / "sample"
    sample.mkdir(exist_ok=True)
    for cid in ("F9-000", "F10-000", "B4-000"):
        c = next(x for x in cases if x["case_id"] == cid)
        (sample / f"{cid}.json").write_text(json.dumps(c, indent=2) + "\n")
    print(json.dumps({k: manifest[k] for k in ("cases", "labels", "sha256")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
