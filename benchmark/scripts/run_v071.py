#!/usr/bin/env python3
"""Score the fixed verifier (v0.7.1-defense) on Cardinal-Bench v1 and write results.

  python3 benchmark/scripts/run_v071.py

Writes benchmark/results/results-v1-verifier-0.7.1.json and .md (deterministic).
The v0.7.0 files (results-v1.*) are not touched. Also reports:
  * the same metrics for the v0.7.0 verifier, copied from results-v1.json, for a
    side-by-side table;
  * entry-level agreement between the shipped C3 and the Appendix L reference
    predicate (reference_c7.py), to show where the two differ;
  * a clock-tolerance sweep for the shipped C3.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))

from cardinal_bench import BENCH_VERSION  # noqa: E402
from cardinal_bench.detectors import (DETECTOR_NOTES_V071, DETECTORS_V071, state_at, eval_time)  # noqa: E402
from cardinal_bench.generator import read_jsonl_gz  # noqa: E402
from cardinal_bench.metrics import CADENCES, score, wilson  # noqa: E402
from cardinal_bench.reference_c7 import check_c3_c7  # noqa: E402
import verify  # noqa: E402
VERIFIER_VERSION = "0.7.1-defense"  # historical benchmark labels

TOLERANCE_SWEEP = (0, 60, 120, 300, 450, 600, 900, 1800)


def fmt(x):
    return "n/a" if x is None else f"{x * 100:.1f}%"


def ci(c):
    return "" if not c else f" [{c[0] * 100:.1f}, {c[1] * 100:.1f}]"


def frac(d):
    return "n/a" if d is None else f"{d['k']}/{d['n']} = {fmt(d['rate'])}{ci(d['ci95'])}"


def sweep(cases):
    out = {}
    for tol in TOLERANCE_SWEEP:
        k_fr = n_fr = k_rej = n_rej = 0
        flagged_clean = 0
        for c in cases:
            k = len(c["snapshots"]) - 1
            st = state_at(c, k)
            r = verify.check_logic_and_setpoint_integrity(st, c["baseline"], c["moc_register"],
                                                          tolerance_s=tol, as_of=eval_time(c, k))
            for te, e in zip(c["truth"]["log_entries"], r["weekly_report"]["entries"]):
                if not te["authorized"] and te["reason"] != "no-reference":
                    n_fr += 1; k_fr += int(e["approved"])
                if te["authorized"] and te["reason"] != "temporary-expired-not-reverted":
                    n_rej += 1; k_rej += int(not e["approved"])
        out[str(tol)] = {"false_reconciliation": {"k": k_fr, "n": n_fr, "rate": round(k_fr / n_fr, 4)},
                         "false_rejection": {"k": k_rej, "n": n_rej, "rate": round(k_rej / n_rej, 4)}}
    return out


def agreement(cases, tol):
    """Entry-level agreement with the Appendix L predicate at the final snapshot."""
    n = same = 0
    diffs = []
    for c in cases:
        k = len(c["snapshots"]) - 1
        st = state_at(c, k)
        ref = check_c3_c7(st, c["baseline"], c["moc_register"], eval_time(c, k), tolerance_s=tol)
        mine = verify.check_logic_and_setpoint_integrity(st, c["baseline"], c["moc_register"],
                                                         tolerance_s=tol, as_of=eval_time(c, k))
        for a, b in zip(ref["entries"], mine["weekly_report"]["entries"]):
            n += 1
            if a["approved"] == b["approved"]:
                same += 1
            else:
                diffs.append({"case": c["case_id"], "tag": a["tag"], "reference": a["approved"],
                              "shipped": b["approved"], "shipped_reasons": b["reasons"],
                              "reference_reasons": a["failed"]})
    return {"entries": n, "same_decision": same, "differ": len(diffs), "differences": diffs}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(HERE / "data" / "cardinal-bench-v1.jsonl.gz"))
    ap.add_argument("--out", default=str(HERE / "results"))
    a = ap.parse_args(argv)
    manifest = json.loads((Path(a.data).parent / "MANIFEST.json").read_text())
    cases = read_jsonl_gz(a.data)
    old = json.loads((HERE / "results" / "results-v1.json").read_text())
    results = []
    for name in DETECTORS_V071:
        for cad in CADENCES:
            r = score(cases, name, cad)
            r["note"] = DETECTOR_NOTES_V071[name]
            results.append(r)
    doc = {"bench_version": BENCH_VERSION, "data_sha256": manifest["sha256"],
           "verifier": VERIFIER_VERSION, "cases": len(cases), "results": results,
           "v070_reference_rows": [r for r in old["results"]
                                   if r["detector"] in ("c3-verifier", "verifier-c1-c3")],
           "sensitivity_clock_tolerance_s": sweep(cases),
           "agreement_with_reference_tol600": agreement(cases, 600.0),
           "agreement_with_reference_tol0": agreement(cases, 0.0)}
    out = Path(a.out)
    (out / "results-v1-verifier-0.7.1.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")

    rows = doc["v070_reference_rows"] + results
    L = [f"# Cardinal-Bench v{BENCH_VERSION}: fixed verifier {VERIFIER_VERSION} (synthetic data)", "",
         f"Data SHA-256 `{manifest['sha256']}`; {len(cases)} cases. v0.7.0 rows are copied from results-v1.json, unchanged.",
         "All numbers are measured on synthetic cases generated by this repository and by the same authors as the verifier; see README limitations.", "",
         "| Detector | Cadence | Precision | Recall | Recall (declared scope) | FPR | MOC false reconciliation | MOC false rejection |",
         "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append(f"| {r['detector']} | {r['cadence']} | {fmt(r['precision'])}{ci(r['precision_ci95'])} | "
                 f"{fmt(r['recall'])}{ci(r['recall_ci95'])} | {fmt(r['recall_declared_scope'])} | "
                 f"{fmt(r['false_positive_rate'])}{ci(r['false_positive_rate_ci95'])} | "
                 f"{frac(r['moc_false_reconciliation'])} | {frac(r['moc_false_rejection'])} |")
    L += ["", "## Per-class detection (F) and false-positive (B, CLEAN) rates, daily cadence", ""]
    daily = [r for r in rows if r["cadence"] == "daily"]
    classes = list(daily[0]["per_class"].keys())
    L.append("| Class | " + " | ".join(r["detector"] for r in daily) + " |")
    L.append("|---|" + "---|" * len(daily))
    for cls in classes:
        row = []
        for r in daily:
            pc = r["per_class"][cls]
            row.append(fmt(pc.get("detection_rate", pc.get("false_positive_rate"))))
        L.append(f"| {cls} | " + " | ".join(row) + " |")
    L += ["", "## Sensitivity: clock tolerance of the shipped C3 (final snapshot, entry level)", "",
          "| Tolerance s | MOC false reconciliation | MOC false rejection |", "|---|---|---|"]
    for tol, m in doc["sensitivity_clock_tolerance_s"].items():
        fr, rj = m["false_reconciliation"], m["false_rejection"]
        L.append(f"| {tol} | {fr['k']}/{fr['n']} = {fmt(fr['rate'])} | {rj['k']}/{rj['n']} = {fmt(rj['rate'])} |")
    for key, lab in (("agreement_with_reference_tol600", "tolerance 600 s"), ("agreement_with_reference_tol0", "tolerance 0 s")):
        g = doc[key]
        L += ["", f"## Entry-level agreement with the Appendix L reference predicate ({lab})", "",
              f"{g['same_decision']} of {g['entries']} entry decisions identical; {g['differ']} differ."]
        for d in g["differences"][:40]:
            L.append(f"* {d['case']} {d['tag']}: reference {'approve' if d['reference'] else 'reject'} "
                     f"({', '.join(d['reference_reasons']) or '-'}), shipped {'approve' if d['shipped'] else 'reject'} "
                     f"({', '.join(d['shipped_reasons']) or '-'})")
    (out / "results-v1-verifier-0.7.1.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
