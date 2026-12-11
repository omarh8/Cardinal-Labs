"""Scoring for Cardinal-Bench (paper Appendix I.3, Section 9.3)."""
from __future__ import annotations

import math
import statistics
import time

from .detectors import ALL_DETECTORS as DETECTORS, DECLARED_COVERAGE

CADENCES = {"daily": 24, "weekly": 168}


def wilson(k: int, n: int, z: float = 1.959964):
    if n == 0:
        return None
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def rate(k, n):
    return None if n == 0 else round(k / n, 4)


def percentile(xs, q):
    if not xs:
        return None
    xs = sorted(xs)
    pos = (len(xs) - 1) * q
    lo, hi = math.floor(pos), math.ceil(pos)
    return round(xs[lo] + (xs[hi] - xs[lo]) * (pos - lo), 3)


def run_case(case: dict, det_name: str, cadence_h: int, timing: list | None = None):
    det = DETECTORS[det_name]
    idx = [i for i, s in enumerate(case["snapshots"]) if s["t_h"] % cadence_h == 0]
    flags = []
    last_decisions = None
    prev = None
    for k in idx:
        t0 = time.perf_counter()
        flag, decisions = det(case, k, prev)
        if timing is not None:
            timing.append(time.perf_counter() - t0)
        flags.append((case["snapshots"][k]["t_h"], flag))
        last_decisions = decisions
        prev = k
    return flags, last_decisions


def score(cases: list[dict], det_name: str, cadence: str, timing: list | None = None) -> dict:
    cad = CADENCES[cadence]
    tp = fn = fp = tn = 0
    tp_obs = fn_obs = 0
    tp_cov = fn_cov = 0
    covered = set(DECLARED_COVERAGE[det_name])
    early = 0
    ttd = []
    per_class: dict[str, dict] = {}
    fr_num = fr_den = 0          # false reconciliation: unauthorized referenced entries judged approved
    rej_num = rej_den = 0        # false rejection: authorized entries judged unapproved
    auth_correct = auth_total = 0
    clean_t0_flags = 0
    for c in cases:
        flags, decisions = run_case(c, det_name, cad, timing)
        if flags and flags[0][1]:
            clean_t0_flags += 1
        tr = c["truth"]
        pc = per_class.setdefault(c["class"], {"n": 0, "flagged": 0, "detected": 0})
        pc["n"] += 1
        any_flag = any(f for _, f in flags)
        if tr["label"] == "VIOLATION":
            start = tr["violation_start_h"]
            after = [t for t, f in flags if f and t >= start]
            before = [t for t, f in flags if f and t < start]
            if before:
                early += 1
            if after:
                tp += 1
                pc["detected"] += 1
                ttd.append(after[0] - start)
                if tr["observable_in_exports"]:
                    tp_obs += 1
                if c["class"] in covered:
                    tp_cov += 1
            else:
                if c["class"] in covered:
                    fn_cov += 1
                fn += 1
                if tr["observable_in_exports"]:
                    fn_obs += 1
        else:
            if any_flag:
                fp += 1
                pc["flagged"] += 1
            else:
                tn += 1
        # Item level, at the last evaluated snapshot.
        if decisions is not None:
            for truth_e, dec in zip(tr["log_entries"], decisions):
                approved = dec["approved"]
                if not truth_e["authorized"] and truth_e["reason"] != "no-reference":
                    fr_den += 1
                    fr_num += int(approved)
                if truth_e["authorized"] and truth_e["reason"] != "temporary-expired-not-reverted":
                    rej_den += 1
                    rej_num += int(not approved)
                if truth_e["reason"] != "temporary-expired-not-reverted":
                    auth_total += 1
                    auth_correct += int(approved == truth_e["authorized"])
    for cls, pc in per_class.items():
        if cls.startswith("F"):
            pc["detection_rate"] = rate(pc["detected"], pc["n"])
            pc["detection_ci95"] = wilson(pc["detected"], pc["n"])
        else:
            pc["false_positive_rate"] = rate(pc["flagged"], pc["n"])
            pc["false_positive_ci95"] = wilson(pc["flagged"], pc["n"])
    out = {
        "detector": det_name,
        "cadence": cadence,
        "confusion": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
        "precision": rate(tp, tp + fp), "precision_ci95": wilson(tp, tp + fp),
        "recall": rate(tp, tp + fn), "recall_ci95": wilson(tp, tp + fn),
        "recall_observable": rate(tp_obs, tp_obs + fn_obs),
        "recall_observable_ci95": wilson(tp_obs, tp_obs + fn_obs),
        "declared_coverage": sorted(covered, key=lambda x: int(x[1:])),
        "recall_declared_scope": rate(tp_cov, tp_cov + fn_cov),
        "recall_declared_scope_ci95": wilson(tp_cov, tp_cov + fn_cov),
        "false_positive_rate": rate(fp, fp + tn), "false_positive_rate_ci95": wilson(fp, fp + tn),
        "early_flags_on_violation_cases": early,
        "flags_at_t0": clean_t0_flags,
        "time_to_detect_h": {
            "n": len(ttd), "median": percentile(ttd, 0.5), "p90": percentile(ttd, 0.9),
            "max": round(max(ttd), 3) if ttd else None,
            "mean": round(statistics.fmean(ttd), 3) if ttd else None,
        },
        "per_class": dict(sorted(per_class.items(), key=lambda kv: (kv[0][0], int(kv[0][1:]) if kv[0][1:].isdigit() else 99))),
    }
    if det_name.startswith("naive"):
        out["moc_false_reconciliation"] = None
        out["moc_false_rejection"] = None
        out["authorization_accuracy"] = None
    else:
        out["moc_false_reconciliation"] = {"k": fr_num, "n": fr_den, "rate": rate(fr_num, fr_den),
                                           "ci95": wilson(fr_num, fr_den)}
        out["moc_false_rejection"] = {"k": rej_num, "n": rej_den, "rate": rate(rej_num, rej_den),
                                      "ci95": wilson(rej_num, rej_den)}
        out["authorization_accuracy"] = {"k": auth_correct, "n": auth_total,
                                         "rate": rate(auth_correct, auth_total)}
    return out
