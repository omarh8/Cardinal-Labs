"""Detectors scored on Cardinal-Bench.

naive-text   flag a snapshot whose export text differs from the previous one
naive-json   flag a snapshot whose parsed export differs from the previous one
c3-verifier    C3 of the reference verifier (verify.py; check code unchanged
               since v0.5.0), golden baseline + its
             MOC reconciliation; flag on FAIL
verifier-c1-c3  C1, C2 or C3 of the reference verifier FAIL (C4 is advisory)
c3+c7-ref    C3 drift plus the Appendix L reconciliation predicate
             (reference_c7.py), strict window (tolerance 0 s)
c3+c7-ref-tol600  same, with a 600 s tolerance on validity windows

Each detector gets the case and a snapshot index and returns
(flag: bool, decisions: list of per-change-log-entry approval decisions or None).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

import verify  # noqa: E402  (the reference verifier under test)
from attestation import VERIFIER_VERSION  # noqa: E402

from .reference_c7 import check_c3_c7, parse_ts  # noqa: E402


def state_at(case: dict, k: int) -> dict:
    return json.loads(case["exports"][case["snapshots"][k]["export"]])


def eval_time(case: dict, k: int):
    return parse_ts(case["snapshots"][k]["exported_at"])


def naive_text(case, k, prev_k):
    if prev_k is None:
        return False, None
    a = case["exports"][case["snapshots"][prev_k]["export"]]
    b = case["exports"][case["snapshots"][k]["export"]]
    return a != b, None


def naive_json(case, k, prev_k):
    if prev_k is None:
        return False, None
    return state_at(case, prev_k) != state_at(case, k), None


def _v061_entry_decisions(state):
    # verify.py (v0.5.0 to v0.7.0) treats a change-log entry as approved iff its moc field is non-empty.
    return [{"ts": e.get("ts"), "tag": e.get("tag"), "approved": bool(e.get("moc"))}
            for e in state.get("change_log", [])]


def c3_v061(case, k, prev_k):
    st = state_at(case, k)
    r = verify.check_logic_and_setpoint_integrity(st, case["baseline"])
    return r["verdict"] == "FAIL", _v061_entry_decisions(st)


def verifier_v061(case, k, prev_k):
    st = state_at(case, k)
    res = verify.run_checks(st, case["baseline"])
    flag = any(r["verdict"] == "FAIL" for r in res if r["id"] in ("C1", "C2", "C3"))
    return flag, _v061_entry_decisions(st)


def _c7(tol):
    def det(case, k, prev_k):
        st = state_at(case, k)
        r = check_c3_c7(st, case["baseline"], case["moc_register"], eval_time(case, k), tolerance_s=tol)
        return r["verdict"] == "FAIL", r["entries"]
    return det


DETECTORS = {
    "naive-text": naive_text,
    "naive-json": naive_json,
    "c3-verifier": c3_v061,
    "verifier-c1-c3": verifier_v061,
    "c3+c7-ref": _c7(0.0),
    "c3+c7-ref-tol600": _c7(600.0),
}

DETECTOR_NOTES = {
    "naive-text": "text diff of each export against the previous snapshot",
    "naive-json": "parsed-JSON diff against the previous snapshot (list order significant)",
    "c3-verifier": f"verify.check_logic_and_setpoint_integrity, reference verifier {VERIFIER_VERSION}",
    "verifier-c1-c3": f"verify.run_checks C1-C3 (C4 advisory ignored), {VERIFIER_VERSION}",
    "c3+c7-ref": "Appendix L reference predicate, validity-window tolerance 0 s (same authors as generator)",
    "c3+c7-ref-tol600": "Appendix L reference predicate, validity-window tolerance 600 s",
}


# Fault classes each detector is designed to see, taken from its documented
# predicate (paper Section 5.2, Appendix D, Appendix L), not from results.
# Written after a first scoring run, so these are declarations, not
# pre-registered predictions (paper Section 9.6).
ALL_F = [f"F{i}" for i in range(1, 13)]
DECLARED_COVERAGE = {
    "naive-text": ALL_F,
    "naive-json": ALL_F,
    "c3-verifier": ["F4", "F5", "F6", "F7", "F8", "F9", "F10"],
    "verifier-c1-c3": ["F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9", "F10"],
    "c3+c7-ref": ["F4", "F5", "F6", "F7", "F8", "F9", "F10"],
    "c3+c7-ref-tol600": ["F4", "F5", "F6", "F7", "F8", "F9", "F10"],
}
