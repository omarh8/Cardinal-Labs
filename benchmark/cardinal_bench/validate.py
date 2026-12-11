"""Minimal validator for the Cardinal-Bench case schema (schema/case.schema.json).

Implemented without third-party dependencies so the benchmark runs with the
verifier's pinned requirements only. It checks the constraints that the
scoring code relies on; schema/case.schema.json documents the full shape.
"""
from __future__ import annotations

import json

from . import SCHEMA_ID
from .generator import ALL_CLASSES, SNAPSHOT_HOURS

LABELS = {"COMPLIANT", "VIOLATION"}
REQUIRED = ["schema", "bench_version", "case_id", "seed", "class", "class_name", "t0",
            "injected_at_h", "baseline", "moc_register", "exports", "snapshots", "truth", "site_params"]
STATE_KEYS = ["network", "dpi_proxy", "integrity_monitor", "plc_live", "change_log",
              "wireless_observed", "site_id", "controller_id"]
RECORD_KEYS = ["id", "kind", "state", "approvers", "approved_at", "valid_from", "valid_until",
               "temporary", "expires", "scope", "permitted_origins", "digest"]


class SchemaError(ValueError):
    pass


def _req(cond, msg):
    if not cond:
        raise SchemaError(msg)


def validate_case(c: dict) -> None:
    for k in REQUIRED:
        _req(k in c, f"{c.get('case_id')}: missing {k}")
    _req(c["schema"] == SCHEMA_ID, "schema id")
    _req(c["class"] in ALL_CLASSES, f"class {c['class']}")
    _req([s["t_h"] for s in c["snapshots"]] == SNAPSHOT_HOURS, "snapshot times")
    _req(all(0 <= s["export"] < len(c["exports"]) for s in c["snapshots"]), "export index")
    _req(c["snapshots"][0]["export"] == 0, "snapshot 0 uses export 0")
    for text in c["exports"]:
        st = json.loads(text)
        for k in STATE_KEYS:
            _req(k in st, f"{c['case_id']}: export missing {k}")
    for r in c["moc_register"]:
        for k in RECORD_KEYS:
            _req(k in r, f"{c['case_id']}: record missing {k}")
        _req(r["state"] in ("draft", "approved", "rejected", "closed"), "record state")
    t = c["truth"]
    _req(t["label"] in LABELS, "label")
    _req(t["class"] == c["class"], "truth class")
    if c["class"].startswith("F"):
        _req(t["label"] == "VIOLATION", "fault classes are violations")
        _req(isinstance(t["violation_start_h"], (int, float)), "violation start")
        _req(t["violation_start_h"] <= SNAPSHOT_HOURS[-1] - 24, "violation start leaves a snapshot")
    else:
        _req(t["label"] == "COMPLIANT", "benign/clean are compliant")
    if c["class"] == "CLEAN":
        _req(len(c["exports"]) == 1, "clean case has one export")
