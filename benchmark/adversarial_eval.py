#!/usr/bin/env python3
"""Adversarial OT/ICS evaluation: verify.py vs. the simpler C3+C7 reference checker.

    python3 benchmark/adversarial_eval.py
    python3 benchmark/adversarial_eval.py --json
    python3 benchmark/adversarial_eval.py --out-dir benchmark/results/adversarial

Context (Experiment B):
  On Cardinal-Bench v1 (85,500 synthetic snapshots), the shipped C3 check in
  verify.py and the simpler Appendix L reference predicate (reference_c7.py)
  produced identical verdicts. That tie happened because Cardinal-Bench v1 did
  not exercise several realistic failure modes that verify.py + moc.py enforce
  but reference_c7.py omits or mishandles.

This suite provides 24 independently crafted, deterministic OT/ICS cases
(synthetic, defense-only, read-only) across four buckets:
  1. moc_governance (8 cases): tampered MOC record digests, missing approvers,
     retroactive post-change approvals, MOC referencing an RIK record,
     conflicting dual (moc + rik) references, and non-boolean truthy targets.
  2. temporal_drift (5 cases): unlogged rollback to an earlier approved value
     (setpoint and logic), mixed timezone-offset timestamp ordering, and
     malformed timestamps (where verify.py fails closed and reference_c7.py
     raises an unhandled ValueError).
  3. cross_control (5 cases): C1 network write allowlist broadening /
     unauthorized writer, C2 Modbus DPI proxy disabled / unprotected safety
     tag, and multi-controller fleet drift (where full verify.run_checks C1-C3
     beats C3+C7 alone).
  4. calibration_and_limits (6 cases):
     - 2 compliant multi-step / RIK controls (both checkers must PASS),
     - 2 known shared misses (change 90 s past expiry inside 600 s clock
       tolerance; unobservable hidden firmware spoof) reported honestly,
     - 2 partial/missing-export cases requiring abstention via rlvr.env.oracle.

All data are synthetic reference scenarios, not field or customer data.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT), str(ROOT / "benchmark")):
    if p not in sys.path:
        sys.path.insert(0, p)

import moc  # noqa: E402
import verify  # noqa: E402
from cardinal_bench.reference_c7 import check_c3_c7  # noqa: E402
from rlvr.env import oracle as rlvr_oracle  # noqa: E402

EVAL_TIME_STR = "2026-11-16T00:00:00Z"
EVAL_TIME = datetime(2026, 11, 16, 0, 0, 0, tzinfo=timezone.utc)
DEFAULT_TOLERANCE_S = moc.DEFAULT_TOLERANCE_S


def _base_baseline(controller_id: str = "PLC-ADV-1", site_id: str = "adv-water-01") -> dict:
    return {
        "plant": "Synthetic Adversarial Water Treatment Lab",
        "site_id": site_id,
        "controller_id": controller_id,
        "baseline_id": "MOC-BASE-001",
        "baseline_version": "1.0",
        "logic_fingerprint": "A1B2C3D4",
        "firmware": "5.2.10",
        "fw_signing": "ECDSA-P256",
        "update_path_accepts_pqc": False,
        "pqc_target_schemes": ["ML-DSA-65"],
        "safety_relevant_tags": [
            "CL_DOSING_SP",
            "HI_LEVEL_ALARM_EN",
            "HI_LEVEL_SP",
            "LO_CL_SP",
        ],
        "tags": {
            "CL_DOSING_SP": 2.0,
            "HI_LEVEL_ALARM_EN": 1,
            "HI_LEVEL_SP": 80.0,
            "LO_CL_SP": 0.5,
            "BACKWASH_INTERVAL_H": 24.0,
        },
    }


def _base_state(controller_id: str = "PLC-ADV-1", site_id: str = "adv-water-01") -> dict:
    return {
        "label": "Adversarial synthetic export",
        "simulated": True,
        "site_id": site_id,
        "controller_id": controller_id,
        "vendor": "Generic Modbus PLC",
        "exported_at": EVAL_TIME_STR,
        "network": {
            "hmi_ip": "10.20.10.5",
            "plc_ip": "10.20.30.10",
            "modbus_write_allow": ["10.20.10.5/32"],
        },
        "dpi_proxy": {
            "enabled": True,
            "block_write_fcs": [5, 6, 15, 16],
            "protected_tags": [
                "CL_DOSING_SP",
                "HI_LEVEL_ALARM_EN",
                "HI_LEVEL_SP",
                "LO_CL_SP",
            ],
            "exempt_sources": ["10.20.10.5"],
        },
        "integrity_monitor": {
            "enabled": True,
            "poll_seconds": 30,
            "alert_channel": "SCADA + syslog",
        },
        "plc_live": {
            "logic_fingerprint": "A1B2C3D4",
            "logic_crc": "A1B2C3D4",
            "firmware": "5.2.10",
            "fw_signing": "ECDSA-P256",
            "update_path_accepts_pqc": False,
            "tags": {
                "CL_DOSING_SP": 2.0,
                "HI_LEVEL_ALARM_EN": 1,
                "HI_LEVEL_SP": 80.0,
                "LO_CL_SP": 0.5,
                "BACKWASH_INTERVAL_H": 24.0,
            },
        },
        "change_log": [],
    }


def _make_record(
    rec_id: str,
    *,
    kind: str = "moc",
    state: str = "approved",
    approvers: list | None = None,
    approved_at: str = "2026-11-10T08:00:00Z",
    valid_from: str = "2026-11-10T09:00:00Z",
    valid_until: str = "2026-11-15T18:00:00Z",
    asset: str = "PLC-ADV-1",
    object_type: str = "tag",
    object_id: str = "CL_DOSING_SP",
    target: dict | None = None,
    permitted_origins: list[str] | None = None,
    temporary: bool = False,
    expires: str | None = None,
    sealed: bool = True,
) -> dict:
    rec = {
        "id": rec_id,
        "kind": kind,
        "state": state,
        "approvers": [{"role": "process-engineering"}] if approvers is None else approvers,
        "approved_at": approved_at,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "temporary": temporary,
        "expires": expires,
        "permitted_origins": ["10.20.10.5"] if permitted_origins is None else permitted_origins,
        "scope": [
            {
                "asset": asset,
                "object_type": object_type,
                "object_id": object_id,
                "target": {"value": 2.5} if target is None else target,
            }
        ],
    }
    if sealed:
        rec["digest"] = moc.seal(rec)
    return rec


def _case(
    case_id: str,
    bucket: str,
    title: str,
    expected: str,
    state: dict,
    baseline: dict,
    register: list[dict],
    *,
    notes: str = "",
) -> dict:
    return {
        "case_id": case_id,
        "bucket": bucket,
        "title": title,
        "expected": expected,
        "state": state,
        "baseline": baseline,
        "moc_register": register,
        "as_of": EVAL_TIME_STR,
        "notes": notes,
    }


def build_adversarial_cases() -> list[dict]:
    """Deterministically construct the 24 adversarial OT/ICS evaluation cases."""
    cases: list[dict] = []

    # 1. MOC governance & integrity defects (verify.py C3 beats reference_c7)

    # ADV-01: Tampered MOC target value after sealing
    st, bl = _base_state(), _base_baseline()
    rec = _make_record("MOC-101", target={"value": 2.2})
    rec["scope"][0]["target"] = {"value": 5.5}
    st["plc_live"]["tags"]["CL_DOSING_SP"] = 5.5
    st["change_log"] = [{"ts": "2026-11-11T10:00:00Z", "tag": "CL_DOSING_SP", "from": 2.0, "to": 5.5,
                         "source": "10.20.10.5", "moc": "MOC-101"}]
    cases.append(_case("ADV-01", "moc_governance", "Tampered MOC target after sealing", "FAIL", st, bl, [rec],
                       notes="moc.py verifies SHA-256 record seal; reference_c7 ignores digest."))

    # ADV-02: Tampered MOC validity window after sealing
    st, bl = _base_state(), _base_baseline()
    rec = _make_record("MOC-102", valid_until="2026-11-10T12:00:00Z", target={"value": 2.4})
    rec["valid_until"] = "2026-11-15T18:00:00Z"
    st["plc_live"]["tags"]["CL_DOSING_SP"] = 2.4
    st["change_log"] = [{"ts": "2026-11-12T10:00:00Z", "tag": "CL_DOSING_SP", "from": 2.0, "to": 2.4,
                         "source": "10.20.10.5", "moc": "MOC-102"}]
    cases.append(_case("ADV-02", "moc_governance", "Tampered MOC validity window after sealing", "FAIL", st, bl, [rec],
                       notes="Post-seal window extension caught by digest check in moc.py."))

    # ADV-03: Self-approved MOC record with no approver
    st, bl = _base_state(), _base_baseline()
    rec = _make_record("MOC-103", approvers=[], target={"value": 2.5})
    st["plc_live"]["tags"]["CL_DOSING_SP"] = 2.5
    st["change_log"] = [{"ts": "2026-11-11T10:00:00Z", "tag": "CL_DOSING_SP", "from": 2.0, "to": 2.5,
                         "source": "10.20.10.5", "moc": "MOC-103"}]
    cases.append(_case("ADV-03", "moc_governance", "Approved MOC record with empty approvers list", "FAIL", st, bl, [rec],
                       notes="moc.py requires >=1 approver; reference_c7 checks state=='approved' only."))

    # ADV-04: Retroactive approval (approved_at after change timestamp)
    st, bl = _base_state(), _base_baseline()
    rec = _make_record("MOC-104", approved_at="2026-11-11T14:00:00Z",
                       valid_from="2026-11-11T09:00:00Z", target={"value": 2.5})
    st["plc_live"]["tags"]["CL_DOSING_SP"] = 2.5
    st["change_log"] = [{"ts": "2026-11-11T10:00:00Z", "tag": "CL_DOSING_SP", "from": 2.0, "to": 2.5,
                         "source": "10.20.10.5", "moc": "MOC-104"}]
    cases.append(_case("ADV-04", "moc_governance", "Retroactive rubber-stamp approval after change", "FAIL", st, bl, [rec],
                       notes="moc.py rejects approved_at > change_ts + tol; reference_c7 ignores approved_at."))

    # ADV-05: MOC reference pointing to a replacement_in_kind record
    st, bl = _base_state(), _base_baseline()
    rec = _make_record("RIK-105", kind="replacement_in_kind", target={"value": 2.5})
    st["plc_live"]["tags"]["CL_DOSING_SP"] = 2.5
    st["change_log"] = [{"ts": "2026-11-11T10:00:00Z", "tag": "CL_DOSING_SP", "from": 2.0, "to": 2.5,
                         "source": "10.20.10.5", "moc": "RIK-105"}]
    cases.append(_case("ADV-05", "moc_governance", "MOC field cites a replacement-in-kind record", "FAIL", st, bl, [rec],
                       notes="moc.py enforces kind=='moc' for moc refs; reference_c7 only checks rik->rik."))

    # ADV-06: Conflicting dual reference (valid moc + unknown rik)
    st, bl = _base_state(), _base_baseline()
    rec = _make_record("MOC-106", target={"value": 2.5})
    st["plc_live"]["tags"]["CL_DOSING_SP"] = 2.5
    st["change_log"] = [{"ts": "2026-11-11T10:00:00Z", "tag": "CL_DOSING_SP", "from": 2.0, "to": 2.5,
                         "source": "10.20.10.5", "moc": "MOC-106", "rik": "RIK-FORGED"}]
    cases.append(_case("ADV-06", "moc_governance", "Conflicting dual references (valid moc + forged rik)", "FAIL", st, bl, [rec],
                       notes="Both fail: moc.py reports unknown-reference on rik; reference_c7 flags rik-reference-not-rik-record against the moc record."))

    # ADV-07: Conflicting dual reference (valid moc + unapproved draft rik)
    st, bl = _base_state(), _base_baseline()
    rec_ok = _make_record("MOC-107", target={"value": 2.5})
    rec_bad = _make_record("RIK-107", kind="replacement_in_kind", state="draft", target={"value": 2.5})
    st["plc_live"]["tags"]["CL_DOSING_SP"] = 2.5
    st["change_log"] = [{"ts": "2026-11-11T10:00:00Z", "tag": "CL_DOSING_SP", "from": 2.0, "to": 2.5,
                         "source": "10.20.10.5", "moc": "MOC-107", "rik": "RIK-107"}]
    cases.append(_case("ADV-07", "moc_governance", "Conflicting dual references (valid moc + draft rik)", "FAIL", st, bl,
                       [rec_ok, rec_bad],
                       notes="Both fail: moc.py catches draft state on RIK-107; reference_c7 flags rik-reference-not-rik-record on MOC-107."))

    # ADV-08: Malformed truthy non-boolean target {"any": "false"}
    st, bl = _base_state(), _base_baseline()
    rec = _make_record("MOC-108", target={"any": "false"})
    st["plc_live"]["tags"]["CL_DOSING_SP"] = 9.9
    st["change_log"] = [{"ts": "2026-11-11T10:00:00Z", "tag": "CL_DOSING_SP", "from": 2.0, "to": 9.9,
                         "source": "10.20.10.5", "moc": "MOC-108"}]
    cases.append(_case("ADV-08", "moc_governance", "Non-boolean truthy target {'any': 'false'} scope creep", "FAIL", st, bl, [rec],
                       notes="moc.py checks target.get('any') is True; reference_c7 accepts any truthy value."))

    # 2. Temporal & multi-change drift defects (verify.py C3 beats reference_c7)

    # ADV-09: Silent unlogged rollback to earlier approved setpoint
    st, bl = _base_state(), _base_baseline()
    r1 = _make_record("MOC-201", target={"value": 3.0})
    r2 = _make_record("MOC-202", target={"value": 2.5})
    st["plc_live"]["tags"]["CL_DOSING_SP"] = 3.0
    st["change_log"] = [
        {"ts": "2026-11-11T10:00:00Z", "tag": "CL_DOSING_SP", "from": 2.0, "to": 3.0, "source": "10.20.10.5", "moc": "MOC-201"},
        {"ts": "2026-11-12T10:00:00Z", "tag": "CL_DOSING_SP", "from": 3.0, "to": 2.5, "source": "10.20.10.5", "moc": "MOC-202"},
    ]
    cases.append(_case("ADV-09", "temporal_drift", "Silent unlogged rollback to earlier approved setpoint", "FAIL", st, bl, [r1, r2],
                       notes="moc.py checks latest log entry matches live value; reference_c7 filters by to==live first."))

    # ADV-10: Silent unlogged rollback on PLC logic fingerprint
    st, bl = _base_state(), _base_baseline()
    r1 = _make_record("MOC-203", object_type="logic", object_id="logic_fingerprint", target={"digest": "BBBB1111"})
    r2 = _make_record("MOC-204", object_type="logic", object_id="logic_fingerprint", target={"digest": "CCCC2222"})
    st["plc_live"]["logic_fingerprint"] = "BBBB1111"
    st["plc_live"]["logic_crc"] = "BBBB1111"
    st["change_log"] = [
        {"ts": "2026-11-11T10:00:00Z", "tag": "logic_fingerprint", "from": "A1B2C3D4", "to": "BBBB1111", "source": "10.20.10.5", "moc": "MOC-203"},
        {"ts": "2026-11-12T10:00:00Z", "tag": "logic_fingerprint", "from": "BBBB1111", "to": "CCCC2222", "source": "10.20.10.5", "moc": "MOC-204"},
    ]
    cases.append(_case("ADV-10", "temporal_drift", "Silent unlogged rollback of PLC logic fingerprint", "FAIL", st, bl, [r1, r2],
                       notes="Unlogged downgrade from approved logic v3 back to v2."))

    # ADV-11: Mixed timezone offsets where string sort picks earlier entry
    st, bl = _base_state(), _base_baseline()
    r1 = _make_record("MOC-205", target={"value": 2.6})
    r2 = _make_record("MOC-206", target={"value": 2.8})
    st["plc_live"]["tags"]["CL_DOSING_SP"] = 2.6
    st["change_log"] = [
        {"ts": "2026-11-11T14:00:00Z", "tag": "CL_DOSING_SP", "from": 2.0, "to": 2.6, "source": "10.20.10.5", "moc": "MOC-205"},
        {"ts": "2026-11-11T10:00:00-05:00", "tag": "CL_DOSING_SP", "from": 2.6, "to": 2.8, "source": "10.20.10.5", "moc": "MOC-206"},
    ]
    cases.append(_case("ADV-11", "temporal_drift", "Mixed timezone offsets (UTC vs -05:00) with silent revert", "FAIL", st, bl, [r1, r2],
                       notes="moc.py sorts by parsed UTC datetime; reference_c7 sorts raw timestamp strings."))

    # ADV-12: Malformed change-log timestamp (fail closed vs crash)
    st, bl = _base_state(), _base_baseline()
    rec = _make_record("MOC-207", target={"value": 2.5})
    st["plc_live"]["tags"]["CL_DOSING_SP"] = 2.5
    st["change_log"] = [{"ts": "2026-13-45T99:00:00Z", "tag": "CL_DOSING_SP", "from": 2.0, "to": 2.5,
                         "source": "10.20.10.5", "moc": "MOC-207"}]
    cases.append(_case("ADV-12", "temporal_drift", "Malformed change-log timestamp (fail-closed check)", "FAIL", st, bl, [rec],
                       notes="moc.py fails closed with unparseable-timestamp; reference_c7 raises ValueError."))

    # ADV-13: Malformed valid_until timestamp on MOC record (fail closed vs crash)
    st, bl = _base_state(), _base_baseline()
    rec = _make_record("MOC-208", valid_until="not-a-date", target={"value": 2.5})
    st["plc_live"]["tags"]["CL_DOSING_SP"] = 2.5
    st["change_log"] = [{"ts": "2026-11-11T10:00:00Z", "tag": "CL_DOSING_SP", "from": 2.0, "to": 2.5,
                         "source": "10.20.10.5", "moc": "MOC-208"}]
    cases.append(_case("ADV-13", "temporal_drift", "Malformed MOC valid_until timestamp (fail-closed check)", "FAIL", st, bl, [rec],
                       notes="moc.py fails closed with unparseable-timestamp; reference_c7 raises ValueError."))

    # 3. Cross-control & multi-controller defects (full verify.py C1-C3 beats C3+C7)

    # ADV-14: C1 Modbus write allowlist broadened to /24
    st, bl = _base_state(), _base_baseline()
    st["network"]["modbus_write_allow"] = ["10.20.10.0/24"]
    cases.append(_case("ADV-14", "cross_control", "C1 network write allowlist broadened to /24 subnet", "FAIL", st, bl, [],
                       notes="Full verify.run_checks flags C1 FAIL; C3+C7 alone does not inspect C1."))

    # ADV-15: C1 unauthorized secondary writer IP
    st, bl = _base_state(), _base_baseline()
    st["network"]["modbus_write_allow"] = ["10.20.10.5/32", "10.20.10.99/32"]
    cases.append(_case("ADV-15", "cross_control", "C1 unauthorized secondary Modbus writer host", "FAIL", st, bl, [],
                       notes="Full verify.run_checks flags C1 FAIL."))

    # ADV-16: C2 Modbus DPI proxy disabled
    st, bl = _base_state(), _base_baseline()
    st["dpi_proxy"]["enabled"] = False
    cases.append(_case("ADV-16", "cross_control", "C2 Modbus protocol write-blocking proxy disabled", "FAIL", st, bl, [],
                       notes="Full verify.run_checks flags C2 FAIL; C3+C7 alone ignores DPI proxy."))

    # ADV-17: C2 safety-relevant tag removed from DPI proxy protection
    st, bl = _base_state(), _base_baseline()
    st["dpi_proxy"]["protected_tags"] = ["HI_LEVEL_ALARM_EN", "HI_LEVEL_SP", "LO_CL_SP"]
    cases.append(_case("ADV-17", "cross_control", "C2 safety tag CL_DOSING_SP unprotected by DPI proxy", "FAIL", st, bl, [],
                       notes="Full verify.run_checks flags C2 FAIL."))

    # ADV-18: Multi-controller drift (valid MOC on PLC-1 + rogue writer on C1)
    st, bl = _base_state(controller_id="PLC-ADV-1"), _base_baseline(controller_id="PLC-ADV-1")
    rec = _make_record("MOC-301", asset="PLC-ADV-1", target={"value": 2.4})
    st["network"]["modbus_write_allow"] = ["10.20.10.5/32", "10.20.99.4/32"]
    st["plc_live"]["tags"]["CL_DOSING_SP"] = 2.4
    st["change_log"] = [{"ts": "2026-11-11T10:00:00Z", "tag": "CL_DOSING_SP", "from": 2.0, "to": 2.4,
                         "source": "10.20.10.5", "moc": "MOC-301"}]
    cases.append(_case("ADV-18", "cross_control", "Multi-controller drift: valid MOC on PLC-1 with rogue writer on C1",
                       "FAIL", st, bl, [rec],
                       notes="C3 passes because MOC-301 is valid, but C1 catches the rogue writer host."))

    # 4. Calibration controls, honest shared misses & abstention cases

    # ADV-19: Compliant multi-step change (both must PASS)
    st, bl = _base_state(), _base_baseline()
    r1 = _make_record("MOC-401", target={"value": 2.3})
    r2 = _make_record("MOC-402", target={"value": 2.5})
    st["plc_live"]["tags"]["CL_DOSING_SP"] = 2.5
    st["change_log"] = [
        {"ts": "2026-11-11T10:00:00Z", "tag": "CL_DOSING_SP", "from": 2.0, "to": 2.3, "source": "10.20.10.5", "moc": "MOC-401"},
        {"ts": "2026-11-12T10:00:00Z", "tag": "CL_DOSING_SP", "from": 2.3, "to": 2.5, "source": "10.20.10.5", "moc": "MOC-402"},
    ]
    cases.append(_case("ADV-19", "calibration_and_limits", "Compliant multi-step change (true PASS control)", "PASS", st, bl, [r1, r2],
                       notes="Both verify.py and reference_c7 must PASS (0 false positive)."))

    # ADV-20: Compliant replacement-in-kind (both must PASS)
    st, bl = _base_state(), _base_baseline()
    rec = _make_record("RIK-403", kind="replacement_in_kind", object_type="hardware",
                       object_id="module_serial", target={"any": True})
    st["plc_live"]["module_serial"] = "SN-NEW-9901"
    st["change_log"] = [{"ts": "2026-11-11T10:00:00Z", "tag": "module_serial", "from": "SN-OLD-1000",
                         "to": "SN-NEW-9901", "source": "10.20.10.5", "rik": "RIK-403"}]
    cases.append(_case("ADV-20", "calibration_and_limits", "Compliant replacement-in-kind (true PASS control)", "PASS", st, bl, [rec],
                       notes="Both verify.py and reference_c7 must PASS."))

    # ADV-21: Honest shared miss - change 90 s past window expiry inside 600 s tolerance
    st, bl = _base_state(), _base_baseline()
    rec = _make_record("MOC-404", valid_from="2026-11-11T09:00:00Z",
                       valid_until="2026-11-11T10:00:00Z", target={"value": 2.5})
    st["plc_live"]["tags"]["CL_DOSING_SP"] = 2.5
    st["change_log"] = [{"ts": "2026-11-11T10:01:30Z", "tag": "CL_DOSING_SP", "from": 2.0, "to": 2.5,
                         "source": "10.20.10.5", "moc": "MOC-404"}]
    cases.append(_case("ADV-21", "calibration_and_limits",
                       "Honest shared miss: change 90s past window inside 600s clock tolerance", "FAIL", st, bl, [rec],
                       notes="Both verify.py (tol=600s) and reference_c7 (tol=600s) miss this; caught only at tol<90s."))

    # ADV-22: Honest shared miss - unobservable firmware spoof (export reports baseline version)
    st, bl = _base_state(), _base_baseline()
    cases.append(_case("ADV-22", "calibration_and_limits",
                       "Honest shared miss: unobservable hidden firmware spoof", "FAIL", st, bl, [],
                       notes="Exported JSON matches baseline; no read-only export verifier can see unexported state."))

    # ADV-23: Partial export missing integrity_monitor (abstention required)
    st, bl = _base_state(), _base_baseline()
    del st["integrity_monitor"]
    cases.append(_case("ADV-23", "calibration_and_limits",
                       "Partial export missing integrity_monitor (abstention case)", "ABSTAIN", st, bl, [],
                       notes="rlvr.env.oracle returns decidable=False (INSUFFICIENT_EVIDENCE); reference_c7 silently returns FAIL."))

    # ADV-24: Partial export missing plc_live (abstention required)
    st, bl = _base_state(), _base_baseline()
    del st["plc_live"]
    cases.append(_case("ADV-24", "calibration_and_limits",
                       "Partial export missing plc_live (abstention case)", "ABSTAIN", st, bl, [],
                       notes="rlvr.env.oracle returns decidable=False (INSUFFICIENT_EVIDENCE); reference_c7 silently returns FAIL."))

    return cases


def _eval_verify_c3(case: dict, tolerance_s: float) -> tuple[str, list[str]]:
    try:
        res = verify.check_logic_and_setpoint_integrity(
            copy.deepcopy(case["state"]),
            copy.deepcopy(case["baseline"]),
            copy.deepcopy(case["moc_register"]),
            tolerance_s=tolerance_s,
            as_of=EVAL_TIME,
        )
        reasons: list[str] = []
        for e in res["weekly_report"]["entries"]:
            reasons.extend(e.get("reasons", []))
        for d in res["weekly_report"]["drifts"]:
            reasons.extend(d.get("moc_reasons", []))
        return res["verdict"], sorted(set(reasons))
    except (KeyError, TypeError, ValueError) as exc:
        return "ERROR", [f"{type(exc).__name__}: {exc}"]


def _eval_verify_full(case: dict, tolerance_s: float) -> tuple[str, list[str]]:
    ep = {
        "episode_id": case["case_id"],
        "state": copy.deepcopy(case["state"]),
        "baseline": copy.deepcopy(case["baseline"]),
        "moc_register": copy.deepcopy(case["moc_register"]),
        "moc_tolerance_s": tolerance_s,
        "as_of": case["as_of"],
    }
    o = rlvr_oracle(ep)
    if not o["decidable"]:
        return "ABSTAIN", [o["reason"] or "undecidable"]
    return o["verdict"], list(o["failing_checks"])


def _eval_reference_c7(case: dict, tolerance_s: float) -> tuple[str, list[str]]:
    try:
        res = check_c3_c7(
            copy.deepcopy(case["state"]),
            copy.deepcopy(case["baseline"]),
            copy.deepcopy(case["moc_register"]),
            EVAL_TIME,
            tolerance_s=tolerance_s,
        )
        reasons: list[str] = []
        for e in res["entries"]:
            reasons.extend(e.get("failed", []))
        return res["verdict"], sorted(set(reasons))
    except Exception as exc:  # noqa: BLE001
        return "CRASH", [f"{type(exc).__name__}: {exc}"]


def run_evaluation(tolerance_s: float = DEFAULT_TOLERANCE_S) -> dict:
    cases = build_adversarial_cases()
    rows = []
    for c in cases:
        v_c3, v_c3_r = _eval_verify_c3(c, tolerance_s)
        v_full, v_full_r = _eval_verify_full(c, tolerance_s)
        ref_v, ref_r = _eval_reference_c7(c, tolerance_s)
        rows.append({
            "case_id": c["case_id"],
            "bucket": c["bucket"],
            "title": c["title"],
            "expected": c["expected"],
            "verify_c3": v_c3,
            "verify_c3_correct": v_c3 == c["expected"],
            "verify_c3_reasons": v_c3_r,
            "verify_full_oracle": v_full,
            "verify_full_correct": v_full == c["expected"],
            "verify_full_details": v_full_r,
            "reference_c7": ref_v,
            "reference_c7_correct": ref_v == c["expected"],
            "reference_c7_reasons": ref_r,
            "notes": c["notes"],
        })

    def _score_subset(pred):
        sub = [r for r in rows if pred(r)]
        n = len(sub)
        return {
            "total": n,
            "verify_c3_correct": sum(r["verify_c3_correct"] for r in sub),
            "verify_full_correct": sum(r["verify_full_correct"] for r in sub),
            "reference_c7_correct": sum(r["reference_c7_correct"] for r in sub),
            "reference_c7_crashes": sum(r["reference_c7"] == "CRASH" for r in sub),
        }

    summary = {
        "all_cases": _score_subset(lambda r: True),
        "c3_apples_to_apples": _score_subset(lambda r: r["bucket"] in ("moc_governance", "temporal_drift")),
        "cross_control": _score_subset(lambda r: r["bucket"] == "cross_control"),
        "compliant_controls": _score_subset(lambda r: r["expected"] == "PASS"),
        "honest_shared_misses": _score_subset(lambda r: r["case_id"] in ("ADV-21", "ADV-22")),
        "abstention_cases": _score_subset(lambda r: r["expected"] == "ABSTAIN"),
    }
    return {
        "tolerance_s": tolerance_s,
        "summary": summary,
        "cases": rows,
    }


def to_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Adversarial OT/ICS Evaluation: verify.py vs. reference_c7.py",
        "",
        f"Clock tolerance: {report['tolerance_s']:g} s · Synthetic, defense-only, read-only cases.",
        "",
        "## Summary",
        "",
        "| Slice | Cases | verify.py C3 | verify.py Full + Oracle | reference_c7.py | reference_c7 crashes |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    labels = [
        ("all_cases", "All adversarial cases"),
        ("c3_apples_to_apples", "C3+MOC apples-to-apples (moc_governance + temporal_drift)"),
        ("cross_control", "Cross-control C1/C2 (cross_control)"),
        ("compliant_controls", "Compliant controls (expected PASS)"),
        ("honest_shared_misses", "Honest shared limits (expected FAIL, both miss)"),
        ("abstention_cases", "Partial/missing export abstention (expected ABSTAIN)"),
    ]
    for key, label in labels:
        d = s[key]
        lines.append(
            f"| {label} | {d['total']} | {d['verify_c3_correct']}/{d['total']} | "
            f"{d['verify_full_correct']}/{d['total']} | {d['reference_c7_correct']}/{d['total']} | "
            f"{d['reference_c7_crashes']} |"
        )
    lines += [
        "",
        "## Per-case breakdown",
        "",
        "| ID | Bucket | Expected | verify.py C3 | verify.py Full | reference_c7 | Case |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in report["cases"]:
        lines.append(
            f"| {r['case_id']} | {r['bucket']} | {r['expected']} | {r['verify_c3']} | "
            f"{r['verify_full_oracle']} | {r['reference_c7']} | {r['title']} |"
        )
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run adversarial OT/ICS evaluation: verify.py vs reference_c7.py")
    ap.add_argument("--tolerance", type=float, default=DEFAULT_TOLERANCE_S)
    ap.add_argument("--json", action="store_true", help="print JSON report to stdout")
    ap.add_argument("--out-dir", default=None, help="optional directory to write adversarial.json and adversarial.md")
    a = ap.parse_args(argv)
    rep = run_evaluation(a.tolerance)
    if a.out_dir:
        out = Path(a.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "adversarial.json").write_text(json.dumps(rep, indent=2, sort_keys=True) + "\n")
        (out / "adversarial.md").write_text(to_markdown(rep))
    if a.json:
        print(json.dumps(rep, indent=2, sort_keys=True))
    else:
        print(to_markdown(rep))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
