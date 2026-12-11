"""Unit tests for the v0.7.1 C3 MOC reconciliation (moc.py, verify.check_logic_and_setpoint_integrity).

Run from the repository root: python3 -m unittest discover -s tests -v
All data here is synthetic.
"""
from __future__ import annotations

import copy
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import moc  # noqa: E402
import verify  # noqa: E402

ASSET = "PLC-9"
HMI = "10.9.20.5"
T = "2026-12-05T12:00:00Z"  # time of the change on the controller clock
AS_OF = datetime(2026, 12, 6, tzinfo=timezone.utc)


def record(**kw):
    rec = {
        "id": "MOC-100", "kind": "moc", "state": "approved",
        "approvers": [{"role": "process-engineering"}], "approved_at": "2026-12-01T00:00:00Z",
        "valid_from": "2026-12-04T00:00:00Z", "valid_until": "2026-12-06T00:00:00Z",
        "temporary": False, "expires": None,
        "scope": [{"asset": ASSET, "object_type": "tag", "object_id": "HI_LEVEL_SP",
                   "target": {"value": 95.0}}],
        "permitted_origins": [HMI],
    }
    rec.update(kw)
    rec["digest"] = moc.seal(rec)
    return rec


def baseline():
    return {"baseline_id": "B-1", "baseline_version": "1.0", "controller_id": ASSET,
            "logic_fingerprint": "AAAA0001", "firmware": "3.5.19",
            "tags": {"HI_LEVEL_SP": 90.0, "PUMP_STOP_SP": 80.0}}


def state(entry_overrides=None, live_sp=95.0, log=True):
    e = {"ts": T, "source": HMI, "tag": "HI_LEVEL_SP", "from": 90.0, "to": 95.0, "moc": "MOC-100"}
    e.update(entry_overrides or {})
    return {
        "controller_id": ASSET,
        "integrity_monitor": {"enabled": True, "poll_seconds": 30, "alert_channel": "x"},
        "plc_live": {"logic_fingerprint": "AAAA0001", "logic_crc": "AAAA0001", "firmware": "3.5.19",
                     "tags": {"HI_LEVEL_SP": live_sp, "PUMP_STOP_SP": 80.0}},
        "change_log": [e] if log else [],
    }


def c3(st, register, **kw):
    kw.setdefault("as_of", AS_OF)
    return verify.check_logic_and_setpoint_integrity(st, baseline(), register, **kw)


def entry_reasons(r):
    return r["weekly_report"]["entries"][0]["reasons"]


class AuthorizedEntryTests(unittest.TestCase):
    def test_valid_record_reconciles(self):
        r = c3(state(), [record()])
        self.assertEqual(r["verdict"], "PASS")
        d = r["weekly_report"]["drifts"][0]
        self.assertEqual((d["item"], d["moc_status"], d["moc_match"]), ("HI_LEVEL_SP", "MOC-MATCHED", "MOC-100"))

    def test_replacement_in_kind_record_reconciles_via_rik_field(self):
        rec = record(id="RIK-7", kind="replacement_in_kind", scope=[
            {"asset": ASSET, "object_type": "hardware", "object_id": "module_serial", "target": {"any": True}}])
        st = state({"tag": "module_serial", "from": "SN1", "to": "SN2", "moc": None, "rik": "RIK-7"}, live_sp=90.0)
        r = c3(st, [rec])
        self.assertEqual(r["verdict"], "PASS")

    def test_numeric_range_target(self):
        rec = record(scope=[{"asset": ASSET, "object_type": "tag", "object_id": "HI_LEVEL_SP",
                             "target": {"min": 91.0, "max": 96.0}}])
        self.assertEqual(c3(state(), [rec])["verdict"], "PASS")
        self.assertEqual(c3(state({"to": 99.0}, live_sp=99.0), [rec])["verdict"], "FAIL")


class UnauthorizedEntryTests(unittest.TestCase):
    """Each of these used to be reconciled by v0.7.0 because moc was non-empty."""

    def assertUnreconciled(self, r, reason_prefix):
        self.assertEqual(r["verdict"], "FAIL")
        d = r["weekly_report"]["drifts"][0]
        self.assertEqual(d["moc_status"], "UNAPPROVED")
        self.assertTrue(any(x.startswith(reason_prefix) for x in entry_reasons(r)), entry_reasons(r))
        self.assertTrue(any(reason_prefix in line for line in r["evidence"]))

    def test_empty_reference(self):
        for empty in (None, ""):
            r = c3(state({"moc": empty}), [record()])
            self.assertEqual(r["verdict"], "FAIL")
            self.assertEqual(entry_reasons(r), [moc.NO_REFERENCE])

    def test_unknown_reference(self):
        self.assertUnreconciled(c3(state({"moc": "MOC-999"}), [record()]), moc.UNKNOWN_REFERENCE)

    def test_forged_record_digest_mismatch(self):
        rec = record()
        rec["scope"][0]["target"]["value"] = 99.0   # edited after sealing
        self.assertUnreconciled(c3(state({"to": 99.0}, live_sp=99.0), [rec]), moc.DIGEST_MISMATCH)

    def test_forged_record_with_widened_window(self):
        rec = record()
        rec["valid_until"] = "2030-01-01T00:00:00Z"  # window widened, seal not updated
        st = state({"ts": "2026-12-20T00:00:00Z"})
        self.assertUnreconciled(c3(st, [rec]), moc.DIGEST_MISMATCH)

    def test_wrong_asset(self):
        st = state(); st["controller_id"] = "PLC-1"
        bl = baseline(); bl["controller_id"] = "PLC-1"
        r = verify.check_logic_and_setpoint_integrity(st, bl, [record()], as_of=AS_OF)
        self.assertUnreconciled(r, moc.WRONG_ASSET)

    def test_wrong_object(self):
        rec = record(scope=[{"asset": ASSET, "object_type": "tag", "object_id": "PUMP_STOP_SP",
                             "target": {"value": 95.0}}])
        self.assertUnreconciled(c3(state(), [rec]), moc.WRONG_OBJECT)

    def test_value_outside_scope_target(self):
        self.assertUnreconciled(c3(state({"to": 99.0}, live_sp=99.0), [record()]), moc.VALUE_NOT_ADMITTED)

    def test_source_not_permitted(self):
        self.assertUnreconciled(c3(state({"source": "10.9.40.77"}), [record()]), moc.ORIGIN_NOT_PERMITTED)

    def test_outside_window_after(self):
        st = state({"ts": "2026-12-07T00:00:00Z"})
        self.assertUnreconciled(c3(st, [record()]), moc.OUTSIDE_WINDOW)

    def test_outside_window_before(self):
        st = state({"ts": "2026-12-03T00:00:00Z"})
        self.assertUnreconciled(c3(st, [record()]), moc.OUTSIDE_WINDOW)

    def test_clock_tolerance_is_configurable(self):
        late = state({"ts": "2026-12-06T00:05:00Z"})          # 300 s after the window closed
        self.assertEqual(c3(late, [record()])["verdict"], "PASS")                      # default 600 s
        self.assertEqual(c3(late, [record()], tolerance_s=300)["verdict"], "PASS")     # edge is inclusive
        r = c3(late, [record()], tolerance_s=299)
        self.assertEqual(r["verdict"], "FAIL")
        self.assertEqual(entry_reasons(r), [moc.OUTSIDE_WINDOW])
        too_late = state({"ts": "2026-12-06T00:11:00Z"})     # 660 s after
        self.assertEqual(c3(too_late, [record()])["verdict"], "FAIL")
        self.assertEqual(c3(too_late, [record()], tolerance_s=900)["verdict"], "PASS")

    def test_default_tolerance_value(self):
        self.assertEqual(moc.DEFAULT_TOLERANCE_S, 600.0)
        self.assertEqual(c3(state(), [record()])["weekly_report"]["moc_tolerance_s"], 600.0)

    def test_unapproved_states(self):
        for st_name in ("draft", "rejected", "closed"):
            r = c3(state(), [record(state=st_name)])
            self.assertUnreconciled(r, moc.NOT_APPROVED)

    def test_approved_record_without_approver(self):
        self.assertUnreconciled(c3(state(), [record(approvers=[])]), moc.NO_APPROVER)

    def test_approved_after_the_change(self):
        self.assertUnreconciled(c3(state(), [record(approved_at="2026-12-05T13:00:00Z")]),
                                moc.APPROVED_AFTER_CHANGE)

    def test_wrong_record_kind(self):
        rik = record(id="RIK-1", kind="replacement_in_kind")
        self.assertUnreconciled(c3(state({"moc": "RIK-1"}), [rik]), moc.WRONG_KIND)
        st = state({"moc": None, "rik": "MOC-100"})
        self.assertUnreconciled(c3(st, [record()]), moc.WRONG_KIND)

    def test_temporary_record_expired_while_value_still_live(self):
        rec = record(temporary=True, expires="2026-12-05T18:00:00Z", valid_until="2026-12-05T18:00:00Z")
        before = c3(state(), [rec], as_of=datetime(2026, 12, 5, 15, tzinfo=timezone.utc))
        self.assertEqual(before["verdict"], "PASS")
        after = c3(state(), [rec], as_of=datetime(2026, 12, 6, tzinfo=timezone.utc))
        self.assertUnreconciled(after, moc.TEMP_EXPIRED)
        reverted = c3(state(live_sp=90.0), [rec], as_of=datetime(2026, 12, 6, tzinfo=timezone.utc))
        self.assertEqual(reverted["verdict"], "PASS")

    def test_no_register_fails_closed(self):
        r = c3(state(), None)
        self.assertEqual(r["verdict"], "FAIL")
        self.assertEqual(entry_reasons(r), [moc.NO_REGISTER])
        self.assertIsNone(r["weekly_report"]["moc_register_records"])

    def test_register_may_travel_in_the_state_export(self):
        st = state(); st["moc_register"] = [record()]
        self.assertEqual(c3(st, None)["verdict"], "PASS")

    def test_drift_with_no_log_entry(self):
        r = c3(state(log=False), [record()])
        self.assertEqual(r["verdict"], "FAIL")
        self.assertEqual(r["weekly_report"]["drifts"][0]["moc_status"], "UNAPPROVED-NO-LOG")

    def test_approved_change_later_overwritten_without_a_log_entry(self):
        r = c3(state(live_sp=97.0), [record()])   # approved 90 -> 95, but the controller now holds 97
        self.assertEqual(r["verdict"], "FAIL")
        d = r["weekly_report"]["drifts"][0]
        self.assertEqual(d["moc_reasons"], ["live-value-differs-from-last-approved-change"])

    def test_rejected_entry_cannot_be_laundered_by_an_earlier_approved_one(self):
        st = state(); good = dict(st["change_log"][0])
        bad = {"ts": "2026-12-05T13:00:00Z", "source": "10.9.40.77", "tag": "HI_LEVEL_SP",
               "from": 95.0, "to": 98.0, "moc": "MOC-100"}
        st["change_log"] = [good, bad]; st["plc_live"]["tags"]["HI_LEVEL_SP"] = 98.0
        r = c3(st, [record()])
        self.assertEqual(r["verdict"], "FAIL")
        self.assertEqual([e["approved"] for e in r["weekly_report"]["entries"]], [True, False])


class LegacyAndDemoTests(unittest.TestCase):
    def test_v070_check_still_shows_the_flaw_and_is_not_in_run_checks(self):
        st = state({"moc": "MOC-999"})
        self.assertEqual(verify.check_logic_and_setpoint_integrity_v070(st, baseline())["verdict"], "PASS")
        self.assertEqual(c3(st, [record()])["verdict"], "FAIL")
        self.assertNotIn("check_logic_and_setpoint_integrity_v070", [f.__name__ for f in verify.CHECKS])

    def test_demo_register_is_sealed_and_matches_demo_changes(self):
        reg = moc.load_register(verify.CONFIGS / "moc_register.json")
        self.assertTrue(all(r["digest"] == moc.seal(r) for r in reg))
        self.assertTrue(all(r["id"] != "" for r in reg))

    def test_seal_changes_when_content_changes(self):
        a = record(); b = copy.deepcopy(a); b["state"] = "draft"
        self.assertNotEqual(moc.seal(a), moc.seal(b))
        self.assertEqual(moc.seal(a), a["digest"])


if __name__ == "__main__":
    unittest.main()
