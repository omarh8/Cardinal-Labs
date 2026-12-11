"""Reference implementation of check C7 (paper Appendix L) on top of C3 drift.

This is the Appendix L predicate written by the same authors as the
benchmark generator. Its results on Cardinal-Bench are a consistency check
of the generator against Appendix L, not an independent evaluation.

For every change-log entry, C7 passes only if the reference (moc, or rik for
a replacement in kind) resolves to a record in the register; the record is
approved; the entry time lies in the record's validity window (with an
optional tolerance for clock offset); the (asset, object) pair is in the
record's scope; the new value matches the scoped target; and the source is a
permitted origin. A temporary record that has expired at evaluation time
fails if the object still holds the temporarily approved value. Every drift
from the golden baseline must be explained by the latest passing entry for
that object whose new value equals the live value (baselines as
derivations, Appendix L.3). The integrity-monitor clause of C3 is kept.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

POLL_BOUND_SECONDS = 60


def parse_ts(s: str) -> datetime:
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def object_type(tag: str) -> str:
    if tag in ("logic", "logic_fingerprint", "logic_crc"):
        return "logic"
    if tag == "firmware":
        return "firmware"
    if tag == "module_serial":
        return "hardware"
    return "tag"


def norm_tag(tag: str) -> str:
    return "logic_fingerprint" if object_type(tag) == "logic" else tag


def target_ok(target: dict, value) -> bool:
    if target.get("any"):
        return True
    if "value" in target:
        return value == target["value"]
    if "digest" in target:
        return value == target["digest"]
    if "version" in target:
        return value == target["version"]
    if "min" in target or "max" in target:
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            return False
        return target.get("min", float("-inf")) <= value <= target.get("max", float("inf"))
    return False


def decide_entry(entry: dict, register: dict, asset: str, tolerance_s: float = 0.0) -> tuple[bool, list[str], dict | None]:
    ref = entry.get("moc") or entry.get("rik")
    if not ref:
        return False, ["no-reference"], None
    rec = register.get(ref)
    if rec is None:
        return False, ["unresolved-reference"], None
    failed = []
    if rec.get("state") != "approved":
        failed.append(f"record-state-{rec.get('state')}")
    if entry.get("rik") and rec.get("kind") != "replacement_in_kind":
        failed.append("rik-reference-not-rik-record")
    ts = parse_ts(entry["ts"])
    tol = timedelta(seconds=tolerance_s)
    vf = parse_ts(rec["valid_from"]) if rec.get("valid_from") else None
    vu = parse_ts(rec["valid_until"]) if rec.get("valid_until") else None
    if (vf and ts < vf - tol) or (vu and ts > vu + tol):
        failed.append("outside-validity-window")
    tag = norm_tag(entry.get("tag", ""))
    otype = object_type(tag)
    scoped = [s for s in rec.get("scope", [])
              if s.get("asset") == asset and s.get("object_type") == otype and s.get("object_id") == tag]
    if not scoped:
        failed.append("object-not-in-scope")
    elif not any(target_ok(s.get("target", {}), entry.get("to")) for s in scoped):
        failed.append("value-outside-scoped-target")
    if entry.get("source") not in (rec.get("permitted_origins") or []):
        failed.append("origin-not-permitted")
    return (not failed), failed, rec


def live_value(state: dict, tag: str):
    live = state.get("plc_live", {})
    t = norm_tag(tag)
    if t == "logic_fingerprint":
        return live.get("logic_fingerprint") or live.get("logic_crc")
    if t in ("firmware", "module_serial"):
        return live.get(t)
    return live.get("tags", {}).get(t)


def check_c3_c7(state: dict, baseline: dict, register_list: list[dict], eval_time: datetime,
                tolerance_s: float = 0.0) -> dict:
    register = {r["id"]: r for r in register_list}
    asset = state.get("controller_id") or baseline.get("controller_id")
    entries = []
    for e in state.get("change_log", []):
        ok, failed, rec = decide_entry(e, register, asset, tolerance_s)
        if ok and rec and rec.get("temporary") and rec.get("expires"):
            if eval_time > parse_ts(rec["expires"]) + timedelta(seconds=tolerance_s):
                if live_value(state, e["tag"]) == e.get("to"):
                    ok, failed = False, ["temporary-expired-not-reverted"]
        entries.append({"ts": e.get("ts"), "tag": e.get("tag"), "approved": ok, "failed": failed})

    live = state.get("plc_live", {})
    drifts = []
    lf = live.get("logic_fingerprint") or live.get("logic_crc")
    if lf != baseline.get("logic_fingerprint"):
        drifts.append(("logic_fingerprint", lf))
    if live.get("firmware") != baseline.get("firmware"):
        drifts.append(("firmware", live.get("firmware")))
    for k, v in baseline.get("tags", {}).items():
        if live.get("tags", {}).get(k) != v:
            drifts.append((k, live.get("tags", {}).get(k)))
    drift_status = []
    for item, value in drifts:
        cands = [x for x, e in zip(entries, state.get("change_log", []))
                 if norm_tag(e.get("tag", "")) == item and e.get("to") == value]
        cands.sort(key=lambda x: x["ts"])
        reconciled = bool(cands) and cands[-1]["approved"]
        drift_status.append({"item": item, "live": value, "reconciled": reconciled})

    m = state.get("integrity_monitor", {})
    monitor_ok = bool(m.get("enabled")) and m.get("poll_seconds", 9999) <= POLL_BOUND_SECONDS
    ok = monitor_ok and all(x["approved"] for x in entries) and all(d["reconciled"] for d in drift_status)
    return {"id": "C3+C7-ref", "verdict": "PASS" if ok else "FAIL", "entries": entries,
            "drifts": drift_status, "monitor_ok": monitor_ok}
