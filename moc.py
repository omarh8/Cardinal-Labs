"""MOC reconciliation for the Cardinal Verifier's C3 check (added in v0.7.1-defense).

Defense-only and read-only: this module only reads exported data (a controller
state export, a golden baseline and a machine-readable MOC register) and
returns decisions. It sends nothing to any device or network.

A change-log entry counts as *reconciled* only when it resolves to a real
record in the MOC register that

  1. exists, and whose stored seal (the "digest" field) still matches the
     record's content;
  2. is in state "approved", names at least one approver, and was approved no
     later than the change (clock tolerance applies);
  3. is of the right kind: a "moc" reference must resolve to a "moc" record, a
     "rik" (replacement-in-kind) reference to a "replacement_in_kind" record;
  4. has a validity window that contains the entry's timestamp (clock
     tolerance applies to both edges);
  5. scopes the same asset (controller) and the same object (tag, logic,
     firmware or hardware) that the entry changed, with a target that admits
     the new value ({value}, {min,max}, {digest}, {version} or {any: true});
  6. lists the entry's source host among its permitted origins; and
  7. if temporary, has not expired while the changed value is still live.

Reasons are machine-readable codes; the weekly report prints them so that an
operator can see why an entry or a drift stayed unreconciled.
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Controller clocks drift against the MOC system's clock. 600 s was the setting
# that scored best on the synthetic Cardinal-Bench v1 data (see
# benchmark/results/results-v1-verifier-0.7.1.md); override it per site.
DEFAULT_TOLERANCE_S = 600.0

LOGIC_TAGS = ("logic", "logic_fingerprint", "logic_crc")

# Reason codes
NO_REFERENCE = "no-reference"
NO_REGISTER = "no-moc-register-supplied"
UNKNOWN_REFERENCE = "unknown-reference"
DIGEST_MISMATCH = "record-digest-mismatch"
NOT_APPROVED = "record-not-approved"
NO_APPROVER = "record-has-no-approver"
APPROVED_AFTER_CHANGE = "approved-after-change"
WRONG_KIND = "reference-resolves-to-wrong-record-kind"
OUTSIDE_WINDOW = "outside-validity-window"
WRONG_ASSET = "asset-not-in-scope"
WRONG_OBJECT = "object-not-in-scope"
VALUE_NOT_ADMITTED = "value-not-admitted-by-scope-target"
ORIGIN_NOT_PERMITTED = "source-not-a-permitted-origin"
TEMP_EXPIRED = "temporary-record-expired-value-still-live"
BAD_TIMESTAMP = "unparseable-timestamp"


def parse_ts(value) -> datetime | None:
    """ISO-8601 to an aware datetime; a timestamp without a zone is read as UTC."""
    if not isinstance(value, str) or not value:
        return None
    s = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def seal(record: dict) -> str:
    """Seal of a register record: sha256 over its other fields, sorted keys, compact JSON."""
    body = {k: v for k, v in record.items() if k != "digest"}
    return "sha256:" + hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def object_ref(tag: str) -> tuple[str, str]:
    """(object_type, object_id) that a change-log tag refers to."""
    if tag in LOGIC_TAGS:
        return "logic", "logic_fingerprint"
    if tag == "firmware":
        return "firmware", "firmware"
    if tag == "module_serial":
        return "hardware", "module_serial"
    return "tag", tag


def live_value(state: dict, tag: str):
    live = state.get("plc_live", {})
    otype, oid = object_ref(tag)
    if otype == "logic":
        return live.get("logic_fingerprint") or live.get("logic_crc")
    if otype in ("firmware", "hardware"):
        return live.get(oid)
    return live.get("tags", {}).get(oid)


def target_admits(target: dict, value) -> bool:
    if not isinstance(target, dict):
        return False
    if target.get("any") is True:
        return True
    for key in ("value", "digest", "version"):
        if key in target:
            return value == target[key]
    if "min" in target or "max" in target:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        return target.get("min", float("-inf")) <= value <= target.get("max", float("inf"))
    return False


def index_register(register) -> dict:
    return {r.get("id"): r for r in (register or []) if isinstance(r, dict)}


def _check_record(entry: dict, rec: dict, ref_field: str, asset, ts: datetime,
                  tol: timedelta) -> list[str]:
    reasons: list[str] = []
    if rec.get("digest") is not None and rec["digest"] != seal(rec):
        reasons.append(DIGEST_MISMATCH)
    if rec.get("state") != "approved":
        reasons.append(NOT_APPROVED)
    if not rec.get("approvers"):
        reasons.append(NO_APPROVER)
    approved_at = parse_ts(rec.get("approved_at"))
    if approved_at is not None and approved_at > ts + tol:
        reasons.append(APPROVED_AFTER_CHANGE)
    want_kind = "replacement_in_kind" if ref_field == "rik" else "moc"
    if rec.get("kind", "moc") != want_kind:
        reasons.append(WRONG_KIND)
    vf, vu = parse_ts(rec.get("valid_from")), parse_ts(rec.get("valid_until"))
    if (rec.get("valid_from") and vf is None) or (rec.get("valid_until") and vu is None):
        reasons.append(BAD_TIMESTAMP)
    elif (vf and ts < vf - tol) or (vu and ts > vu + tol):
        reasons.append(OUTSIDE_WINDOW)
    otype, oid = object_ref(entry.get("tag", ""))
    scope = rec.get("scope") or []
    same_asset = [s for s in scope if s.get("asset") == asset]
    if not same_asset:
        reasons.append(WRONG_ASSET)
    else:
        same_obj = [s for s in same_asset
                    if s.get("object_type") == otype and s.get("object_id") == oid]
        if not same_obj:
            reasons.append(WRONG_OBJECT)
        elif not any(target_admits(s.get("target"), entry.get("to")) for s in same_obj):
            reasons.append(VALUE_NOT_ADMITTED)
    if entry.get("source") not in (rec.get("permitted_origins") or []):
        reasons.append(ORIGIN_NOT_PERMITTED)
    return reasons


def decide_entry(entry: dict, index: dict | None, asset, *, tolerance_s: float,
                 as_of: datetime | None = None, live: dict | None = None) -> dict:
    """Decide one change-log entry. Returns {approved, reasons, refs}.

    index is None when no register was supplied (fail closed for any entry that
    cites a reference). live maps nothing here; the caller passes the current
    live value of the entry's object as live={"value": ...} for the
    temporary-record rule.
    """
    refs = [(f, entry[f]) for f in ("moc", "rik") if entry.get(f)]
    if not refs:
        return {"approved": False, "reasons": [NO_REFERENCE], "refs": []}
    if index is None:
        return {"approved": False, "reasons": [NO_REGISTER], "refs": [r for _, r in refs]}
    ts = parse_ts(entry.get("ts"))
    if ts is None:
        return {"approved": False, "reasons": [BAD_TIMESTAMP], "refs": [r for _, r in refs]}
    tol = timedelta(seconds=tolerance_s)
    reasons: list[str] = []
    for field, ref in refs:
        rec = index.get(ref)
        if rec is None:
            reasons.append(f"{UNKNOWN_REFERENCE}:{ref}")
            continue
        rr = _check_record(entry, rec, field, asset, ts, tol)
        reasons += [f"{r}:{ref}" if len(refs) > 1 else r for r in rr]
        if not rr and rec.get("temporary") and rec.get("expires") and as_of is not None:
            exp = parse_ts(rec["expires"])
            if exp is not None and as_of > exp + tol and live is not None \
                    and live.get("value") == entry.get("to"):
                reasons.append(TEMP_EXPIRED)
    return {"approved": not reasons, "reasons": reasons, "refs": [r for _, r in refs]}


def reconcile(state: dict, baseline: dict, register, *, tolerance_s: float = DEFAULT_TOLERANCE_S,
              as_of: datetime | None = None) -> dict:
    """Decide every change-log entry of a state export against the register.

    Returns {"entries": [...], "tolerance_s": ..., "register_records": n}; each
    entry is {ts, tag, from, to, source, ref, approved, reasons}.
    """
    index = index_register(register) if register is not None else None
    asset = state.get("controller_id") or baseline.get("controller_id")
    out = []
    for e in state.get("change_log", []):
        d = decide_entry(e, index, asset, tolerance_s=tolerance_s, as_of=as_of,
                         live={"value": live_value(state, e.get("tag", ""))})
        out.append({"ts": e.get("ts"), "tag": e.get("tag"), "from": e.get("from"),
                    "to": e.get("to"), "source": e.get("source"),
                    "ref": e.get("moc") or e.get("rik"),
                    "approved": d["approved"], "reasons": d["reasons"]})
    return {"entries": out, "tolerance_s": tolerance_s,
            "register_records": None if index is None else len(index)}


def drift_status(item: str, live_val, entries: list[dict]) -> dict:
    """Reconcile one drift from the golden baseline with the decided entries.

    The drift is reconciled only if the most recent change-log entry for that
    object was approved AND left the object at its current live value. An
    approved change that was later overwritten by something unlogged therefore
    does not explain the drift.
    """
    def key(e):
        return parse_ts(e["ts"]) or datetime.min.replace(tzinfo=timezone.utc)
    mine = sorted((e for e in entries if object_ref(e["tag"] or "")[1] == object_ref(item)[1]
                   and object_ref(e["tag"] or "")[0] == object_ref(item)[0]), key=key)
    if not mine:
        return {"reconciled": False, "entry": None, "reasons": ["no-change-log-entry"]}
    last = mine[-1]
    if not last["approved"]:
        return {"reconciled": False, "entry": last, "reasons": list(last["reasons"])}
    if last["to"] != live_val:
        return {"reconciled": False, "entry": last,
                "reasons": ["live-value-differs-from-last-approved-change"]}
    return {"reconciled": True, "entry": last, "reasons": []}


def load_register(path) -> list[dict]:
    doc = json.loads(Path(path).read_text())
    return doc["records"] if isinstance(doc, dict) else doc


def main(argv=None) -> int:
    """python3 moc.py seal FILE  - recompute the seal of every record in a register file."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 2 or argv[0] not in ("seal", "check"):
        print(main.__doc__)
        return 2
    path = Path(argv[1])
    doc = json.loads(path.read_text())
    recs = doc["records"] if isinstance(doc, dict) else doc
    bad = [r["id"] for r in recs if r.get("digest") != seal(r)]
    if argv[0] == "check":
        print("seals ok" if not bad else f"seal mismatch: {', '.join(bad)}")
        return 0 if not bad else 1
    for r in recs:
        r["digest"] = seal(r)
    path.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"sealed {len(recs)} record(s) in {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
