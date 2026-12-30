"""Read-only parser for SCADA / ICS historian telemetry CSV exports.

Standard-library only. Supports two common industrial historian CSV layouts:
  1. Wide format (e.g. SWaT / WADI / Ignition / PI Historian exports):
     first column is Timestamp (or time/ts), remaining columns are tag names;
     extracts the latest row (or a chosen row index).
  2. Long/tall format:
     columns (timestamp, tag, value) — extracts the latest value per tag.

Because telemetry CSVs carry tag snapshots rather than controller program code,
logic_fingerprint and firmware default to explicit CSV-snapshot placeholders
unless supplied by the caller.
"""
from __future__ import annotations

import csv
import io
from pathlib import Path

from .common import (
    ParseError,
    build_canonical_baseline,
    build_canonical_state,
    parse_scalar,
)

_TIME_COLS = {"timestamp", "time", "ts", "datetime", "date_time"}
_META_COLS = {"normal/attack", "attack", "label", "status", "controller_id", "site_id"}


def _read_rows(source: str | Path) -> tuple[list[str], list[dict]]:
    if isinstance(source, Path):
        text = source.read_text(encoding="utf-8-sig")
    elif isinstance(source, str):
        text = source
    else:
        raise ParseError(f"unsupported CSV input type: {type(source).__name__}")
    if "\x00" in text:
        raise ParseError("CSV input contains NUL byte")
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if len(lines) < 2:
        raise ParseError("CSV must contain a header row and at least one data row")
    header_row = next(csv.reader(io.StringIO(lines[0])))
    headers = [h.strip() for h in header_row if h is not None]
    if not headers:
        raise ParseError("CSV has no header columns")
    seen_headers: set[str] = set()
    for h in headers:
        key = h.lower()
        if key in seen_headers:
            raise ParseError(f"duplicate CSV column header detected: {h!r}")
        seen_headers.add(key)
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    rows = []
    for raw_row in reader:
        rows.append({k.strip(): (v.strip() if isinstance(v, str) else v)
                     for k, v in raw_row.items() if k is not None})
    if not rows:
        raise ParseError("CSV contains no data rows")
    return headers, rows


def _extract_scada_csv(source: str | Path, *, row_index: int = -1) -> dict:
    headers, rows = _read_rows(source)
    lower_map = {h.lower(): h for h in headers}

    # Long format: timestamp, tag, value
    if {"tag", "value"} <= set(lower_map):
        tag_col = lower_map["tag"]
        val_col = lower_map["value"]
        ts_col = next((lower_map[c] for c in _TIME_COLS if c in lower_map), None)
        tags: dict = {}
        last_ts = None
        for row in rows:
            tname = row.get(tag_col, "").strip()
            if not tname:
                continue
            tags[tname] = parse_scalar(row.get(val_col, ""))
            if ts_col and row.get(ts_col):
                last_ts = row[ts_col]
        if not tags:
            raise ParseError("long-format CSV produced no tags")
        return {"tags": tags, "exported_at": last_ts, "row_count": len(rows)}

    # Wide format: Timestamp, TAG_1, TAG_2, ...
    try:
        chosen = rows[row_index]
    except IndexError:
        raise ParseError(f"row_index {row_index} out of range for {len(rows)} row(s)") from None
    ts_col = next((lower_map[c] for c in _TIME_COLS if c in lower_map), None)
    exported_at = chosen.get(ts_col) if ts_col else None
    tags = {}
    for h in headers:
        if h.lower() in _TIME_COLS or h.lower() in _META_COLS:
            continue
        raw_val = chosen.get(h)
        if raw_val is None or raw_val == "":
            continue
        tags[h] = parse_scalar(raw_val)
    if not tags:
        raise ParseError("wide-format CSV produced no tag columns")
    return {"tags": tags, "exported_at": exported_at, "row_count": len(rows)}


def parse_scada_csv_state(
    source: str | Path,
    *,
    controller_id: str = "SCADA-PLC-1",
    site_id: str = "scada-csv-import",
    firmware: str = "csv-snapshot",
    logic_fingerprint: str = "CSVSNAP0",
    safety_tags: list[str] | None = None,
    row_index: int = -1,
    change_log: list[dict] | None = None,
) -> dict:
    """Parse a SCADA/ICS telemetry CSV into a Cardinal Verifier state export."""
    data = _extract_scada_csv(source, row_index=row_index)
    return build_canonical_state(
        controller_id=controller_id,
        site_id=site_id,
        vendor="SCADA Historian CSV Export",
        label=f"SCADA CSV snapshot ({controller_id})",
        logic_fingerprint=logic_fingerprint,
        firmware=firmware,
        tags=data["tags"],
        safety_relevant_tags=safety_tags,
        exported_at=data["exported_at"],
        change_log=change_log,
    )


def parse_scada_csv_baseline(
    source: str | Path,
    *,
    controller_id: str = "SCADA-PLC-1",
    site_id: str = "scada-csv-import",
    baseline_id: str = "SCADA-CSV-BASELINE",
    firmware: str = "csv-snapshot",
    logic_fingerprint: str = "CSVSNAP0",
    safety_tags: list[str] | None = None,
    row_index: int = 0,
) -> dict:
    """Parse a SCADA/ICS telemetry CSV into a Cardinal Verifier golden baseline."""
    data = _extract_scada_csv(source, row_index=row_index)
    return build_canonical_baseline(
        controller_id=controller_id,
        site_id=site_id,
        plant=f"SCADA CSV Reference Baseline ({controller_id})",
        logic_fingerprint=logic_fingerprint,
        firmware=firmware,
        tags=data["tags"],
        safety_relevant_tags=safety_tags,
        baseline_id=baseline_id,
    )
