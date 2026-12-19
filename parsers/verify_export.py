#!/usr/bin/env python3
"""Verify real industrial export formats (L5X, PLCopen XML, SCADA CSV) with verify.py.

Examples:
    python3 -m parsers.verify_export --format l5x \
        --baseline parsers/examples/example_controller_baseline.L5X \
        --state parsers/examples/example_controller_drifted.L5X

    python3 -m parsers.verify_export --format plcopen \
        --baseline parsers/examples/example_plcopen_baseline.xml \
        --state parsers/examples/example_plcopen_drifted.xml

    python3 -m parsers.verify_export --format scada_csv \
        --baseline parsers/examples/example_scada_baseline.csv \
        --state parsers/examples/example_scada_drifted.csv

Defense-only and read-only: parses exported files in memory and runs verify.run_checks.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import moc  # noqa: E402
import verify  # noqa: E402
from parsers.l5x import parse_l5x_baseline, parse_l5x_state  # noqa: E402
from parsers.plcopen import parse_plcopen_baseline, parse_plcopen_state  # noqa: E402
from parsers.scada_csv import parse_scada_csv_baseline, parse_scada_csv_state  # noqa: E402

PARSERS = {
    "l5x": (parse_l5x_baseline, parse_l5x_state),
    "plcopen": (parse_plcopen_baseline, parse_plcopen_state),
    "scada_csv": (parse_scada_csv_baseline, parse_scada_csv_state),
}


def verify_export_files(
    fmt: str,
    baseline_path: Path,
    state_path: Path,
    moc_register_path: Path | None = None,
) -> dict:
    if fmt not in PARSERS:
        raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(PARSERS)}")
    parse_base, parse_state = PARSERS[fmt]
    if baseline_path.suffix.lower() == ".json":
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    else:
        baseline = parse_base(baseline_path)
    state = parse_state(state_path)
    register = moc.load_register(moc_register_path) if moc_register_path else []
    findings = verify.run_checks(state, baseline, register)
    return {
        "format": fmt,
        "controller_id": state["controller_id"],
        "logic_fingerprint": state["plc_live"]["logic_fingerprint"],
        "verdicts": {f["id"]: f["verdict"] for f in findings},
        "findings": findings,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Parse and verify industrial exports with Cardinal Verifier.")
    ap.add_argument("--format", required=True, choices=tuple(PARSERS))
    ap.add_argument("--baseline", required=True, help="baseline file (same export format or Cardinal .json)")
    ap.add_argument("--state", required=True, help="live/exported state file to verify")
    ap.add_argument("--moc-register", default=None, help="optional MOC register JSON file")
    ap.add_argument("--json", action="store_true", help="print full JSON result")
    a = ap.parse_args(argv)
    res = verify_export_files(
        a.format,
        Path(a.baseline),
        Path(a.state),
        Path(a.moc_register) if a.moc_register else None,
    )
    if a.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(f"[{res['format']}] controller={res['controller_id']} logic_fp={res['logic_fingerprint']}")
        for f in res["findings"]:
            print(f"  {f['id']} {f['verdict']:8s} — {f['summary']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
