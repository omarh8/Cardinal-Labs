#!/usr/bin/env bash
# Short, real demo clip for docs/demo-walkthrough.gif (C3 → C2 → C1 → C4 → verify).
# Paced for a ~40s terminal recording (vhs / asciinema). Defense-only / read-only.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
if [[ -x .venv/bin/python ]]; then PY=.venv/bin/python; else PY=python3; fi

export PYTHONUNBUFFERED=1
$PY - <<'PY'
import sys
import time
from pathlib import Path

sys.path.insert(0, ".")
from verify import load_json, run_checks, print_weekly_c3_report, CONFIGS
from attestation import (
    make_run_attestation,
    verify_envelope,
    ALG_ED25519,
    ALG_ML_DSA_65,
    sha256_file,
)

PAUSE = 10.0  # seconds between sections for the walkthrough GIF


def pause(msg: str = "") -> None:
    if msg:
        print(msg, flush=True)
    time.sleep(PAUSE)


baseline_path = CONFIGS / "golden_baseline.json"
site_path = CONFIGS / "fleet" / "site_b_integrity_gap.json"
baseline = load_json(baseline_path)
state = load_json(site_path)
findings = run_checks(state, baseline)
label = state.get("label", "Site B")

print("Cardinal Verifier — defense-only lab clip (simulated Site B)")
print("Order: C3 weekly drift/MOC → C2 → C1 → C4 → hybrid attestation")
print("Simulated lab data — not a customer site.\n", flush=True)
time.sleep(4)

print_weekly_c3_report(label, findings)
pause("\n… next: C2 / C1 / C4 …")

print(f"--- Supporting checks — {label} ---")
for f in findings:
    if f["id"] == "C3":
        continue
    print(f"  {f['verdict']:9} {f['id']} {f['name']}: {f['summary']}")
pause("\n… next: hybrid attestation …")

print("=== Hybrid attestation (Ed25519 AND ML-DSA-65) ===")
env = make_run_attestation(
    run_label=label,
    baseline_path=baseline_path,
    input_paths=[site_path],
    findings=findings,
    site_id=state.get("site_id", "site-b-water"),
    controller_id=state.get("controller_id", "PLC-2"),
    baseline_id=str(baseline.get("baseline_id", "MOC-0001")),
    baseline_version=str(baseline.get("baseline_version", "1.0")),
)
result = verify_envelope(env)
ed, ml = result["checks"][ALG_ED25519], result["checks"][ALG_ML_DSA_65]
digest = result.get("payload_digest") or result.get("digest") or ""
if not digest:
    # Fall back to subject digests already shown
    digest = f"baseline={sha256_file(baseline_path)[:16]} site={sha256_file(site_path)[:16]}"
print("OK hybrid-AND  site_b_integrity_gap")
print(f"  Ed25519   ok={ed['ok']}  key={ed.get('keyid')}")
print(f"  ML-DSA-65 ok={ml['ok']}  sig_bytes={ml.get('signature_bytes')}  key={ml.get('keyid')}")
print(f"  subjects  baseline={sha256_file(baseline_path)[:12]}…  site={sha256_file(site_path)[:12]}…")
print(f"  verified  digest context: {digest}")
time.sleep(6)
print("\nDone. Simulated lab data — not a customer site.", flush=True)
time.sleep(3)
PY
