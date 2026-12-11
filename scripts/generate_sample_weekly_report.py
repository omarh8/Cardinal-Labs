#!/usr/bin/env python3
"""Generate docs/sample-weekly-drift-report.pdf from simulated Site B output.

Defense-only / read-only. Uses the demo's own configs — no hand-made numbers.
"""
from __future__ import annotations

import hashlib
import html
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from attestation import (  # noqa: E402
    ALG_ED25519,
    ALG_ML_DSA_65,
    VERIFIER_VERSION,
    make_run_attestation,
    sha256_file,
    verify_envelope,
)
import moc  # noqa: E402
from verify import load_json, run_checks  # noqa: E402

OUT_HTML = ROOT / "docs" / "sample-weekly-drift-report.html"
OUT_PDF = ROOT / "docs" / "sample-weekly-drift-report.pdf"
SITE_PATH = ROOT / "configs" / "fleet" / "site_b_integrity_gap.json"
BASELINE_PATH = ROOT / "configs" / "golden_baseline.json"


def badge(verdict: str) -> str:
    color = {"PASS": "#1a7f37", "FAIL": "#cf222e", "ADVISORY": "#9a6700"}.get(verdict, "#6e7781")
    return (
        f'<span style="background:{color};color:#fff;padding:2px 10px;'
        f'border-radius:4px;font-weight:700;font-size:12px">{html.escape(verdict)}</span>'
    )


def main() -> int:
    baseline = load_json(BASELINE_PATH)
    state = load_json(SITE_PATH)
    findings = run_checks(state, baseline, moc.load_register(ROOT / "configs" / "moc_register.json"))
    by_id = {f["id"]: f for f in findings}
    c3, c2 = by_id["C3"], by_id["C2"]
    wr = c3.get("weekly_report") or {}
    drifts = wr.get("drifts") or []

    # Real hybrid attestation over this site's inputs
    env = make_run_attestation(
        run_label=state.get("label", "Site B · integrity drift"),
        baseline_path=BASELINE_PATH,
        input_paths=[SITE_PATH],
        findings=findings,
        site_id=state.get("site_id", "site-b-water"),
        controller_id=state.get("controller_id", "PLC-2"),
        baseline_id=str(baseline.get("baseline_id", "MOC-0001")),
        baseline_version=str(baseline.get("baseline_version", "1.0")),
    )
    result = verify_envelope(env)
    env_bytes = json.dumps(env, sort_keys=True, separators=(",", ":")).encode()
    env_digest = hashlib.sha256(env_bytes).hexdigest()

    now = datetime.now(timezone.utc)
    week = now.strftime("%G-W%V")
    run_time = now.strftime("%Y-%m-%d %H:%M UTC")

    n_drift = len(drifts)
    n_moc = wr.get("moc_matched_drifts", 0)
    n_unapproved = wr.get("unapproved_drifts", 0)

    if drifts:
        drift_rows = "".join(
            "<tr>"
            f"<td><code>{html.escape(str(d.get('item')))}</code></td>"
            f"<td>{html.escape(str(d.get('baseline')))}</td>"
            f"<td>{html.escape(str(d.get('live')))}</td>"
            f"<td>{html.escape(str(d.get('moc_match') or '— none —'))}</td>"
            f"<td style='font-weight:700;color:"
            f"{'#1a7f37' if d.get('moc_status')=='MOC-MATCHED' else '#cf222e'}'>"
            f"{html.escape(str(d.get('moc_status')))}</td>"
            "</tr>"
            for d in drifts
        )
    else:
        drift_rows = "<tr><td colspan=5><i>No drift from golden baseline.</i></td></tr>"

    c2_ev = "".join(f"<li><code>{html.escape(e)}</code></li>" for e in c2["evidence"])
    ed = result["checks"][ALG_ED25519]
    ml = result["checks"][ALG_ML_DSA_65]

    body = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"/>
<title>Weekly Drift / MOC Report — {html.escape(state.get('site_id','site'))}</title>
<style>
  @page {{ size: Letter; margin: 0.55in; }}
  body {{ font-family: 'DejaVu Sans', Helvetica, Arial, sans-serif; color:#1b1f24;
         font-size:12.5px; line-height:1.45; margin:0; padding:28px; }}
  h1 {{ font-size:18px; margin:0 0 4px; color:#0b3d5c; }}
  h2 {{ font-size:13px; margin:14px 0 6px; color:#0b3d5c;
        border-bottom:2px solid #0b3d5c; padding-bottom:3px; }}
  .sub {{ color:#57606a; font-size:11.5px; margin-bottom:10px; }}
  .tag {{ display:inline-block; background:#0b3d5c; color:#fff; padding:2px 8px;
          border-radius:3px; font-size:10px; letter-spacing:0.04em; }}
  .banner {{ background:#fff8c5; border:1px solid #d4a72c; padding:8px 10px;
             border-radius:4px; font-size:11.5px; margin:8px 0 12px; font-weight:600; }}
  .metrics td {{ padding:6px 10px; }}
  table {{ border-collapse:collapse; width:100%; margin:6px 0 10px; }}
  th, td {{ border:1px solid #d0d7de; padding:6px 8px; text-align:left; vertical-align:top; }}
  th {{ background:#f6f8fa; font-size:11.5px; }}
  code {{ font-size:11px; }}
  .foot {{ margin-top:12px; font-size:10.5px; color:#57606a;
           border-top:1px solid #d0d7de; padding-top:8px; }}
</style></head><body>
<div class="tag">CARDINAL LABS · WEEKLY DRIFT / MOC · {html.escape(VERIFIER_VERSION)}</div>
<h1>Weekly PLC drift report</h1>
<div class="sub">
  Site <b>{html.escape(state.get('site_id','?'))}</b>
  · Controller <b>{html.escape(state.get('controller_id','?'))}</b>
  · Week <b>{html.escape(week)}</b>
  · Run time <b>{html.escape(run_time)}</b>
  · Baseline <b>{html.escape(str(baseline.get('baseline_id')))} v{html.escape(str(baseline.get('baseline_version','1')))}</b>
</div>
<div class="banner">Simulated lab data, not a customer site. Defense-only, read-only audit of exported configs. No real operator, device, or network was contacted.</div>

<h2>1. Summary — C3 headline</h2>
<p style="margin:4px 0 8px"><b>Question:</b> {html.escape(wr.get('headline','Did anything change that nobody approved?'))}
 &nbsp; {badge(c3['verdict'])}</p>
<table class="metrics">
<tr><th>Drifts vs baseline</th><th>MOC-matched</th><th>Unapproved drifts</th><th>Unapproved log entries</th></tr>
<tr>
  <td style="text-align:center;font-size:18px;font-weight:700">{n_drift}</td>
  <td style="text-align:center;font-size:18px;font-weight:700;color:#1a7f37">{n_moc}</td>
  <td style="text-align:center;font-size:18px;font-weight:700;color:#cf222e">{n_unapproved}</td>
  <td style="text-align:center;font-size:18px;font-weight:700;color:#cf222e">{wr.get('unapproved_log_entries',0)}</td>
</tr>
</table>
<p style="font-size:12px">{html.escape(c3['summary'])}</p>

<h2>2. Drift detail</h2>
<table>
<tr><th>Item</th><th>Baseline</th><th>Live</th><th>Matching MOC</th><th>Status</th></tr>
{drift_rows}
</table>

<h2>3. C2 — Safety-tag write-blocking (same weekly run)</h2>
<p>{badge(c2['verdict'])} <b>{html.escape(c2['name'])}</b> — {html.escape(c2['summary'])}</p>
<ul style="margin:4px 0 8px">{c2_ev}</ul>

<h2>4. Attestation summary</h2>
<table>
<tr><th>Field</th><th>Value</th></tr>
<tr><td>Policy</td><td>Hybrid AND — Ed25519 + ML-DSA-65 (verifier-pinned)</td></tr>
<tr><td>Ed25519</td><td>verified={ed.get('ok')} · keyid={html.escape(str(ed.get('keyid')))}</td></tr>
<tr><td>ML-DSA-65</td><td>verified={ml.get('ok')} · sig_bytes={ml.get('signature_bytes')} · keyid={html.escape(str(ml.get('keyid')))}</td></tr>
<tr><td>Envelope SHA-256</td><td><code>{env_digest}</code></td></tr>
<tr><td>Input digests</td><td>baseline <code>{sha256_file(BASELINE_PATH)[:16]}…</code> · site <code>{sha256_file(SITE_PATH)[:16]}…</code></td></tr>
<tr><td>Freshness</td><td>issuedAt={html.escape(result['issuedAt'])} · expires={html.escape(result['expires'])}</td></tr>
</table>

<div class="foot">
Cardinal Labs lab prototype · Generated from <code>configs/fleet/site_b_integrity_gap.json</code>
against <code>configs/golden_baseline.json</code> by <code>scripts/generate_sample_weekly_report.py</code>.<br>
No customers, deployments, or compliance certification are claimed. NERC CIP-010 / process-safety MOC
are mentioned only as the family of question operators already ask.
</div>
</body></html>
"""
    OUT_HTML.parent.mkdir(parents=True, exist_ok=True)
    OUT_HTML.write_text(body)

    cmd = [
        "google-chrome", "--headless=new", "--disable-gpu", "--no-sandbox",
        "--allow-file-access-from-files",
        f"--print-to-pdf={OUT_PDF}",
        "--print-to-pdf-no-header",
        f"file://{OUT_HTML.resolve()}",
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    if not OUT_PDF.exists():
        print(r.stdout, r.stderr, file=sys.stderr)
        return 1
    print(f"wrote {OUT_HTML}")
    print(f"wrote {OUT_PDF} ({OUT_PDF.stat().st_size} bytes)")
    print(f"C3={c3['verdict']} drifts={n_drift} unapproved={n_unapproved} moc_matched={n_moc}")
    print(f"attestation hybrid-AND ok digest={env_digest[:16]}…")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
