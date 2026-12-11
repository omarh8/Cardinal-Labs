#!/usr/bin/env python3
"""Cardinal Verifier — narrated end-to-end demo (defense-only, read-only).

One command tells the whole story on SIMULATED lab data:

  1. Baseline     — a simulated PLC snapshot matches the approved golden
                    baseline (MOC-0001); C3 passes.
  2. Change       — a simulated week later, the snapshot shows three changes:
                    an approved change (with an MOC) plus an unauthorized
                    setpoint change and an unauthorized logic change (no MOC).
                    Nothing is written to any device:
                    the "change" is a second JSON snapshot.
  3. Detect       — C3 finds every drift and reconciles each one against
                    the MOC log; unapproved drift fails the weekly check.
  4. Attest       — the run is packaged as an in-toto v1 statement (JCS +
                    DSSE PAE) and dual-signed Ed25519 AND ML-DSA-65.
  5. Tamper       — a forged "PASS" record, a stripped post-quantum
                    signature, and an edited input file are all rejected.

Usage:
  ./demo                 # paced, colored narration (video-ready)
  ./demo --fast          # no pauses (CI / tests)
  ./demo --no-color      # plain text
  ./demo --width 50      # wrap narration for narrow / vertical terminals
  ./demo --video         # one story beat per screen (for recordings)
  ./demo --timeline t.json  # write story-beat timestamps (for video captions)

No network traffic, no device sessions, no exploit code. Simulated data only.
"""
from __future__ import annotations

import argparse
import base64
import copy
import html
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import TextIO
import re

_ANSI = re.compile(r"\x1b\[[0-9;]*m")

from attestation import (
    ALG_ED25519,
    ALG_ML_DSA_65,
    AttestationError,
    REQUIRED_ALGS,
    jcs_dumps,
    make_run_attestation,
    sha256_file,
    verify_envelope,
)
import moc
from verify import CONFIGS, REPORTS, load_json, run_checks

DEMO_DIR = REPORTS / "demo"
SIM_TAG = "SIMULATED"

# The simulated events of the story. Fixed values keep the demo repeatable.
APPROVED_CHANGE = {
    "ts": "2026-12-03T10:15:00", "source": "10.10.20.5", "tag": "PUMP_STOP_SP",
    "from": 80.0, "to": 78.0, "moc": "MOC-0042",
}
UNAUTHORIZED_SETPOINT = {
    "ts": "2026-12-06T02:14:09", "source": "10.10.40.77", "tag": "HI_LEVEL_SP",
    "from": 90.0, "to": 98.0, "moc": None,
}
UNAUTHORIZED_LOGIC_FP = "7E3A19C2"


# ── Story data (pure functions, unit-tested) ─────────────────────────

def baseline_snapshot(baseline: dict) -> dict:
    """Week 0: a simulated controller snapshot that matches the baseline."""
    state = load_json(CONFIGS / "fleet" / "site_c_ok.json")
    state = copy.deepcopy(state)
    state["label"] = "Demo site · week 0 (simulated)"
    state["simulated"] = True
    state["site_id"] = "demo-water-01"
    state["controller_id"] = "PLC-1"
    state["plc_live"]["logic_fingerprint"] = baseline["logic_fingerprint"]
    state["plc_live"]["logic_crc"] = baseline["logic_fingerprint"]
    state["plc_live"]["tags"] = dict(baseline["tags"])
    state["change_log"] = []
    # The simulated MOC system's register travels with the snapshot; C3 reconciles against it.
    state["moc_register"] = moc.load_register(CONFIGS / "moc_register.json")
    return state


def changed_snapshot(week0: dict) -> dict:
    """Week 1: one approved change (with MOC) + two unauthorized changes (setpoint + logic)."""
    state = copy.deepcopy(week0)
    state["label"] = "Demo site · week 1 (simulated)"
    tags = state["plc_live"]["tags"]
    tags[APPROVED_CHANGE["tag"]] = APPROVED_CHANGE["to"]
    tags[UNAUTHORIZED_SETPOINT["tag"]] = UNAUTHORIZED_SETPOINT["to"]
    state["plc_live"]["logic_fingerprint"] = UNAUTHORIZED_LOGIC_FP
    state["plc_live"]["logic_crc"] = UNAUTHORIZED_LOGIC_FP
    state["change_log"] = [
        dict(APPROVED_CHANGE),
        dict(UNAUTHORIZED_SETPOINT),
        {"ts": "2026-12-06T02:14:31", "source": "10.10.40.77", "tag": "logic",
         "from": week0["plc_live"]["logic_fingerprint"], "to": UNAUTHORIZED_LOGIC_FP,
         "moc": None},
    ]
    return state


def definitive_coverage(findings: list[dict]) -> tuple[int, int]:
    """Checks with a definitive PASS/FAIL verdict vs all checks run."""
    definitive = sum(1 for f in findings if f["verdict"] in ("PASS", "FAIL"))
    return definitive, len(findings)


def forge_pass_verdict(envelope: dict) -> dict:
    """Return a copy whose payload claims C3 PASS, without re-signing."""
    env = copy.deepcopy(envelope)
    body = json.loads(base64.b64decode(env["payload"]))
    for check in body["predicate"]["checks"]:
        if check["id"] == "C3":
            check["verdict"] = "PASS"
            check["summary"] = "No unapproved drift"
    env["payload"] = base64.b64encode(jcs_dumps(body)).decode("ascii")
    return env


def strip_pq_signature(envelope: dict) -> dict:
    """Return a copy with the ML-DSA-65 signature removed (downgrade)."""
    env = copy.deepcopy(envelope)
    env["signatures"] = [s for s in env["signatures"] if s.get("alg") != ALG_ML_DSA_65]
    env.setdefault("signaturePolicy", {})["required"] = [ALG_ED25519]
    return env


def check_subject_digests(envelope: dict, files: dict[str, Path]) -> list[tuple[str, bool]]:
    """Compare signed subject digests with the files on disk."""
    statement = json.loads(base64.b64decode(envelope["payload"]))
    out = []
    for sub in statement["subject"]:
        path = files.get(sub["name"])
        ok = path is not None and path.exists() and sha256_file(path) == sub["digest"]["sha256"]
        out.append((sub["name"], ok))
    return out


def try_verify(envelope: dict) -> tuple[bool, str]:
    try:
        verify_envelope(envelope)
        return True, "verified"
    except AttestationError as e:
        return False, str(e) or e.__class__.__name__


# ── Narration ────────────────────────────────────────────────────────

class Narrator:
    CODES = {
        "bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33",
        "blue": "34", "magenta": "35", "cyan": "36", "white": "37",
        "bred": "1;31", "bgreen": "1;32", "byellow": "1;33", "bcyan": "1;36",
        "inv_red": "1;97;41", "inv_green": "1;97;42", "inv_blue": "1;97;44",
    }

    def __init__(self, out: TextIO, color: bool, pace: float, width: int | None = None,
                 timeline: list | None = None, clear_steps: bool = False):
        self.clear_steps = clear_steps
        self.out = out
        self.color = color
        self.pace = pace
        self.width = width
        self.timeline = timeline
        self.t0 = time.monotonic()

    def mark(self, event: str) -> None:
        """Record when a story beat starts (used to time video captions)."""
        if self.timeline is not None:
            self.timeline.append({"event": event, "t": round(time.monotonic() - self.t0, 3)})

    def c(self, text: str, style: str) -> str:
        if not self.color:
            return text
        return f"\033[{self.CODES[style]}m{text}\033[0m"

    def wait(self, seconds: float) -> None:
        if self.pace > 0:
            self.out.flush()
            time.sleep(seconds * self.pace)

    def line(self, text: str = "", delay: float = 0.25) -> None:
        for part in wrap_ansi(text, self.width):
            print(part, file=self.out, flush=True)
        self.wait(delay)

    def rule(self) -> str:
        return self.c("━" * min(64, self.width or 64), "dim")

    def header(self) -> None:
        self.line(self.c("CARDINAL VERIFIER", "bcyan") + self.c("  ·  defense-only · read-only · simulated lab data", "dim"), 0.0)

    def step(self, n: int, total: int, title: str) -> None:
        if self.clear_steps:
            # Video mode: one story beat per screen.
            print("\033[H\033[2J", end="", file=self.out, flush=True)
            self.header()
        self.line("")
        self.line(self.c(f" STEP {n}/{total} ", "inv_blue") + " " + self.c(title, "bold"), 0.6)

    def ok(self, text: str, delay: float = 0.35) -> None:
        self.line("  " + self.c("✔", "bgreen") + " " + text, delay)

    def bad(self, text: str, delay: float = 0.35) -> None:
        self.line("  " + self.c("✘", "bred") + " " + text, delay)

    def reject(self, accepted: bool, why: str, delay: float = 0.9) -> None:
        if accepted:
            self.bad(self.c("ACCEPTED (unexpected)", "bred"), delay)
        else:
            self.ok(self.c("REJECTED", "bgreen") + " — " + why, delay)

    def info(self, text: str, delay: float = 0.25) -> None:
        self.line("  " + self.c("·", "cyan") + " " + text, delay)


def visible_len(text: str) -> int:
    return len(_ANSI.sub("", text))


def wrap_ansi(text: str, width: int | None, indent: str = "    ") -> list[str]:
    """Word-wrap a line that may contain ANSI color codes (visible width)."""
    if not width or visible_len(text) <= width:
        return [text]
    lead = len(text) - len(text.lstrip(" "))
    words = text[lead:].split(" ")
    lines, cur = [], " " * lead
    for w in words:
        sep = "" if cur.strip() == "" else " "
        if cur.strip() and visible_len(cur) + len(sep) + visible_len(w) > width:
            lines.append(cur.rstrip(" "))
            cur = indent + w
        else:
            cur += sep + w
    lines.append(cur)
    return lines


def plural(k: int, word: str) -> str:
    return f"{k} {word}" + ("" if k == 1 else "s")


def verdict_style(v: str) -> str:
    return {"PASS": "bgreen", "FAIL": "bred", "ADVISORY": "byellow"}.get(v, "white")


# ── HTML report ─────────────────────────────────────────────────────

def render_html(result: dict) -> str:
    e = html.escape
    rows = []
    for d in result["drifts"]:
        approved = d["moc_status"] == "MOC-MATCHED"
        status = f"Approved · {d['moc_match']}" if approved else "UNAPPROVED · no MOC"
        rows.append(
            f"<tr class='{'ok' if approved else 'bad'}'><td>{e(str(d['item']))}</td>"
            f"<td>{e(str(d['baseline']))}</td><td>{e(str(d['live']))}</td>"
            f"<td>{e(status)}</td><td>{e(str(d.get('change_source') or '—'))}</td></tr>"
        )
    checks = "".join(
        f"<tr><td><b>{e(f['id'])}</b></td><td>{e(f['name'])}</td>"
        f"<td><span class='v {e(f['verdict'])}'>{e(f['verdict'])}</span></td></tr>"
        for f in result["findings"]
    )
    tamper = "".join(
        f"<tr class='{'ok' if not t['accepted'] else 'bad'}'><td>{e(t['name'])}</td>"
        f"<td>{'REJECTED' if not t['accepted'] else 'ACCEPTED (unexpected)'}</td>"
        f"<td class='mono'>{e(t['reason'][:140])}</td></tr>"
        for t in result["tamper"]
    )
    sigs = "".join(
        f"<li><b>{e(a)}</b>: {'valid' if c['ok'] else 'INVALID'} "
        f"<span class='mono'>{e(str(c.get('keyid', '')))}</span></li>"
        for a, c in result["signatures"].items()
    )
    cov_n, cov_d = result["coverage"]
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cardinal Verifier — demo run (simulated)</title>
<style>
 body{{margin:0;background:#0d1117;color:#e6edf3;font:16px/1.5 Inter,system-ui,sans-serif}}
 main{{max-width:1040px;margin:0 auto;padding:40px 28px}}
 .sim{{display:inline-block;background:#9a6700;color:#fff;font-weight:700;padding:2px 10px;border-radius:4px;font-size:13px;letter-spacing:.06em}}
 h1{{font-size:34px;margin:12px 0 4px}} h2{{font-size:22px;margin:36px 0 10px;color:#79c0ff}}
 .q{{font-size:20px;color:#c9d1d9}}
 .hero{{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-top:22px}}
 .card{{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px}}
 .card .n{{font-size:34px;font-weight:800}} .red{{color:#ff7b72}} .green{{color:#3fb950}} .amber{{color:#d29922}}
 table{{width:100%;border-collapse:collapse;background:#161b22;border-radius:10px;overflow:hidden}}
 td,th{{padding:10px 12px;border-bottom:1px solid #30363d;text-align:left;vertical-align:top}}
 th{{color:#8b949e;font-weight:600;font-size:13px;text-transform:uppercase;letter-spacing:.05em}}
 tr.bad td:first-child{{border-left:4px solid #f85149}} tr.ok td:first-child{{border-left:4px solid #3fb950}}
 .v{{font-weight:800;padding:2px 8px;border-radius:4px}} .v.PASS{{background:#1a7f37}} .v.FAIL{{background:#cf222e}} .v.ADVISORY{{background:#9a6700}}
 .mono{{font-family:'IBM Plex Mono',monospace;font-size:13px;color:#8b949e;word-break:break-all}}
 footer{{margin-top:40px;color:#8b949e;font-size:14px}}
</style></head><body><main>
<span class="sim">{SIM_TAG} LAB DATA</span>
<h1>Cardinal Verifier — weekly drift / MOC demo</h1>
<div class="q">Did anything change on the PLC that nobody approved?</div>
<div class="hero">
 <div class="card"><div class="n red">{result['unapproved']}</div>unapproved change(s) caught by C3</div>
 <div class="card"><div class="n green">{result['approved']}</div>change(s) reconciled to an approved MOC</div>
 <div class="card"><div class="n amber">{len([t for t in result['tamper'] if not t['accepted']])}/{len(result['tamper'])}</div>tampered records rejected</div>
</div>
<h2>C3 · Drift vs golden baseline {e(result['baseline_id'])}, reconciled with MOC log</h2>
<table><tr><th>Item</th><th>Baseline</th><th>Live (simulated)</th><th>MOC status</th><th>Source</th></tr>{''.join(rows)}</table>
<h2>All checks in this run</h2>
<table><tr><th>ID</th><th>Check</th><th>Verdict</th></tr>{checks}</table>
<p>Definitive coverage: <b>{cov_n}/{cov_d} checks ({100*cov_n//cov_d}%)</b>. C4 is an advisory (no definitive PASS/FAIL), so it is not counted as covered.</p>
<h2>Hybrid-signed attestation (Ed25519 AND ML-DSA-65)</h2>
<ul>{sigs}</ul>
<p class="mono">in-toto v1 · RFC 8785 JCS · DSSE PAE · {e(result['attestation_path'])}</p>
<h2>Tamper tests</h2>
<table><tr><th>Attempt</th><th>Result</th><th>Verifier reason</th></tr>{tamper}</table>
<footer>Cardinal Labs · github.com/omarh8/Cardinal-Labs · defense-only, read-only prototype.
Simulated plant data; no device was contacted. An attestation covers only the stated inputs at the stated time — it is not a claim that a site is secure.<br>
Generated {e(result['generated_at'])}.</footer>
</main></body></html>
"""


# ── The story ───────────────────────────────────────────────────────

def run_demo(out: TextIO = sys.stdout, *, color: bool = True, pace: float = 1.0,
             width: int | None = None, timeline: list | None = None,
             clear_steps: bool = False) -> dict:
    n = Narrator(out, color, pace, width, timeline, clear_steps)
    n.mark("start")
    total = 5
    DEMO_DIR.mkdir(parents=True, exist_ok=True)
    baseline_path = CONFIGS / "golden_baseline.json"
    baseline = load_json(baseline_path)

    n.header()
    n.wait(0.3)
    n.line(n.c("Did anything change on the PLC that nobody approved?", "bold"), 1.2)

    # 1. Baseline
    n.mark("baseline")
    n.step(1, total, "Golden baseline — the approved state")
    week0 = baseline_snapshot(baseline)
    week0_path = DEMO_DIR / "week0_snapshot.json"
    week0_path.write_text(json.dumps(week0, indent=2))
    n.info(f"Baseline {baseline['baseline_id']} · logic fingerprint {baseline['logic_fingerprint']} · {len(baseline['tags'])} setpoints")
    n.info(f"Simulated snapshot of PLC-1 (read from JSON, no device contacted)")
    c3_week0 = run_checks(week0, baseline)[0]
    n.ok("C3 weekly drift check: " + n.c(c3_week0["verdict"], verdict_style(c3_week0["verdict"])) + " — matches the approved baseline", 1.0)

    # 2. Change
    n.mark("change")
    n.step(2, total, "A week later — three changes on the controller (simulated): one approved, two not")
    week1 = changed_snapshot(week0)
    week1_path = DEMO_DIR / "week1_snapshot.json"
    week1_path.write_text(json.dumps(week1, indent=2))
    n.info(f"{APPROVED_CHANGE['tag']}: {APPROVED_CHANGE['from']} → {APPROVED_CHANGE['to']}  from HMI {APPROVED_CHANGE['source']}  (MOC filed)")
    n.info(f"{UNAUTHORIZED_SETPOINT['tag']}: {UNAUTHORIZED_SETPOINT['from']} → {UNAUTHORIZED_SETPOINT['to']}  from {UNAUTHORIZED_SETPOINT['source']}  at 02:14  (no MOC)")
    n.info(f"PLC logic fingerprint: {baseline['logic_fingerprint']} → {UNAUTHORIZED_LOGIC_FP}  (no MOC)", 1.0)

    # 3. Detect
    n.mark("detect")
    n.step(3, total, "C3 detects drift and reconciles it against the MOC log")
    findings = run_checks(week1, baseline)
    c3 = findings[0]
    drifts = c3["weekly_report"]["drifts"]
    for d in drifts:
        if d["moc_status"] == "MOC-MATCHED":
            n.ok(f"{d['item']}: {d['baseline']} → {d['live']}  " + n.c(f"approved · {d['moc_match']}", "green"), 0.6)
        else:
            n.bad(f"{d['item']}: {d['baseline']} → {d['live']}  " + n.c("UNAPPROVED · no MOC", "bred")
                  + (f"  source {d['change_source']}" if d.get("change_source") else ""), 0.8)
    unapproved = sum(1 for d in drifts if d["moc_status"] != "MOC-MATCHED")
    approved = len(drifts) - unapproved
    n.line("")
    n.line("  " + n.c(" C3 FAIL ", "inv_red") + f"  {plural(unapproved, 'unapproved change')} caught · {approved} reconciled to MOC", 0.8)
    for f in findings[1:]:
        n.info(f"{f['id']} {f['name']}: " + n.c(f["verdict"], verdict_style(f["verdict"])), 0.3)
    cov_n, cov_d = definitive_coverage(findings)
    n.info(f"Definitive coverage {cov_n}/{cov_d} checks ({100 * cov_n // cov_d}%) — C4 is advisory only", 1.0)

    # 4. Attest
    n.mark("attest")
    n.step(4, total, "Tamper-evident record — hybrid-signed attestation")
    env = make_run_attestation(
        run_label="demo-week1", baseline_path=baseline_path, input_paths=[week1_path],
        findings=findings, site_id=week1["site_id"], controller_id=week1["controller_id"],
        baseline_id=baseline["baseline_id"], baseline_version=baseline.get("baseline_version", "1.0"),
    )
    att_path = DEMO_DIR / "demo_week1.intoto.json"
    att_path.write_text(json.dumps(env, indent=2))
    res = verify_envelope(env)
    n.info("in-toto v1 statement · RFC 8785 JCS · DSSE PAE")
    for alg in REQUIRED_ALGS:
        chk = res["checks"][alg]
        label = "Ed25519   (classical)   " if alg == ALG_ED25519 else "ML-DSA-65 (post-quantum)"
        n.ok(f"{label} signature valid", 0.5)
    n.ok("Policy: both signatures required (hybrid AND)", 0.4)
    files = {baseline_path.name: baseline_path, week1_path.name: week1_path}
    for name, ok in check_subject_digests(env, files):
        (n.ok if ok else n.bad)(f"SHA-256 of {name} " + ("bound into the record" if ok else "DOES NOT MATCH"), 0.3)
    n.wait(0.7)

    # 5. Tamper
    n.mark("tamper")
    n.step(5, total, "Someone tries to rewrite history")
    tamper = []
    ok, why = try_verify(forge_pass_verdict(env))
    tamper.append({"name": "Edit the record to say C3 PASS", "accepted": ok, "reason": why})
    n.mark("tamper_forge")
    n.info('Edit the signed record so C3 says "PASS"…', 0.6)
    n.reject(ok, "signature no longer matches", 0.9)

    ok, why = try_verify(strip_pq_signature(env))
    tamper.append({"name": "Strip the ML-DSA-65 signature (downgrade)", "accepted": ok, "reason": why})
    n.mark("tamper_strip")
    n.info("Strip the post-quantum signature and claim Ed25519 is enough…", 0.6)
    n.reject(ok, "verifier pins Ed25519 AND ML-DSA-65", 0.9)

    tampered_input = DEMO_DIR / "week1_snapshot.json"
    edited = json.loads(tampered_input.read_text())
    edited["plc_live"]["tags"]["HI_LEVEL_SP"] = 90.0
    edited_path = DEMO_DIR / "tampered" / "week1_snapshot.json"
    edited_path.parent.mkdir(exist_ok=True)
    edited_path.write_text(json.dumps(edited, indent=2))
    digests = check_subject_digests(env, {baseline_path.name: baseline_path, week1_path.name: edited_path})
    input_ok = all(ok for _, ok in digests)
    tamper.append({"name": "Quietly edit the input snapshot back to 90.0",
                   "accepted": input_ok,
                   "reason": "subject digest mismatch: week1_snapshot.json" if not input_ok else "digests matched"})
    n.mark("tamper_input")
    n.info("Quietly edit the snapshot so HI_LEVEL_SP reads 90.0 again…", 0.6)
    n.reject(input_ok, "SHA-256 no longer matches the signed record", 1.0)

    rejected = sum(1 for t in tamper if not t["accepted"])
    result = {
        "baseline_id": baseline["baseline_id"],
        "week0_verdict": c3_week0["verdict"],
        "c3_verdict": c3["verdict"],
        "drifts": drifts,
        "unapproved": unapproved,
        "approved": approved,
        "findings": [{"id": f["id"], "name": f["name"], "verdict": f["verdict"]} for f in findings],
        "coverage": (cov_n, cov_d),
        "signatures": {a: res["checks"][a] for a in REQUIRED_ALGS},
        "attestation_path": str(att_path.relative_to(REPORTS.parent)),
        "tamper": tamper,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }
    report = DEMO_DIR / "demo_report.html"
    report.write_text(render_html(result))
    result["report_path"] = str(report)

    n.mark("summary")
    if clear_steps:
        print("\033[H\033[2J", end="", file=out, flush=True)
        n.header()
    n.line("")
    n.line(n.rule(), 0.2)
    n.line("  " + n.c(f"{plural(unapproved, 'unapproved change')} caught", "bred") + " · "
           + n.c(f"{plural(approved, 'approved change')} reconciled", "bgreen") + " · "
           + n.c(f"{rejected}/{len(tamper)} tamper attempts rejected", "bgreen"), 0.6)
    n.line("  Report: " + n.c(str(report.relative_to(REPORTS.parent)), "cyan"), 0.3)
    n.line("  " + n.c("Cardinal Labs", "bold") + n.c("  ·  github.com/omarh8/Cardinal-Labs", "cyan"), 0.3)
    n.line(n.c("  Simulated lab data. Defense-only, read-only. Not a claim that any site is secure.", "dim"), 1.5)
    n.mark("end")
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Cardinal Verifier narrated demo (defense-only, simulated)")
    ap.add_argument("--fast", action="store_true", help="no pauses")
    ap.add_argument("--pace", type=float, default=1.0, help="pause multiplier (default 1.0)")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    ap.add_argument("--json", action="store_true", help="print the result summary as JSON at the end")
    ap.add_argument("--width", type=int, default=None,
                    help="wrap narration to this many columns (e.g. 50 for vertical video)")
    ap.add_argument("--video", action="store_true",
                    help="clear the screen between story beats (for screen recordings)")
    ap.add_argument("--timeline", default=None,
                    help="write story-beat timestamps (seconds from start) to this JSON file")
    args = ap.parse_args(argv)
    color = not args.no_color and os.environ.get("NO_COLOR") is None
    pace = 0.0 if args.fast else max(args.pace, 0.0)
    timeline: list = []
    result = run_demo(sys.stdout, color=color, pace=pace, width=args.width, timeline=timeline,
                      clear_steps=args.video)
    if args.timeline:
        Path(args.timeline).write_text(json.dumps(timeline, indent=2))
    if args.json:
        print(json.dumps({k: v for k, v in result.items() if k not in ("signatures",)}, indent=2, default=str))
    ok = (result["c3_verdict"] == "FAIL" and result["week0_verdict"] == "PASS"
          and all(not t["accepted"] for t in result["tamper"]))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
