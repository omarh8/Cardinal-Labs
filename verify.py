#!/usr/bin/env python3
"""Cardinal Verifier — defense-only, read-only compensating-control audit.

Implements the checks in §5.2–5.3 of the Cardinal Labs academic paper
("Measuring the Reach of a Single Flaw…", Dec 2026 draft), led by C3:

  • C3 Logic and setpoint integrity — weekly drift vs golden baseline + MOC
  • C2 Protocol write-blocking (same weekly run)
  • C1 Network write allowlist (supporting)
  • C4 Firmware-signing readiness (annual advisory)

Consumes exported configs and a snapshot of controller state. Sends no
traffic to any device, writes nothing to devices, and contains no exploit
or attack code. Outputs a pass/fail matrix, evidence lines, HTML/PDF/PNG
reports, and an in-toto-style hybrid-signed (Ed25519 + ML-DSA-65) attestation (§7).

Fleet mode (--fleet) verifies several simulated sites and emits a summary
aligned with §6 metrics (coverage, per-site verdicts).
"""
from __future__ import annotations
import argparse, html, ipaddress, json, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path
from crypto_policy import (
    DEFAULT_PQC_TARGET_SCHEMES,
    PROV_BASELINE_FALLBACK,
    PROV_DEFAULT_UNKNOWN,
    PROV_OBSERVED,
    TIERS,
    TIER_ACCELERATED,
    TIER_LONG_TERM,
    TIER_UNKNOWN,
    TIER_URGENT,
    classify_algorithm,
    parse_strict_bool,
)


import moc
from attestation import (
    VERIFIER_VERSION, REQUIRED_ALGS, make_run_attestation, verify_envelope,
    sha256_file, AttestationError,
)

ROOT = Path(__file__).resolve().parent
CONFIGS = ROOT / "configs"
REPORTS = ROOT / "reports"
ATTEST = REPORTS / "attestations"
FLEET_DIR = CONFIGS / "fleet"
POLL_BOUND_SECONDS = 60
PROVENANCE_VALUES = (PROV_OBSERVED, PROV_BASELINE_FALLBACK, PROV_DEFAULT_UNKNOWN)

# Legacy exact-match set retained for backward compatibility (superseded by
# crypto_policy.classify_algorithm, which normalizes case/whitespace/punctuation).
QUANTUM_VULNERABLE = {
    "RSA-2048", "RSA-3072", "RSA-4096",
    "ECDSA-P256", "ECDSA-P384", "ECDSA-P521",
    "Ed25519", "Ed448", "DSA",
}


def load_json(path: Path) -> dict:
    return json.loads(path.read_text())


def safety_tags(baseline: dict) -> list[str]:
    return list(baseline.get("safety_relevant_tags") or [
        "CL_DOSING_SP", "HI_LEVEL_ALARM_EN", "HI_LEVEL_SP",
        "LO_CL_ALARM_EN", "LO_CL_SP", "ALARM_HORN_EN",
    ])


# ── §5.2 Control checks ──────────────────────────────────────────────

def check_network_write_allowlist(state: dict) -> dict:
    """Network write allowlist: every permitted write source must be a
    single approved engineering/HMI host. Any broader entry fails."""
    hmi = ipaddress.ip_address(state["network"]["hmi_ip"])
    evidence = []
    ok = True
    for net in state["network"]["modbus_write_allow"]:
        n = ipaddress.ip_network(net, strict=False)
        evidence.append(f"allow write from {n} ({n.num_addresses:,} addresses)")
        if n.num_addresses > 1 or hmi not in n:
            ok = False
    evidence.append(f"required: only approved HMI {hmi}/32")
    return {
        "id": "C1",
        "name": "Network write allowlist",
        "role": "supporting",
        "verdict": "PASS" if ok else "FAIL",
        "summary": (
            "Only the approved HMI may write to the controller"
            if ok else
            "Allowlist too broad: any host in the permitted range can write to the controller"
        ),
        "evidence": evidence,
    }


def check_protocol_write_blocking(state: dict, baseline: dict) -> dict:
    """Protocol write-blocking: Modbus-aware proxy enabled; blocks FC
    05/06/15/16 for every safety-relevant register; exempts only approved sources."""
    p = state["dpi_proxy"]
    safety = safety_tags(baseline)
    missing = [t for t in safety if t not in p.get("protected_tags", [])]
    fcs_ok = set(p.get("block_write_fcs", [])) >= {5, 6, 15, 16}
    hmi = state["network"]["hmi_ip"]
    exempt = p.get("exempt_sources", [])
    exempt_ok = set(exempt) <= {hmi} and hmi in exempt
    ok = bool(p.get("enabled")) and not missing and fcs_ok and exempt_ok
    evidence = [
        f"proxy enabled: {p.get('enabled')}",
        f"write function codes blocked: {sorted(p.get('block_write_fcs', []))}",
        f"safety tags protected: {len(safety) - len(missing)}/{len(safety)}"
        + (f" (missing {missing})" if missing else ""),
        f"exempt sources: {exempt}",
        f"required exempt set: [{hmi!r}] only",
    ]
    return {
        "id": "C2",
        "name": "Protocol write-blocking",
        "role": "weekly-secondary",
        "verdict": "PASS" if ok else "FAIL",
        "summary": (
            "Safety-relevant registers are write-protected except from the approved HMI"
            if ok else
            "Protocol write-blocking does not fully match the baseline predicates"
        ),
        "evidence": evidence,
    }


def check_logic_and_setpoint_integrity(
    state: dict, baseline: dict, moc_register=None, *,
    tolerance_s: float | None = None, as_of: datetime | None = None,
) -> dict:
    """C3 — Weekly drift vs golden baseline + MOC reconciliation (headline check).

    Compares live PLC logic fingerprint, firmware, and baselined setpoints to
    the approved golden baseline, then reconciles every difference with the
    management-of-change (MOC) log. Answers the plant manager's weekly question:
    did anything change that nobody approved?

    Since v0.7.1-defense a change is reconciled only when it resolves to a real
    record in the MOC register (see moc.py): same asset and object, inside the
    approved window (clock tolerance, default moc.DEFAULT_TOLERANCE_S), record
    approved with an approver, scope target admits the new value, source host
    permitted. A non-empty reference alone is no longer enough. The register is
    the moc_register argument, else state["moc_register"]; with no register,
    every referenced change stays unreconciled (fail closed).
    """
    m = state["integrity_monitor"]
    live = state["plc_live"]
    change_log = list(state.get("change_log", []))
    register = moc_register if moc_register is not None else state.get("moc_register")
    tol = moc.DEFAULT_TOLERANCE_S if tolerance_s is None else float(tolerance_s)
    if as_of is None:
        as_of = moc.parse_ts(state.get("exported_at")) or datetime.now(timezone.utc)
    drifts: list[dict] = []

    live_fp = live.get("logic_fingerprint") or live.get("logic_crc")
    base_fp = baseline.get("logic_fingerprint") or baseline.get("logic_crc")
    if live_fp != base_fp:
        drifts.append({"item": "logic_fingerprint", "baseline": base_fp, "live": live_fp, "kind": "logic"})
    if live.get("firmware") != baseline.get("firmware"):
        drifts.append({"item": "firmware", "baseline": baseline.get("firmware"),
                       "live": live.get("firmware"), "kind": "firmware"})
    for k, v in baseline.get("tags", {}).items():
        live_v = live.get("tags", {}).get(k)
        if live_v != v:
            drifts.append({"item": k, "baseline": v, "live": live_v, "kind": "setpoint"})

    rec = moc.reconcile(state, baseline, register, tolerance_s=tol, as_of=as_of)
    entries = rec["entries"]

    for d in drifts:
        st = moc.drift_status(d["item"], d["live"], entries)
        e = st["entry"]
        d["moc_reasons"] = st["reasons"]
        d["change_source"] = e["source"] if e else None
        d["change_ts"] = e["ts"] if e else None
        if st["reconciled"]:
            d["moc_match"] = e["ref"]
            d["moc_status"] = "MOC-MATCHED"
        else:
            d["moc_match"] = None
            d["moc_status"] = "UNAPPROVED" if e else "UNAPPROVED-NO-LOG"

    unapproved_log = [e for e in entries if not e["approved"]]
    unapproved_drifts = [d for d in drifts if d["moc_status"] != "MOC-MATCHED"]
    poll = m.get("poll_seconds", 9999)
    monitor_ok = bool(m.get("enabled")) and poll <= POLL_BOUND_SECONDS
    ok = monitor_ok and not unapproved_drifts and not unapproved_log

    evidence = [
        f"WEEKLY DRIFT REPORT — baseline {baseline.get('baseline_id')} v{baseline.get('baseline_version', '?')}",
        f"monitor enabled: {m.get('enabled')}, poll every {poll}s (bound ≤{POLL_BOUND_SECONDS}s), alerts to {m.get('alert_channel')}",
        f"MOC register: {'not supplied' if rec['register_records'] is None else str(rec['register_records']) + ' record(s)'}; "
        f"clock tolerance {tol:g}s",
    ]
    if not drifts:
        evidence.append("No drift from golden baseline (logic, firmware, setpoints).")
    else:
        evidence.append(f"{len(drifts)} drift(s) vs golden baseline:")
        for d in drifts:
            if d["moc_status"] == "MOC-MATCHED":
                moc_bit = f"MOC {d['moc_match']}"
            elif d["moc_status"] == "UNAPPROVED":
                moc_bit = "not reconciled to a valid MOC — UNAPPROVED (" + ", ".join(d["moc_reasons"]) + ")"
            else:
                moc_bit = "no change-log entry — UNAPPROVED"
            evidence.append(
                f"  • {d['item']}: baseline={d['baseline']} → live={d['live']} "
                f"[{d['moc_status']}; {moc_bit}"
                + (f"; source {d['change_source']}" if d.get("change_source") else "")
                + (f"; ts {d['change_ts']}" if d.get("change_ts") else "")
                + "]"
            )
    evidence.append(
        f"{len(change_log)} change-log entr(y/ies), {len(unapproved_log)} without a valid approved MOC"
    )
    for e in unapproved_log:
        evidence.append(
            f"  • UNRECONCILED LOG {e['tag']}: {e['from']}→{e['to']} "
            f"source={e['source']} ts={e['ts']} ref={e['ref'] or 'none'} "
            f"reason={', '.join(e['reasons'])}"
        )

    weekly = {
        "headline": "Did anything change that nobody approved?",
        "drifts": drifts,
        "entries": entries,
        "unapproved_drifts": len(unapproved_drifts),
        "unapproved_log_entries": len(unapproved_log),
        "moc_matched_drifts": sum(1 for d in drifts if d["moc_status"] == "MOC-MATCHED"),
        "moc_tolerance_s": tol,
        "moc_register_records": rec["register_records"],
    }
    return {
        "id": "C3",
        "name": "Logic and setpoint integrity (weekly drift / MOC)",
        "role": "headline-weekly",
        "verdict": "PASS" if ok else "FAIL",
        "summary": (
            "No unapproved drift: running logic and setpoints match the golden baseline "
            "(or every difference reconciles to an approved MOC record)"
            if ok else
            f"Unapproved change detected: {len(unapproved_drifts)} drift(s) not reconciled to a valid MOC, "
            f"{len(unapproved_log)} unreconciled log entr(y/ies)"
            + ("" if monitor_ok else "; integrity monitor off or polling too slowly")
        ),
        "evidence": evidence,
        "weekly_report": weekly,
    }


def check_logic_and_setpoint_integrity_v070(state: dict, baseline: dict) -> dict:
    """LEGACY C3 as released in v0.5.0 to v0.7.0. Known flawed; NOT used by run_checks.

    Kept only so the v0.7.0 rows of Cardinal-Bench (benchmark/results/results-v1.*)
    stay reproducible. It treats a change as approved whenever the entry's `moc`
    field is non-empty, without looking the reference up anywhere (false
    reconciliation 90/90 on Cardinal-Bench v1). Fixed in v0.7.1-defense by
    check_logic_and_setpoint_integrity below.

    Original docstring: Weekly drift vs golden baseline + MOC reconciliation (headline check).

    Compares live PLC logic fingerprint, firmware, and baselined setpoints to
    the approved golden baseline, then reconciles every difference with the
    management-of-change (MOC) log. Answers the plant manager's weekly question:
    did anything change that nobody approved?
    """
    m = state["integrity_monitor"]
    live = state["plc_live"]
    change_log = list(state.get("change_log", []))
    drifts: list[dict] = []

    live_fp = live.get("logic_fingerprint") or live.get("logic_crc")
    base_fp = baseline.get("logic_fingerprint") or baseline.get("logic_crc")
    if live_fp != base_fp:
        drifts.append({
            "item": "logic_fingerprint",
            "baseline": base_fp,
            "live": live_fp,
            "kind": "logic",
        })
    if live.get("firmware") != baseline.get("firmware"):
        drifts.append({
            "item": "firmware",
            "baseline": baseline.get("firmware"),
            "live": live.get("firmware"),
            "kind": "firmware",
        })
    for k, v in baseline.get("tags", {}).items():
        live_v = live.get("tags", {}).get(k)
        if live_v != v:
            drifts.append({
                "item": k,
                "baseline": v,
                "live": live_v,
                "kind": "setpoint",
            })

    # Reconcile each drift with MOC / change_log entries for the same tag/item.
    for d in drifts:
        matches = [
            c for c in change_log
            if c.get("tag") == d["item"]
            or (d["item"] == "logic_fingerprint" and c.get("tag") in ("logic", "logic_fingerprint", "logic_crc"))
            or (d["item"] == "firmware" and c.get("tag") == "firmware")
        ]
        approved = [c for c in matches if c.get("moc")]
        if approved:
            d["moc_match"] = approved[-1].get("moc")
            d["moc_status"] = "MOC-MATCHED"
            d["change_source"] = approved[-1].get("source")
            d["change_ts"] = approved[-1].get("ts")
        elif matches:
            d["moc_match"] = None
            d["moc_status"] = "UNAPPROVED"
            d["change_source"] = matches[-1].get("source")
            d["change_ts"] = matches[-1].get("ts")
        else:
            d["moc_match"] = None
            d["moc_status"] = "UNAPPROVED-NO-LOG"
            d["change_source"] = None
            d["change_ts"] = None

    unapproved_log = [c for c in change_log if not c.get("moc")]
    unapproved_drifts = [d for d in drifts if d["moc_status"] != "MOC-MATCHED"]
    poll = m.get("poll_seconds", 9999)
    monitor_ok = bool(m.get("enabled")) and poll <= POLL_BOUND_SECONDS
    ok = monitor_ok and not unapproved_drifts and not unapproved_log

    evidence = [
        f"WEEKLY DRIFT REPORT — baseline {baseline.get('baseline_id')} v{baseline.get('baseline_version', '?')}",
        f"monitor enabled: {m.get('enabled')}, poll every {poll}s (bound ≤{POLL_BOUND_SECONDS}s), alerts to {m.get('alert_channel')}",
    ]
    if not drifts:
        evidence.append("No drift from golden baseline (logic, firmware, setpoints).")
    else:
        evidence.append(f"{len(drifts)} drift(s) vs golden baseline:")
        for d in drifts:
            moc_bit = (
                f"MOC {d['moc_match']}" if d["moc_status"] == "MOC-MATCHED"
                else ("no MOC — UNAPPROVED" if d["moc_status"] == "UNAPPROVED"
                      else "no change-log entry — UNAPPROVED")
            )
            evidence.append(
                f"  • {d['item']}: baseline={d['baseline']} → live={d['live']} "
                f"[{d['moc_status']}; {moc_bit}"
                + (f"; source {d['change_source']}" if d.get("change_source") else "")
                + (f"; ts {d['change_ts']}" if d.get("change_ts") else "")
                + "]"
            )
    evidence.append(
        f"{len(change_log)} change-log entr(y/ies), {len(unapproved_log)} without approved MOC"
    )
    if unapproved_log:
        for c in unapproved_log:
            evidence.append(
                f"  • UNAPPROVED LOG {c.get('tag')}: {c.get('from')}→{c.get('to')} "
                f"source={c.get('source')} ts={c.get('ts')}"
            )

    weekly = {
        "headline": "Did anything change that nobody approved?",
        "drifts": drifts,
        "unapproved_drifts": len(unapproved_drifts),
        "unapproved_log_entries": len(unapproved_log),
        "moc_matched_drifts": sum(1 for d in drifts if d["moc_status"] == "MOC-MATCHED"),
    }
    return {
        "id": "C3",
        "name": "Logic and setpoint integrity (weekly drift / MOC)",
        "role": "headline-weekly",
        "verdict": "PASS" if ok else "FAIL",
        "summary": (
            "No unapproved drift: running logic and setpoints match the golden baseline "
            "(or every difference has an approved MOC)"
            if ok else
            f"Unapproved change detected: {len(unapproved_drifts)} drift(s) without MOC, "
            f"{len(unapproved_log)} unapproved log entr(y/ies)"
        ),
        "evidence": evidence,
        "weekly_report": weekly,
    }


def _scheme_present(value: Any) -> bool:
    """True when a signing-scheme metadata value is actually recorded."""
    if value is None:
        return False
    if isinstance(value, str) and not value.strip():
        return False
    return True


def _resolve_signing_scheme(live: dict, baseline: dict) -> tuple[Any, str]:
    """Resolve the firmware signing scheme and its provenance.

    Provenance is one of ``observed`` (live export records it),
    ``baseline_fallback`` (live export lacks it; approved baseline reused) or
    ``default_unknown`` (no source records it, or the source is a parser
    default that never observed signing metadata).
    """
    if _scheme_present(live.get("fw_signing")):
        declared = live.get("fw_signing_provenance")
        prov = declared if declared in PROVENANCE_VALUES else PROV_OBSERVED
        return live.get("fw_signing"), prov
    if _scheme_present(baseline.get("fw_signing")):
        if baseline.get("fw_signing_provenance") == PROV_DEFAULT_UNKNOWN:
            return baseline.get("fw_signing"), PROV_DEFAULT_UNKNOWN
        return baseline.get("fw_signing"), PROV_BASELINE_FALLBACK
    return "unknown", PROV_DEFAULT_UNKNOWN


def _resolve_update_path(live: dict, baseline: dict) -> tuple[bool | None, str, bool]:
    """Resolve update_path_accepts_pqc strictly.

    Returns ``(value, provenance, well_formed)``. A missing live key falls back
    to the baseline (recorded as ``baseline_fallback``); malformed values yield
    ``None`` and ``well_formed=False`` instead of Python truthiness.
    """
    if "update_path_accepts_pqc" in live:
        raw, prov = live.get("update_path_accepts_pqc"), PROV_OBSERVED
    elif "update_path_accepts_pqc" in baseline:
        raw = baseline.get("update_path_accepts_pqc")
        prov = (PROV_DEFAULT_UNKNOWN
                if baseline.get("update_path_provenance") == PROV_DEFAULT_UNKNOWN
                else PROV_BASELINE_FALLBACK)
    else:
        return None, PROV_DEFAULT_UNKNOWN, False
    parsed, ok = parse_strict_bool(raw)
    return parsed, prov, ok


def _hybrid_policy(live: dict, baseline: dict) -> Any:
    for src in (live, baseline):
        for key in ("hybrid_policy", "fw_signing_hybrid_policy"):
            if key in src:
                return src.get(key)
    return None


def check_firmware_signing_readiness(state: dict, baseline: dict) -> dict:
    """§5.3 Firmware-signing readiness (advisory): record the public-key
    algorithm that signs firmware and flag quantum-vulnerable schemes.
    Also report whether the device's update path is known to accept a
    post-quantum signature.

    Cycle 4: algorithm names are normalized (case / whitespace / punctuation),
    classified into advisory migration tiers (URGENT, ACCELERATED, LONG_TERM,
    POST_QUANTUM, UNKNOWN), booleans are parsed strictly, and the provenance of
    the signing scheme and update-path flag is recorded. The verdict stays
    ADVISORY: C4 never produces a PLC safety verdict."""
    live = state.get("plc_live", {}) if isinstance(state, dict) else {}
    if not isinstance(live, dict):
        live = {}
    if not isinstance(baseline, dict):
        baseline = {}
    warnings: list[str] = []

    scheme, signing_provenance = _resolve_signing_scheme(live, baseline)
    policy = _hybrid_policy(live, baseline)
    cls = classify_algorithm(scheme, policy)
    tier = cls["tier"]
    vulnerable = cls["quantum_vulnerable"]

    accepts_pqc, update_path_provenance, pqc_well_formed = _resolve_update_path(live, baseline)

    if signing_provenance == PROV_BASELINE_FALLBACK:
        warnings.append(
            "live export does not record fw_signing; reused approved-baseline value "
            f"{scheme!r} (provenance: baseline_fallback)"
        )
    elif signing_provenance == PROV_DEFAULT_UNKNOWN:
        warnings.append(
            "firmware signing algorithm was not observed in the live export or baseline "
            "(provenance: default_unknown)"
        )
    if tier == TIER_UNKNOWN:
        warnings.append(
            f"signing scheme {scheme!r} is unknown or unrecognized: not assessed as "
            "post-quantum safe; confirm the algorithm before migration planning"
        )
    if update_path_provenance == PROV_BASELINE_FALLBACK:
        warnings.append(
            "live export does not record update_path_accepts_pqc; reused approved-baseline "
            "value (provenance: baseline_fallback)"
        )
    elif update_path_provenance == PROV_DEFAULT_UNKNOWN and "update_path_accepts_pqc" not in baseline:
        warnings.append("update_path_accepts_pqc not recorded anywhere (provenance: default_unknown)")
    if not pqc_well_formed and update_path_provenance != PROV_DEFAULT_UNKNOWN:
        warnings.append(
            "update_path_accepts_pqc is missing, null or malformed; treated as unknown (not True)"
        )
    elif not pqc_well_formed and accepts_pqc is None and update_path_provenance == PROV_DEFAULT_UNKNOWN:
        if "update_path_accepts_pqc" in live or "update_path_accepts_pqc" in baseline:
            warnings.append(
                "update_path_accepts_pqc is missing, null or malformed; treated as unknown (not True)"
            )

    targets = baseline.get("pqc_target_schemes", list(DEFAULT_PQC_TARGET_SCHEMES))
    vuln_text = "unknown" if vulnerable is None else str(vulnerable)
    pqc_text = "unknown" if accepts_pqc is None else str(accepts_pqc)
    evidence = [
        f"firmware {live.get('firmware') or baseline.get('firmware')}",
        f"signing scheme: {scheme}",
        f"quantum-vulnerable under NIST IR 8547 / CNSA 2.0 planning: {vuln_text}",
        f"update path known to accept a post-quantum signature: {pqc_text}",
        f"migration targets (advisory): {', '.join(targets)}",
        "CNSA 2.0 selects SP 800-208 stateful hash-based schemes for software/firmware signing; NSA recommends LMS with SHA-256/192; ML-DSA is the general-purpose standardized signature",
        f"migration tier (advisory): {tier}",
        f"signing scheme provenance: {signing_provenance}",
        f"update-path flag provenance: {update_path_provenance}",
    ]
    evidence.extend(f"warning: {w}" for w in warnings)

    if tier == TIER_UNKNOWN:
        summary = (
            f"Firmware signing scheme {scheme!r} is unknown or unrecognized; "
            "quantum-readiness cannot be assessed — confirm the algorithm (advisory)"
        )
    elif vulnerable and accepts_pqc is not True:
        pqc_clause = (
            "update path not known to accept a post-quantum signature"
            if accepts_pqc is False else
            "update path post-quantum acceptance unknown"
        )
        summary = (
            f"Firmware signed with {scheme} (quantum-vulnerable, {tier.lower().replace('_', '-')} "
            f"migration tier); {pqc_clause} — migration planning required"
        )
    elif vulnerable and accepts_pqc:
        summary = (
            f"Firmware still signed with {scheme}, but update path accepts a post-quantum signature"
        )
    else:
        summary = f"Firmware signed with {scheme}; update path accepts PQC: {pqc_text}"
    return {
        "id": "C4",
        "name": "Firmware-signing readiness (annual advisory)",
        "role": "annual-advisory",
        "verdict": "ADVISORY",
        "summary": summary,
        "evidence": evidence,
        "migration_tier": tier,
        "quantum_vulnerable": vulnerable,
        "algorithm_family": cls["family"],
        "hybrid_policy": cls["hybrid_policy"],
        "signing_scheme": scheme,
        "signing_provenance": signing_provenance,
        "update_path_accepts_pqc": accepts_pqc,
        "update_path_provenance": update_path_provenance,
        "warnings": warnings,
    }


def build_crypto_inventory(assets: list[dict], baseline: dict | None = None) -> dict:
    """Read-only cryptographic migration inventory (advisory).

    Classifies each asset's recorded signing metadata with the same Check C4
    policy and groups assets by migration tier. Operates on exported metadata
    only; performs no network or device access.
    """
    rows = []
    counts = {t: 0 for t in TIERS}
    for i, asset in enumerate(assets):
        asset = asset if isinstance(asset, dict) else {}
        finding = check_firmware_signing_readiness({"plc_live": asset}, baseline or {})
        tier = finding["migration_tier"]
        counts[tier] += 1
        rows.append({
            "asset_id": asset.get("asset_id", asset.get("controller_id", f"asset-{i + 1}")),
            "signing_scheme": finding["signing_scheme"],
            "migration_tier": tier,
            "quantum_vulnerable": finding["quantum_vulnerable"],
            "signing_provenance": finding["signing_provenance"],
            "update_path_accepts_pqc": finding["update_path_accepts_pqc"],
            "warnings": list(finding["warnings"]),
        })
    priority = [r["asset_id"] for t in (TIER_URGENT, TIER_ACCELERATED, TIER_UNKNOWN, TIER_LONG_TERM)
                for r in rows if r["migration_tier"] == t]
    return {
        "advisory": True,
        "read_only": True,
        "assets": rows,
        "tier_counts": counts,
        "migration_priority": priority,
        "migration_targets": list((baseline or {}).get("pqc_target_schemes", list(DEFAULT_PQC_TARGET_SCHEMES))),
    }


def run_checks_v070(state: dict, baseline: dict) -> list[dict]:
    """Checks as released in v0.7.0 (flawed C3). Only for reproducing v0.7.0 benchmark rows."""
    return [
        check_logic_and_setpoint_integrity_v070(state, baseline),
        check_protocol_write_blocking(state, baseline),
        check_network_write_allowlist(state),
        check_firmware_signing_readiness(state, baseline),
    ]


# Demo / report order: C3 (headline weekly) → C2 (weekly) → C1 → C4 (annual)
CHECKS = (
    check_logic_and_setpoint_integrity,
    check_protocol_write_blocking,
    check_network_write_allowlist,
    check_firmware_signing_readiness,
)


def run_checks(
    state: dict,
    baseline: dict,
    moc_register=None,
    *,
    tolerance_s: float | None = None,
    as_of: datetime | None = None,
    bmc_program: "Path | str | bytes | Any | None" = None,
    bmc_invariants: "list[Any] | tuple[Any, ...] | None" = None,
    bmc_max_scans: int = 8,
    bmc_adaptive: bool = True,
    bmc_max_adaptive_scans: int = 24,
    bmc_k_induction: bool = True,
    register_map: "Path | dict | str | bytes | None" = None,
) -> list[dict]:
    """Run checks with C3 first (weekly drift/MOC headline), plus optional C5 Z3 BMC and C6 register map."""
    findings = [
        check_logic_and_setpoint_integrity(state, baseline, moc_register,
                                           tolerance_s=tolerance_s, as_of=as_of),
        check_protocol_write_blocking(state, baseline),
        check_network_write_allowlist(state),
        check_firmware_signing_readiness(state, baseline),
    ]
    if bmc_program is not None and bmc_invariants is not None:
        findings.append(
            check_bmc_formal_safety(
                bmc_program,
                bmc_invariants,
                max_scans=bmc_max_scans,
                adaptive=bmc_adaptive,
                max_adaptive_scans=bmc_max_adaptive_scans,
                k_induction=bmc_k_induction,
            )
        )
    if register_map is not None:
        findings.append(check_register_map(register_map, plc_program=bmc_program))
    return findings

def check_bmc_formal_safety(
    program_source: "Path | str | bytes | Any",
    invariants: "list[Any] | tuple[Any, ...]",
    *,
    max_scans: int = 8,
    adaptive: bool = True,
    max_adaptive_scans: int = 24,
    k_induction: bool = True,
    verify_witness: bool = True,
) -> dict:
    """C5 — Formal multi-scan-cycle safety verification via Z3 BMC (defense-only).

    Compiles a Rockwell L5X or PLCopen XML program (or accepts a pre-compiled
    PLCProgram), checks each SafetyInvariant with incremental Z3 BMC + optional
    k-induction and adaptive bound deepening, and independently replays every
    SAT counterexample trace on a concrete Python PLC simulator.
    """
    from bmc import PLCProgram, SafetyInvariant, check_invariant, compile_plc, replay_trace

    if isinstance(program_source, PLCProgram):
        program = program_source
    else:
        program = compile_plc(program_source)

    inv_objs: list[SafetyInvariant] = []
    for idx, inv in enumerate(invariants, start=1):
        if isinstance(inv, SafetyInvariant):
            inv_objs.append(inv)
        elif isinstance(inv, str):
            inv_objs.append(SafetyInvariant(
                id=f"INV_CLI_{idx:02d}",
                attack_class="INTERLOCK_BYPASS",
                description=f"User safety invariant {idx}",
                expression=inv,
            ))
        else:
            raise TypeError(f"unsupported invariant type: {type(inv).__name__}")

    from bmc.coverage import verification_gaps
    gaps = verification_gaps(program)
    if not inv_objs:
        if gaps:
            return {
                "id": "C5",
                "name": "Formal multi-scan-cycle safety (Z3 BMC)",
                "verdict": "ADVISORY",
                "summary": "C5 returned UNKNOWN: PLC logic is empty or incompletely modeled",
                "evidence": [f"UNKNOWN: {gap}" for gap in gaps],
                "bmc_results": [],
            }
        return {
            "id": "C5",
            "name": "Formal multi-scan-cycle safety (Z3 BMC)",
            "verdict": "ADVISORY",
            "summary": f"{program.controller_id}: no safety invariants supplied",
            "evidence": [f"controller={program.controller_id} fmt={program.fmt} sha256={program.source_sha256[:16]}"],
            "bmc_results": [],
        }

    bmc_results: list[dict] = []
    evidence: list[str] = [
        f"controller={program.controller_id} fmt={program.fmt} "
        f"vars={len(program.variables)} stmts={len(program.statements)} "
        f"aliases_resolved={len(program.aliases)} program_sha256={program.source_sha256[:16]}"
    ]
    any_sat = False
    any_unknown = False
    inductive_count = 0
    witnesses_verified = 0
    witnesses_total = 0

    for inv in inv_objs:
        res = check_invariant(
            program,
            inv,
            max_scans=max_scans,
            adaptive=adaptive,
            max_adaptive_scans=max_adaptive_scans,
            k_induction=k_induction,
        )
        entry = res.to_dict()
        entry["aliases_resolved"] = dict(program.aliases)
        if res.status == "SAT":
            any_sat = True
            witnesses_total += 1
            replayed = replay_trace(program, inv, res.trace) if verify_witness else None
            entry["witness_verified"] = replayed
            if replayed:
                witnesses_verified += 1
            evidence.append(
                f"FAIL {inv.id} ({inv.attack_class}): VULNERABLE at scan {res.violation_scan} "
                f"(smt2={res.smt2_sha256[:12]}, witness_verified={replayed}, {res.solve_time_ms:.1f}ms)"
            )
        elif res.status == "UNSAT":
            entry["witness_verified"] = None
            if res.verdict == "SAFE_INDUCTIVE":
                inductive_count += 1
                evidence.append(
                    f"PASS {inv.id} ({inv.attack_class}): SAFE_INDUCTIVE (unbounded k-induction, "
                    f"smt2={res.smt2_sha256[:12]}, {res.solve_time_ms:.1f}ms)"
                )
            else:
                evidence.append(
                    f"PASS {inv.id} ({inv.attack_class}): SAFE_BOUNDED up to k={res.max_scans} "
                    f"(smt2={res.smt2_sha256[:12]}, {res.solve_time_ms:.1f}ms)"
                )
        else:
            any_unknown = True
            entry["witness_verified"] = None
            reason = getattr(res, "unknown_reason", "")
            if reason:
                evidence.append(
                    f"UNKNOWN {inv.id} ({inv.attack_class}): {reason}"
                )
            else:
                evidence.append(
                    f"UNKNOWN {inv.id} ({inv.attack_class}): solver returned UNKNOWN (k={res.max_scans})"
                )
        bmc_results.append(entry)

    if any_sat:
        verdict = "FAIL"
        summary = (
            f"{witnesses_total}/{len(inv_objs)} safety invariant(s) violated "
            f"(concrete witness replay {witnesses_verified}/{witnesses_total})"
        )
    elif any_unknown:
        verdict = "ADVISORY"
        if gaps:
            summary = "C5 returned UNKNOWN: PLC logic is empty or incompletely modeled; " + "; ".join(gaps)
        else:
            summary = f"Z3 BMC returned UNKNOWN on at least one of {len(inv_objs)} invariant(s)"
    else:
        verdict = "PASS"
        summary = (
            f"{len(inv_objs)}/{len(inv_objs)} safety invariant(s) verified "
            f"({inductive_count} unbounded k-inductive, {len(inv_objs) - inductive_count} bounded)"
        )

    return {
        "id": "C5",
        "name": "Formal multi-scan-cycle safety (Z3 BMC)",
        "verdict": verdict,
        "summary": summary,
        "evidence": evidence,
        "bmc_results": bmc_results,
    }


def check_register_map(
    register_map_source: "Path | dict | str | bytes",
    *,
    plc_program: "Path | str | bytes | Any | None" = None,
    plc_safety_tags: "list[str] | tuple[str, ...] | set[str] | None" = None,
) -> dict:
    """C6 — Modbus / DNP3 register-map integrity & cross-artifact PLC safety-point check (read-only)."""
    from parsers.register_map import verify_register_map

    rep = verify_register_map(
        register_map_source,
        plc_program=plc_program,
        plc_safety_tags=plc_safety_tags,
    )
    issues = rep["issues"]
    evidence = [
        f"controller={rep['controller_id']} protocol={rep['protocol']} "
        f"registers={rep['register_count']} sha256={rep['sha256'][:16]}"
    ]
    for issue in issues:
        evidence.append(f"{issue['severity']} {issue['code']} ({issue['point_name']}): {issue['message']}")
    if issues:
        summary = f"{len(issues)} register-map safety/integrity violation(s) in {rep['protocol'].upper()} map"
    else:
        summary = f"{rep['register_count']} {rep['protocol'].upper()} register(s) verified (no overlaps, RO safety, valid scaling)"
    return {
        "id": "C6",
        "name": "Modbus/DNP3 register-map safety & integrity",
        "verdict": rep["verdict"],
        "summary": summary,
        "evidence": evidence,
        "register_map_report": rep,
    }


def verify_unified(
    *,
    baseline_path: Path,
    state_path: Path,
    bmc_program_path: Path | None = None,
    bmc_invariants: "list[Any] | tuple[Any, ...] | None" = None,
    register_map_path: Path | None = None,
    register_path: Path | None = None,
    tolerance_s: float | None = None,
    bmc_max_scans: int = 8,
    bmc_adaptive: bool = True,
    bmc_max_adaptive_scans: int = 24,
    bmc_k_induction: bool = True,
    run_label: str = "Unified C1-C5 verification",
    attestation_out: Path | None = None,
) -> tuple[list[dict], dict]:
    """Run unified C1-C4 config/drift checks + C5 Z3 BMC and sign one hybrid PQC attestation."""
    baseline = load_json(baseline_path)
    state = load_json(state_path)
    register = moc.load_register(register_path) if register_path else None
    findings = run_checks(
        state,
        baseline,
        register,
        tolerance_s=tolerance_s,
        bmc_program=bmc_program_path,
        bmc_invariants=bmc_invariants,
        bmc_max_scans=bmc_max_scans,
        bmc_adaptive=bmc_adaptive,
        bmc_max_adaptive_scans=bmc_max_adaptive_scans,
        bmc_k_induction=bmc_k_induction,
        register_map=register_map_path,
    )
    input_paths = [state_path]
    if register_path is not None:
        input_paths.append(register_path)
    if bmc_program_path is not None:
        input_paths.append(bmc_program_path)
    if register_map_path is not None:
        input_paths.append(register_map_path)
    env = make_run_attestation(
        run_label=run_label,
        baseline_path=baseline_path,
        input_paths=input_paths,
        findings=findings,
        site_id=state.get("site_id") or baseline.get("site_id", "demo"),
        controller_id=state.get("controller_id") or baseline.get("controller_id", "PLC-1"),
        baseline_id=str(baseline.get("baseline_id", "MOC-0001")),
        baseline_version=str(baseline.get("baseline_version", "1.0")),
    )
    verify_envelope(env)
    if attestation_out is not None:
        attestation_out.parent.mkdir(parents=True, exist_ok=True)
        attestation_out.write_text(json.dumps(env, indent=2) + "\n")
    return findings, env



def print_weekly_c3_report(label: str, findings: list[dict]) -> None:
    """Console lead: C3 weekly drift report before other checks."""
    c3 = next(f for f in findings if f["id"] == "C3")
    print(f"\n=== C3 WEEKLY DRIFT / MOC REPORT — {label} ===")
    print(f"Question: {c3.get('weekly_report', {}).get('headline', 'Did anything change that nobody approved?')}")
    print(f"Verdict:  {c3['verdict']} — {c3['summary']}")
    for line in c3["evidence"]:
        print(f"  {line}")


# ── Reporting ────────────────────────────────────────────────────────

COLOR = {
    "PASS": "#1a7f37",
    "FAIL": "#cf222e",
    "ADVISORY": "#9a6700",
    "N/A": "#6e7781",
}


def badge(verdict: str) -> str:
    return (
        f'<span style="background:{COLOR.get(verdict,"#6e7781")};color:#fff;'
        f'padding:2px 10px;border-radius:4px;font-weight:700;font-size:12px">'
        f'{html.escape(verdict)}</span>'
    )


def render_report(runs: list[tuple[str, list[dict]]], *,
                  baseline: dict, extra_html: str = "",
                  title: str = "Weekly Drift / Compensating-Control Verification Report") -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M ET")
    # matrix
    names = [c["name"] for c in runs[0][1]]
    ids = [c["id"] for c in runs[0][1]]
    rows = ""
    for i, (cid, name) in enumerate(zip(ids, names)):
        rows += f"<tr><td><b>{html.escape(cid)}</b> {html.escape(name)}</td>"
        for _, findings in runs:
            rows += f"<td style='text-align:center'>{badge(findings[i]['verdict'])}</td>"
        rows += "</tr>"

    detail = ""
    for label, findings in runs:
        detail += f"<h3>{html.escape(label)}</h3>"
        for f in findings:
            detail += (
                f"<div class='c'><b>{badge(f['verdict'])}</b> "
                f"<b>{html.escape(f['id'])}</b> {html.escape(f['name'])}: "
                f"{html.escape(f['summary'])}<ul>"
                + "".join(f"<li><code>{html.escape(e)}</code></li>" for e in f["evidence"])
                + "</ul></div>"
            )

    weekly_blocks = []
    for label, findings in runs:
        c3 = next(f for f in findings if f["id"] == "C3")
        wr = c3.get("weekly_report") or {}
        drift_rows = ""
        drifts = wr.get("drifts") or []
        if not drifts:
            drift_rows = "<tr><td colspan=5><i>No drift from golden baseline.</i></td></tr>"
        else:
            for d in drifts:
                tone = "#1a7f37" if d.get("moc_status") == "MOC-MATCHED" else "#cf222e"
                drift_rows += (
                    f"<tr><td><code>{html.escape(str(d.get('item')))}</code></td>"
                    f"<td>{html.escape(str(d.get('baseline')))}</td>"
                    f"<td>{html.escape(str(d.get('live')))}</td>"
                    f"<td style='color:{tone};font-weight:700'>{html.escape(str(d.get('moc_status')))}</td>"
                    f"<td>{html.escape(str(d.get('moc_match') or '—'))}"
                    + (f" · {html.escape(str(d['change_source']))}" if d.get("change_source") else "")
                    + "</td></tr>"
                )
        weekly_blocks.append(
            f"<h3>{html.escape(label)} — C3</h3>"
            f"<p style='font-size:12px'><b>Question:</b> {html.escape(wr.get('headline',''))} "
            f"· <b>Verdict:</b> {badge(c3['verdict'])} {html.escape(c3['summary'])}</p>"
            f"<table><tr><th>Item</th><th>Baseline</th><th>Live</th><th>MOC status</th><th>MOC / source</th></tr>"
            f"{drift_rows}</table>"
        )
    weekly_html = "\n".join(weekly_blocks)

    safety = "".join(
        f"<tr><td><code>{html.escape(t)}</code></td>"
        f"<td>{html.escape(str(baseline['tags'][t]))}</td></tr>"
        for t in safety_tags(baseline) if t in baseline.get("tags", {})
    )

    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"/>
<title>Cardinal Verifier — {html.escape(title)}</title>
<style>
  @page {{ size: Letter; margin: 0.55in; }}
  body {{ font-family: 'DejaVu Sans', Helvetica, Arial, sans-serif; color:#1b1f24;
         font-size:13px; line-height:1.45; margin:0; padding:28px; }}
  h1 {{ font-size:20px; margin:0 0 4px; color:#0b3d5c; }}
  h2 {{ font-size:14px; margin:16px 0 6px; color:#0b3d5c;
        border-bottom:2px solid #0b3d5c; padding-bottom:3px; }}
  h3 {{ font-size:13px; margin:12px 0 4px; }}
  .sub {{ color:#57606a; font-size:12px; margin-bottom:12px; }}
  .tag {{ display:inline-block; background:#0b3d5c; color:#fff; padding:2px 8px;
          border-radius:3px; font-size:11px; letter-spacing:0.04em; }}
  .banner {{ background:#fff8c5; border:1px solid #d4a72c; padding:8px 10px;
             border-radius:4px; font-size:12px; margin:8px 0 14px; }}
  table {{ border-collapse:collapse; width:100%; margin:6px 0 10px; }}
  th, td {{ border:1px solid #d0d7de; padding:6px 8px; text-align:left; vertical-align:top; }}
  th {{ background:#f6f8fa; font-size:12px; }}
  .c {{ margin:6px 0 10px; }}
  code {{ font-size:11.5px; }}
  .foot {{ margin-top:14px; font-size:11px; color:#57606a;
           border-top:1px solid #d0d7de; padding-top:8px; }}
</style></head><body>
<div class="tag">CARDINAL LABS · VERIFIER v{html.escape(VERIFIER_VERSION)}</div>
<h1>{html.escape(title)}</h1>
<div class="sub">{html.escape(baseline.get('plant','Cardinal Demo Water Plant'))}
 · baseline {html.escape(str(baseline.get('baseline_id')))} v{html.escape(str(baseline.get('baseline_version','1')))}
 · generated {html.escape(now)}
 · defense-only, read-only</div>
<div class="banner">Illustrative simulation on a lab model (§5.5). No real operator, device, or network was contacted. Outputs are illustrations, not field results. Field validation stages F1–F4 are planned (§12); none is in place.</div>

<h2>1. C3 weekly drift / MOC report (headline)</h2>
<p style="font-size:12px">Did anything change that nobody approved? C3 compares live PLC logic and setpoints to the golden baseline and reconciles every difference with the management-of-change log. Relevant framing for operators who already track baselines under programs such as NERC CIP-010 and process-safety MOC — this prototype does <b>not</b> claim compliance certification or field deployment.</p>
{weekly_html}

<h2>2. Golden baseline — safety-relevant tags</h2>
<table>
<tr><th>Tag</th><th>Approved value (MOC)</th></tr>
{safety}
</table>
<p style="font-size:12px;color:#57606a">Logic fingerprint {html.escape(str(baseline.get('logic_fingerprint')))} · firmware {html.escape(str(baseline.get('firmware')))} · signing {html.escape(str(baseline.get('fw_signing')))}. {html.escape(baseline.get('logic_fingerprint_note',''))}</p>

<h2>3. Pass / fail matrix (order: C3 → C2 → C1 → C4)</h2>
<table>
<tr><th>Check</th>{''.join(f'<th>{html.escape(l)}</th>' for l,_ in runs)}</tr>
{rows}
</table>

<h2>4. Findings and evidence</h2>
{detail}

{extra_html}

<div class="foot">
Cardinal Labs · Applied research lab for OT/ICS compensating-control verification.<br>
Checks (demo order): C3 weekly drift/MOC · C2 protocol write-blocking · C1 network allowlist · C4 firmware-signing readiness (annual advisory).<br>
Each run is also packaged as an in-toto-style attestation dual-signed with Ed25519 and ML-DSA-65 (FIPS 204), hybrid AND (§7). A third party holding the same input digests can rerun the verifier; the attestation does not claim the site is secure in any general sense (§7.3).
</div>
</body></html>"""


def html_to_pdf_png(html_path: Path, pdf_path: Path, png_path: Path) -> None:
    cmd = [
        "google-chrome", "--headless=new", "--disable-gpu", "--no-sandbox",
        "--allow-file-access-from-files",
        f"--print-to-pdf={pdf_path}",
        "--print-to-pdf-no-header",
        f"file://{html_path.resolve()}",
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    if not pdf_path.exists():
        (html_path.parent / "pdf_error.txt").write_text(r.stdout + "\n" + r.stderr)
        return
    # PNG preview via pdftoppm
    subprocess.run(
        ["pdftoppm", "-png", "-r", "140", "-singlefile", str(pdf_path),
         str(png_path.with_suffix(""))],
        check=False, capture_output=True, text=True, timeout=60,
    )


def write_attestation_for_run(
    *,
    run_label: str,
    state_path: Path,
    register_path: Path | None = None,
    baseline_path: Path,
    findings: list[dict],
    baseline: dict,
    state: dict,
    out_name: str,
) -> Path:
    ATTEST.mkdir(parents=True, exist_ok=True)
    env = make_run_attestation(
        run_label=run_label,
        baseline_path=baseline_path,
        input_paths=[state_path] + ([register_path] if register_path else []),
        findings=findings,
        site_id=state.get("site_id") or baseline.get("site_id", "demo"),
        controller_id=state.get("controller_id") or baseline.get("controller_id", "PLC-1"),
        baseline_id=str(baseline.get("baseline_id", "MOC-0001")),
        baseline_version=str(baseline.get("baseline_version", "1.0")),
    )
    out = ATTEST / out_name
    out.write_text(json.dumps(env, indent=2) + "\n")
    # self-check (pinned hybrid AND + PAE + freshness)
    verify_envelope(env)
    return out


# ── Modes ────────────────────────────────────────────────────────────

def run_dual(baseline_path: Path, register_path: Path | None = None,
             tolerance_s: float | None = None) -> int:
    baseline = load_json(baseline_path)
    register = moc.load_register(register_path) if register_path else None
    before_path = CONFIGS / "state_before.json"
    after_path = CONFIGS / "state_after.json"
    before = load_json(before_path)
    after = load_json(after_path)
    f_before = run_checks(before, baseline, register, tolerance_s=tolerance_s)
    f_after = run_checks(after, baseline, register, tolerance_s=tolerance_s)

    runs = [
        (before.get("label", "Run 1: as found"), f_before),
        (after.get("label", "Run 2: after fix"), f_after),
    ]
    for label, findings in runs:
        print_weekly_c3_report(label, findings)
        print(f"\n--- Supporting checks — {label} ---")
        for f in findings:
            if f["id"] == "C3":
                continue
            print(f"  {f['verdict']:9} {f['id']} {f['name']}: {f['summary']}")

    REPORTS.mkdir(parents=True, exist_ok=True)
    html_path = REPORTS / "verification_report.html"
    pdf_path = REPORTS / "verification_report.pdf"
    png_path = REPORTS / "verification_report.png"

    # Sign attestations over immutable inputs only (baseline + state), then
    # write the final report that references those envelopes. Report is never
    # a subject, so rewriting it after signing cannot invalidate digests.
    a1 = write_attestation_for_run(
        run_label=before.get("label", "Run 1: as found"),
        state_path=before_path, baseline_path=baseline_path,
        register_path=register_path, findings=f_before, baseline=baseline, state=before,
        out_name="run1_as_found.intoto.json",
    )
    a2 = write_attestation_for_run(
        run_label=after.get("label", "Run 2: after fix"),
        state_path=after_path, baseline_path=baseline_path,
        register_path=register_path, findings=f_after, baseline=baseline, state=after,
        out_name="run2_after_fix.intoto.json",
    )

    extra = f"""
<h2>5. Attestation artifacts (§7) — hybrid signatures</h2>
<p style="font-size:12px">Subjects are the golden baseline and the run's input state file (immutable). The report itself is an output and is not hashed into the envelope. Each envelope is dual-signed over the same DSSE payload with <b>Ed25519</b> and <b>ML-DSA-65</b> (NIST FIPS 204). Verification uses a hybrid AND policy: both signatures must pass.</p>
<table>
<tr><th>Run</th><th>Envelope</th><th>SHA-256</th><th>Signature policy</th></tr>
<tr><td>Run 1: as found</td><td><code>{html.escape(a1.name)}</code></td>
    <td><code>{sha256_file(a1)}</code></td><td>Ed25519 + ML-DSA-65 (AND)</td></tr>
<tr><td>Run 2: after fix</td><td><code>{html.escape(a2.name)}</code></td>
    <td><code>{sha256_file(a2)}</code></td><td>Ed25519 + ML-DSA-65 (AND)</td></tr>
</table>
<p style="font-size:12px">Library: dilithium-py (ML-DSA-65) + cryptography (Ed25519); canonicalization RFC 8785 JCS; signatures over DSSE PAE. Verifier-pinned hybrid AND (Ed25519 + ML-DSA-65). Keys are DEMO-ONLY under keys/ed25519/ and keys/mldsa65/, generated at runtime. Verify offline: <code>python attestation.py verify reports/attestations/&lt;envelope&gt;.json</code></p>
"""
    html_path.write_text(render_report(runs, baseline=baseline, extra_html=extra))
    html_to_pdf_png(html_path, pdf_path, png_path)

    print(f"\nreport html: {html_path}")
    print(f"report pdf:  {pdf_path if pdf_path.exists() else 'MISSING'}")
    print(f"report png:  {png_path if png_path.exists() else 'MISSING'}")
    print(f"attestation: {a1}")
    print(f"attestation: {a2}")
    return 0


def run_fleet(baseline_path: Path, register_path: Path | None = None,
              tolerance_s: float | None = None) -> int:
    """§6 fleet-scale demo: verify several simulated site configs, summarize."""
    baseline = load_json(baseline_path)
    register = moc.load_register(register_path) if register_path else None
    sites = sorted(FLEET_DIR.glob("*.json"))
    if not sites:
        print("no fleet configs in", FLEET_DIR, file=sys.stderr)
        return 1

    fleet_runs = []
    attest_rows = []
    coverage_numer = 0
    coverage_denom = 0
    print("=== Fleet verification (§6) ===")
    for path in sites:
        state = load_json(path)
        findings = run_checks(state, baseline, register, tolerance_s=tolerance_s)
        label = state.get("label") or path.stem
        fleet_runs.append((label, findings))
        print_weekly_c3_report(label, findings)
        print(f"Supporting — [{state.get('site_id')}/{state.get('controller_id')}] vendor={state.get('vendor')}")
        for f in findings:
            coverage_denom += 1
            # Definitive coverage only: PASS/FAIL. ADVISORY/UNKNOWN are not covered.
            if f["verdict"] in ("PASS", "FAIL"):
                coverage_numer += 1
            if f["id"] == "C3":
                continue
            print(f"  {f['verdict']:9} {f['id']} {f['name']}")
        env_path = write_attestation_for_run(
            run_label=label, state_path=path, baseline_path=baseline_path,
            register_path=register_path,
            findings=findings, baseline=baseline, state=state,
            out_name=f"fleet_{path.stem}.intoto.json",
        )
        attest_rows.append((label, env_path))

    # §6.2 metrics (toy numbers on simulated sites)
    n_sites = len(sites)
    n_controllers = len({load_json(p).get("controller_id") for p in sites})
    pass_controls = sum(
        1 for _, fs in fleet_runs for f in fs
        if f["id"] != "C4" and f["verdict"] == "PASS"
    )
    fail_controls = sum(
        1 for _, fs in fleet_runs for f in fs
        if f["id"] != "C4" and f["verdict"] == "FAIL"
    )
    coverage = coverage_numer / coverage_denom if coverage_denom else 0

    print(f"\n[fleet] definitive coverage: {coverage:.1%} "
          f"({coverage_numer} definitive / {coverage_denom} checks; "
          f"ADVISORY/UNKNOWN excluded from numerator)")
    metrics_html = f"""
<h2>4. Fleet metrics (§6.2) — simulated</h2>
<table>
<tr><th>Metric</th><th>Value</th><th>Note</th></tr>
<tr><td>Coverage</td><td>{coverage:.0%} ({coverage_numer}/{coverage_denom} checks)</td>
    <td>Share of checks with a definitive PASS/FAIL verdict; ADVISORY/UNKNOWN are not covered</td></tr>
<tr><td>Sites / controllers</td><td>{n_sites} site configs / {n_controllers} controllers</td>
    <td>Simulated only; adapters are identity maps for Generic/Alternate Modbus PLC</td></tr>
<tr><td>Control PASS / FAIL</td><td>{pass_controls} PASS · {fail_controls} FAIL</td>
    <td>Excludes advisory firmware-signing readiness</td></tr>
<tr><td>Error rates</td><td>not measured</td>
    <td>Requires seeded misconfigs on hardware testbed + engineer adjudication (F1–F2)</td></tr>
<tr><td>Time to verify</td><td>&lt;1 s / site (this prototype)</td>
    <td>Elapsed from receipt of inputs to verdicts; toy scale</td></tr>
<tr><td>Adapter effort</td><td>identity adapter for both vendors in this demo</td>
    <td>Adding a real vendor means an export adapter, not rewriting checks (§6.1)</td></tr>
</table>
<h2>5. Field validation plan (§12) — status</h2>
<table>
<tr><th>Stage</th><th>Exit criterion</th><th>Status</th></tr>
<tr><td>F1 Hardware lab</td><td>≥2 controller families; seeded misconfigs; coverage &amp; error rates</td><td>Not started</td></tr>
<tr><td>F2 Single-site shadow</td><td>Read-only on one site; engineers adjudicate every verdict</td><td>Not started</td></tr>
<tr><td>F3 Multi-site / multi-vendor</td><td>Several sites + ≥1 vendor product line; adapter effort</td><td>Not started</td></tr>
<tr><td>F4 Independent rerun</td><td>Outside party reruns a sample of attestations</td><td>Not started</td></tr>
</table>
<p style="font-size:12px">No operator or vendor partnership for these stages is in place (§12).</p>
<h2>6. Attestation envelopes</h2>
<table><tr><th>Site run</th><th>Envelope</th><th>SHA-256</th></tr>
{''.join(f'<tr><td>{html.escape(l)}</td><td><code>{html.escape(p.name)}</code></td><td><code>{sha256_file(p)}</code></td></tr>' for l,p in attest_rows)}
</table>
"""
    out_dir = REPORTS / "fleet"
    out_dir.mkdir(parents=True, exist_ok=True)
    html_path = out_dir / "fleet_summary.html"
    pdf_path = out_dir / "fleet_summary.pdf"
    png_path = out_dir / "fleet_summary.png"
    html_path.write_text(render_report(
        fleet_runs, baseline=baseline, extra_html=metrics_html,
        title="Fleet-Scale Verification Summary",
    ))
    html_to_pdf_png(html_path, pdf_path, png_path)
    print(f"\nfleet html: {html_path}")
    print(f"fleet pdf:  {pdf_path if pdf_path.exists() else 'MISSING'}")
    print(f"fleet png:  {png_path if png_path.exists() else 'MISSING'}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Cardinal Verifier (defense-only)")
    ap.add_argument("--fleet", action="store_true",
                    help="Verify all configs under configs/fleet/ (§6)")
    ap.add_argument("--baseline", default=str(CONFIGS / "golden_baseline.json"))
    ap.add_argument("--state", default=None,
                    help="Single state JSON file for unified C1-C5 verification with --bmc-program")
    ap.add_argument("--moc-register", default=str(CONFIGS / "moc_register.json"),
                    help="machine-readable MOC register (JSON); with no register every referenced "
                         "change stays unreconciled. Default: configs/moc_register.json (simulated)")
    ap.add_argument("--moc-tolerance", type=float, default=None,
                    help=f"clock tolerance in seconds for MOC validity windows "
                         f"(default {moc.DEFAULT_TOLERANCE_S:g})")
    ap.add_argument("--bmc-program", default=None,
                    help="Path to Rockwell L5X or PLCopen XML export for C5 Z3 BMC formal verification")
    ap.add_argument("--register-map", default=None,
                    help="Path to Modbus/DNP3 register-map JSON for C6 safety/integrity verification")
    ap.add_argument("--bmc-invariant", action="append", default=[],
                    help="ST boolean safety invariant expression for C5 Z3 BMC (repeatable)")
    ap.add_argument("--bmc-max-scans", type=int, default=8,
                    help="Base BMC scan-cycle horizon (default: 8)")
    ap.add_argument("--bmc-max-adaptive-scans", type=int, default=24,
                    help="Adaptive deepening max scan-cycle horizon (default: 24)")
    ap.add_argument("--no-bmc-adaptive", action="store_true",
                    help="Disable adaptive bound deepening beyond --bmc-max-scans")
    ap.add_argument("--no-bmc-k-induction", action="store_true",
                    help="Disable k-induction unbounded safety proofs")
    ap.add_argument("--attestation-out", default=None,
                    help="Output path for unified hybrid-signed .intoto.json attestation")
    args = ap.parse_args(argv)
    baseline_path = Path(args.baseline)
    reg = Path(args.moc_register)
    register_path = reg if reg.exists() else None
    if register_path is None:
        print(f"warning: MOC register {reg} not found; referenced changes cannot be reconciled",
              file=sys.stderr)
    if args.bmc_program or args.register_map:
        state_path = Path(args.state) if args.state else (CONFIGS / "state_after.json")
        out_path = Path(args.attestation_out) if args.attestation_out else (ATTEST / "unified_bmc.intoto.json")
        findings, _env = verify_unified(
            baseline_path=baseline_path,
            state_path=state_path,
            bmc_program_path=Path(args.bmc_program) if args.bmc_program else None,
            bmc_invariants=args.bmc_invariant if args.bmc_program else None,
            register_map_path=Path(args.register_map) if args.register_map else None,
            register_path=register_path,
            tolerance_s=args.moc_tolerance,
            bmc_max_scans=args.bmc_max_scans,
            bmc_adaptive=not args.no_bmc_adaptive,
            bmc_max_adaptive_scans=args.bmc_max_adaptive_scans,
            bmc_k_induction=not args.no_bmc_k_induction,
            attestation_out=out_path,
        )
        for f in findings:
            print(f"  {f['verdict']:9} {f['id']} {f['name']}: {f['summary']}")
        print(f"unified attestation: {out_path}")
        return 0
    if args.fleet:
        return run_fleet(baseline_path, register_path, args.moc_tolerance)
    return run_dual(baseline_path, register_path, args.moc_tolerance)


if __name__ == "__main__":
    raise SystemExit(main())
