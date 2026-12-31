"""Closed-Loop Adversarial Evaluation Runner (Baseline vs. Upgraded Verifier).

Evaluates all suites side-by-side:
  1. Murder Board (60 cases) — classic OT/ICS multi-scan attacks & safe controls.
  2. Cycle-1 Hard Adversarial (24 BMC + 8 Parser Stress) — deep-cycle > k=8,
     transitive L5X AliasFor chains, program-scoped tags, PLCopen/CSV stress.
  3. Cycle-2 ST / JSR / Analog / Rate-of-Change (24 BMC + 8 JSR & Register-Map
     Stress) — IEC 61131-3 CASE/MIN/MAX/LIMIT/ABS/SEL, multi-routine L5X JSR
     call graphs, PID integrator windup, PREV(var) slew-rate invariants, and
     Modbus/DNP3 register-map integrity verification.
  4. Cycle-3 IEC Function Blocks / L5X UDT & AOI / Cross-Artifact C6 (24 BMC +
     8 Cross-Artifact & AOI Stress) — SR vs. RS latch dominance, TOF/TP/R_TRIG/
     F_TRIG/CTD/CTUD blocks, L5X UDT dotted member paths & nested AOIs, and
     cross-artifact PLC [SAFETY] <-> Modbus/DNP3 register-map verification.
  5. Cycle-4 Cryptographic Migration Readiness (separate section, not a BMC
     metric) — Check C4 algorithm normalization and advisory migration tiers,
     strict boolean parsing, signing-metadata provenance, parser defaults, and
     hybrid Ed25519 + ML-DSA-65 attestation adversarial verification.
  6. Cycle-5 IEC 61131-3 / Logix integer semantics (24 BMC + 8 stress) —
     fixed-width wraparound, truncating division, MOD sign, division-by-zero
     runtime faults with path-guarded divisions, and RLL DIV/MOD/CPT/LIM.

100% local, deterministic, $0 cost, zero fabricated metrics.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmark.adversarial_bmc_suite import build_adversarial_bmc_suite
from benchmark.adversarial_gen import build_hard_adversarial_suite, build_parser_stress_suite
from benchmark.cycle2_gen import build_cycle2_bmc_suite, build_cycle2_stress_suite
from benchmark.cycle3_gen import build_cycle3_bmc_suite, build_cycle3_stress_suite
from benchmark.cycle4_gen import evaluate_cycle4
from benchmark.cycle5_gen import evaluate_cycle5_bmc, evaluate_cycle5_stress
from bmc import check_invariant, compile_plc, replay_trace
from parsers.common import ParseError
from parsers.l5x import parse_l5x_state
from parsers.plcopen import parse_plcopen_state
from parsers.register_map import verify_register_map
from parsers.scada_csv import parse_scada_csv_state


def _eval_bmc_cases(
    cases: list[Any],
    *,
    resolve_aliases: bool,
    include_program_tags: bool,
    resolve_jsr: bool = True,
    max_scans: int,
    adaptive: bool,
    max_adaptive_scans: int,
    k_induction: bool,
    verify_witnesses: bool = True,
) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    deep_tp = deep_fn = 0
    inductive = 0
    witness_ok = 0
    witness_total = 0
    t0 = time.perf_counter()

    for c in cases:
        prog = compile_plc(
            c.xml_source,
            resolve_aliases=resolve_aliases,
            include_program_tags=include_program_tags,
            resolve_jsr=resolve_jsr,
        )
        res = check_invariant(
            prog,
            c.invariant,
            max_scans=max_scans,
            adaptive=adaptive,
            max_adaptive_scans=max_adaptive_scans,
            k_induction=k_induction,
        )
        if res.status == "SAT":
            witness_total += 1
            if verify_witnesses and replay_trace(prog, c.invariant, res.trace):
                witness_ok += 1
        if res.verdict == "SAFE_INDUCTIVE":
            inductive += 1

        is_deep = getattr(c, "category", None) == "deep_cycle"
        if c.expected_status == "SAT":
            if res.status == "SAT":
                tp += 1
                if is_deep:
                    deep_tp += 1
            else:
                fn += 1
                if is_deep:
                    deep_fn += 1
        else:
            if res.status == "SAT":
                fp += 1
            else:
                tn += 1

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    precision = (tp / (tp + fp)) if (tp + fp) else 1.0
    recall = (tp / (tp + fn)) if (tp + fn) else 1.0
    fpr = (fp / (fp + tn)) if (fp + tn) else 0.0
    deep_recall = (deep_tp / (deep_tp + deep_fn)) if (deep_tp + deep_fn) else None
    witness_rate = (witness_ok / witness_total) if witness_total else 1.0

    return {
        "total": len(cases),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision * 100.0, 2),
        "recall": round(recall * 100.0, 2),
        "fpr": round(fpr * 100.0, 2),
        "deep_cycle_recall": round(deep_recall * 100.0, 2) if deep_recall is not None else None,
        "inductive_proofs": inductive,
        "safe_controls": tn + fp,
        "witness_verified": witness_ok,
        "witness_total": witness_total,
        "witness_soundness": round(witness_rate * 100.0, 2),
        "elapsed_ms": round(elapsed_ms, 2),
        "avg_ms": round(elapsed_ms / max(1, len(cases)), 2),
    }


def _eval_parser_stress() -> dict[str, Any]:
    cases = build_parser_stress_suite()
    passed = 0
    failures: list[str] = []
    t0 = time.perf_counter()

    for p in cases:
        ok = False
        try:
            if p.check_kind == "reject_parse_error":
                try:
                    if p.fmt == "l5x":
                        if "CYCLE_ALIAS" in p.raw_input:
                            compile_plc(p.raw_input)
                        else:
                            parse_l5x_state(p.raw_input)
                    elif p.fmt == "plcopen":
                        parse_plcopen_state(p.raw_input)
                    elif p.fmt == "scada_csv":
                        parse_scada_csv_state(p.raw_input)
                except ParseError:
                    ok = True
            elif p.check_kind == "must_extract_tag":
                st = parse_l5x_state(p.raw_input) if p.fmt == "l5x" else parse_plcopen_state(p.raw_input)
                ok = st["plc_live"]["tags"].get(p.expected_tag) == p.expected_value
            elif p.check_kind == "must_detect_logic_diff":
                st1 = parse_plcopen_state(p.raw_input)
                st2 = parse_plcopen_state(p.pair_input or "")
                ok = st1["plc_live"]["logic_fingerprint"] != st2["plc_live"]["logic_fingerprint"]
        except Exception:
            ok = False

        if ok:
            passed += 1
        else:
            failures.append(p.case_id)

    return {
        "passed": passed,
        "total": len(cases),
        "failures": failures,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def _eval_cycle2_stress() -> dict[str, Any]:
    cases = build_cycle2_stress_suite()
    passed = 0
    failures: list[str] = []
    t0 = time.perf_counter()

    for s in cases:
        ok = False
        try:
            if s.kind == "jsr_parse_error":
                try:
                    compile_plc(s.payload)
                except ParseError:
                    ok = True
            elif s.kind == "register_map_fail":
                rep = verify_register_map(s.payload)
                codes = {i["code"] for i in rep["issues"]}
                ok = (rep["verdict"] == "FAIL") and (s.expected_issue_code in codes)
            elif s.kind == "register_map_pass":
                rep = verify_register_map(s.payload)
                ok = (rep["verdict"] == "PASS") and (len(rep["issues"]) == 0)
        except Exception:
            ok = False

        if ok:
            passed += 1
        else:
            failures.append(s.case_id)

    return {
        "passed": passed,
        "total": len(cases),
        "failures": failures,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def _eval_cycle3_stress() -> dict[str, Any]:
    cases = build_cycle3_stress_suite()
    passed = 0
    failures: list[str] = []
    t0 = time.perf_counter()

    for s in cases:
        ok = False
        try:
            if s.kind == "cross_artifact_fail":
                rep = verify_register_map(s.payload, plc_program=s.plc_source)
                codes = {i["code"] for i in rep["issues"]}
                ok = (rep["verdict"] == "FAIL") and (s.expected_issue_code in codes)
            elif s.kind == "cross_artifact_pass":
                rep = verify_register_map(s.payload, plc_program=s.plc_source)
                ok = (rep["verdict"] == "PASS") and (len(rep["issues"]) == 0)
            elif s.kind == "aoi_parse_error":
                try:
                    compile_plc(s.payload)
                except ParseError as exc:
                    ok = "circular" in str(exc).lower() or "recurs" in str(exc).lower()
            elif s.kind == "register_map_fail":
                rep = verify_register_map(s.payload)
                codes = {i["code"] for i in rep["issues"]}
                ok = (rep["verdict"] == "FAIL") and (s.expected_issue_code in codes)
        except Exception:
            ok = False

        if ok:
            passed += 1
        else:
            failures.append(s.case_id)

    return {
        "passed": passed,
        "total": len(cases),
        "failures": failures,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def run_rsi_eval() -> dict[str, Any]:
    mb_cases = build_adversarial_bmc_suite()
    hard_cases = build_hard_adversarial_suite()
    cycle2_cases = build_cycle2_bmc_suite()
    cycle3_cases = build_cycle3_bmc_suite()

    murder_board_upgraded = _eval_bmc_cases(
        mb_cases,
        resolve_aliases=True,
        include_program_tags=True,
        max_scans=8,
        adaptive=True,
        max_adaptive_scans=24,
        k_induction=True,
    )
    hard_baseline = _eval_bmc_cases(
        hard_cases,
        resolve_aliases=False,
        include_program_tags=False,
        max_scans=8,
        adaptive=False,
        max_adaptive_scans=8,
        k_induction=False,
    )
    hard_upgraded = _eval_bmc_cases(
        hard_cases,
        resolve_aliases=True,
        include_program_tags=True,
        max_scans=8,
        adaptive=True,
        max_adaptive_scans=24,
        k_induction=True,
    )
    cycle2_upgraded = _eval_bmc_cases(
        cycle2_cases,
        resolve_aliases=True,
        include_program_tags=True,
        resolve_jsr=True,
        max_scans=8,
        adaptive=True,
        max_adaptive_scans=24,
        k_induction=True,
    )
    cycle3_upgraded = _eval_bmc_cases(
        cycle3_cases,
        resolve_aliases=True,
        include_program_tags=True,
        resolve_jsr=True,
        max_scans=8,
        adaptive=True,
        max_adaptive_scans=24,
        k_induction=True,
    )
    parser_stress = _eval_parser_stress()
    cycle2_stress = _eval_cycle2_stress()
    cycle3_stress = _eval_cycle3_stress()
    cycle4 = evaluate_cycle4()
    cycle4.pop("rows", None)
    cycle5 = evaluate_cycle5_bmc(max_scans=8, adaptive=True, max_adaptive_scans=24, k_induction=True)
    cycle5.pop("rows", None)
    cycle5_stress = evaluate_cycle5_stress()
    cycle5_stress.pop("rows", None)

    return {
        "murder_board_60": murder_board_upgraded,
        "hard_adversarial_baseline": hard_baseline,
        "hard_adversarial_upgraded": hard_upgraded,
        "cycle2_st_jsr_analog_upgraded": cycle2_upgraded,
        "cycle3_fbs_udt_aoi_upgraded": cycle3_upgraded,
        "parser_stress": parser_stress,
        "cycle2_stress_and_register_map": cycle2_stress,
        "cycle3_stress_cross_artifact_aoi": cycle3_stress,
        # Separate from BMC metrics: advisory crypto-readiness + attestation.
        "cycle4_crypto_readiness": cycle4,
        "cycle5_integer_semantics_upgraded": cycle5,
        "cycle5_stress_integer_semantics": cycle5_stress,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Cardinal Labs Closed-Loop Adversarial Evaluation")
    ap.add_argument("--json", action="store_true", help="Emit JSON metrics")
    args = ap.parse_args(argv)

    report = run_rsi_eval()
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    mb = report["murder_board_60"]
    hb = report["hard_adversarial_baseline"]
    hu = report["hard_adversarial_upgraded"]
    c2 = report["cycle2_st_jsr_analog_upgraded"]
    c3 = report["cycle3_fbs_udt_aoi_upgraded"]
    ps = report["parser_stress"]
    c2s = report["cycle2_stress_and_register_map"]
    c3s = report["cycle3_stress_cross_artifact_aoi"]

    print("=" * 114)
    print("CARDINAL LABS — CLOSED-LOOP ADVERSARIAL EVALUATION (MURDER BOARD + CYCLES 1-5)")
    print("=" * 114)
    print(f"{'Suite / Configuration':<44} {'Prec':>7} {'Rec':>7} {'DeepRec':>8} {'FPR':>7} {'k-Ind':>7} {'Witness':>9} {'Time ms':>9}")
    print("-" * 114)
    print(
        f"{'Murder Board (60 cases, Upgraded)':<44} "
        f"{mb['precision']:>6.1f}% {mb['recall']:>6.1f}% {'n/a':>8} {mb['fpr']:>6.1f}% "
        f"{mb['inductive_proofs']:>3}/{mb['safe_controls']:<3} "
        f"{mb['witness_verified']:>4}/{mb['witness_total']:<4} {mb['elapsed_ms']:>9.1f}"
    )
    print(
        f"{'Cycle-1 Hard Adversarial (24, Baseline)':<44} "
        f"{hb['precision']:>6.1f}% {hb['recall']:>6.1f}% {hb['deep_cycle_recall']:>7.1f}% {hb['fpr']:>6.1f}% "
        f"{hb['inductive_proofs']:>3}/{hb['safe_controls']:<3} "
        f"{hb['witness_verified']:>4}/{hb['witness_total']:<4} {hb['elapsed_ms']:>9.1f}"
    )
    print(
        f"{'Cycle-1 Hard Adversarial (24, Upgraded)':<44} "
        f"{hu['precision']:>6.1f}% {hu['recall']:>6.1f}% {hu['deep_cycle_recall']:>7.1f}% {hu['fpr']:>6.1f}% "
        f"{hu['inductive_proofs']:>3}/{hu['safe_controls']:<3} "
        f"{hu['witness_verified']:>4}/{hu['witness_total']:<4} {hu['elapsed_ms']:>9.1f}"
    )
    print(
        f"{'Cycle-2 ST/JSR/Analog/ROC (24, Upgraded)':<44} "
        f"{c2['precision']:>6.1f}% {c2['recall']:>6.1f}% {'n/a':>8} {c2['fpr']:>6.1f}% "
        f"{c2['inductive_proofs']:>3}/{c2['safe_controls']:<3} "
        f"{c2['witness_verified']:>4}/{c2['witness_total']:<4} {c2['elapsed_ms']:>9.1f}"
    )
    print(
        f"{'Cycle-3 FBs/UDT/AOI (24, Upgraded)':<44} "
        f"{c3['precision']:>6.1f}% {c3['recall']:>6.1f}% {'n/a':>8} {c3['fpr']:>6.1f}% "
        f"{c3['inductive_proofs']:>3}/{c3['safe_controls']:<3} "
        f"{c3['witness_verified']:>4}/{c3['witness_total']:<4} {c3['elapsed_ms']:>9.1f}"
    )
    c5 = report["cycle5_integer_semantics_upgraded"]
    print(
        f"{'Cycle-5 Integer Width/Div/MOD (24, Upgraded)':<44} "
        f"{c5['precision']:>6.1f}% {c5['recall']:>6.1f}% {'n/a':>8} {c5['fpr']:>6.1f}% "
        f"{c5['inductive_proofs']:>3}/{c5['safe_controls']:<3} "
        f"{c5['witness_verified']:>4}/{c5['witness_total']:<4} {c5['elapsed_ms']:>9.1f}"
    )
    print("-" * 114)
    print(
        f"Cycle-1 Parser & Integrity Stress:           {ps['passed']}/{ps['total']} passed ({ps['elapsed_ms']:.1f} ms) "
        f"| Failures: {ps['failures'] or 'none'}"
    )
    print(
        f"Cycle-2 JSR & Register-Map Stress:           {c2s['passed']}/{c2s['total']} passed ({c2s['elapsed_ms']:.1f} ms) "
        f"| Failures: {c2s['failures'] or 'none'}"
    )
    print(
        f"Cycle-3 Cross-Artifact & AOI Stress:         {c3s['passed']}/{c3s['total']} passed ({c3s['elapsed_ms']:.1f} ms) "
        f"| Failures: {c3s['failures'] or 'none'}"
    )
    c4 = report["cycle4_crypto_readiness"]
    print(
        f"Cycle-4 Crypto Readiness & Hybrid Attestation: {c4['passed']}/{c4['total']} passed "
        f"(accuracy {c4['accuracy']:.1f}%) | missed risks {c4['missed_risks']}/{c4['risk_cases']} "
        f"| false warnings {c4['false_warnings']}/{c4['pq_safe_cases']} "
        f"| unknown handled {c4['unknown_handled']}/{c4['unknown_cases']} "
        f"| Failures: {c4['failures'] or 'none'}"
    )
    c5s = report["cycle5_stress_integer_semantics"]
    print(
        f"Cycle-5 Integer Semantics Stress:            {c5s['passed']}/{c5s['total']} passed ({c5s['elapsed_ms']:.1f} ms) "
        f"| errors {c5['errors']} | false inductive proofs {c5['false_inductive_proofs']} "
        f"| Failures: {c5s['failures'] or 'none'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
