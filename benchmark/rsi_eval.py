"""Closed-Loop Adversarial Evaluation Runner (Baseline vs. Upgraded Verifier).

Evaluates both the 60-case OT/ICS Murder Board and the 24-case Hard Adversarial
BMC Suite + 8-case Parser Stress Suite side-by-side:
  - Baseline: fixed k=8 horizon, no alias resolution, no program-scoped tags,
    no k-induction, no adaptive bound deepening.
  - Upgraded: incremental O(k) Z3 BMC, transitive L5X AliasFor resolution,
    program-scoped & POU-local tag extraction, sound k-induction proofs,
    adaptive bound deepening (up to k=24), and solver-independent concrete
    Python witness replay verification on every SAT counterexample.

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
from bmc import check_invariant, compile_plc, replay_trace
from parsers.common import ParseError
from parsers.l5x import parse_l5x_state
from parsers.plcopen import parse_plcopen_state
from parsers.scada_csv import parse_scada_csv_state


def _eval_bmc_cases(
    cases: list[Any],
    *,
    resolve_aliases: bool,
    include_program_tags: bool,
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


def run_rsi_eval() -> dict[str, Any]:
    mb_cases = build_adversarial_bmc_suite()
    hard_cases = build_hard_adversarial_suite()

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
    parser_stress = _eval_parser_stress()

    return {
        "murder_board_60": murder_board_upgraded,
        "hard_adversarial_baseline": hard_baseline,
        "hard_adversarial_upgraded": hard_upgraded,
        "parser_stress": parser_stress,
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
    ps = report["parser_stress"]

    print("=" * 108)
    print("CARDINAL LABS — CLOSED-LOOP ADVERSARIAL EVALUATION (BASELINE vs. UPGRADED VERIFIER)")
    print("=" * 108)
    print(f"{'Suite / Configuration':<38} {'Prec':>7} {'Rec':>7} {'DeepRec':>8} {'FPR':>7} {'k-Ind':>7} {'Witness':>9} {'Time ms':>9}")
    print("-" * 108)
    print(
        f"{'Murder Board (60 cases, Upgraded)':<38} "
        f"{mb['precision']:>6.1f}% {mb['recall']:>6.1f}% {'n/a':>8} {mb['fpr']:>6.1f}% "
        f"{mb['inductive_proofs']:>3}/{mb['safe_controls']:<3} "
        f"{mb['witness_verified']:>4}/{mb['witness_total']:<4} {mb['elapsed_ms']:>9.1f}"
    )
    print(
        f"{'Hard Adversarial (24 cases, Baseline)':<38} "
        f"{hb['precision']:>6.1f}% {hb['recall']:>6.1f}% {hb['deep_cycle_recall']:>7.1f}% {hb['fpr']:>6.1f}% "
        f"{hb['inductive_proofs']:>3}/{hb['safe_controls']:<3} "
        f"{hb['witness_verified']:>4}/{hb['witness_total']:<4} {hb['elapsed_ms']:>9.1f}"
    )
    print(
        f"{'Hard Adversarial (24 cases, Upgraded)':<38} "
        f"{hu['precision']:>6.1f}% {hu['recall']:>6.1f}% {hu['deep_cycle_recall']:>7.1f}% {hu['fpr']:>6.1f}% "
        f"{hu['inductive_proofs']:>3}/{hu['safe_controls']:<3} "
        f"{hu['witness_verified']:>4}/{hu['witness_total']:<4} {hu['elapsed_ms']:>9.1f}"
    )
    print("-" * 108)
    print(
        f"Adversarial Parser & Integrity Stress: {ps['passed']}/{ps['total']} passed ({ps['elapsed_ms']:.1f} ms) "
        f"| Failures: {ps['failures'] or 'none'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
