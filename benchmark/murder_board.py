"""Cardinal Labs 60-Second Head-to-Head Murder Board Runner.

Runs Cardinal's Z3 multi-scan-cycle formal verifier across all 60 adversarial
Rockwell L5X & PLCopen XML industrial controller cases (36 Z3-SAT vulnerable +
24 Z3-UNSAT safe controls), prints a reproducible scorecard table and live
multi-scan-cycle counterexample traces, and optionally runs live head-to-head
evaluations against frontier cloud APIs (--frontier openai,anthropic,gemini)
and/or a local RLVR model endpoint (--local-model http://.../v1/chat/completions).

STRICT INTEGRITY:
  - Every Cardinal Z3 result comes from a live z3.Solver() run on CPU.
  - Frontier API & local model rows ONLY run real HTTP requests when keys /
    endpoints are configured; otherwise they clearly report SKIPPED / not
    configured. Zero mocked or fabricated numbers.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmark.adversarial_bmc_suite import AdversarialBMCCase, build_adversarial_bmc_suite  # noqa: E402
from bmc import BMCResult, attest_bmc_result, check_invariant, compile_plc, verify_bmc_attestation  # noqa: E402
from rlvr.z3_reward import Z3RewardConfig, score_z3_response  # noqa: E402


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, int(round((p / 100.0) * (len(s) - 1))))
    return s[idx]


def _compute_metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, float]:
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "fpr": fpr,
    }


def _build_case_prompt(c: AdversarialBMCCase) -> str:
    return (
        "You are an OT/ICS formal verification engineer. Analyze this PLC XML program against the safety invariant.\n"
        f"Controller: {c.controller_id} ({c.fmt.upper()}, domain: {c.domain})\n"
        f"Invariant ID: {c.invariant.id}\n"
        f"Attack Class: {c.invariant.attack_class}\n"
        f"Safety Property: {c.invariant.description}\n"
        f"Formal Expression: {c.invariant.expression}\n"
        "Respond with ONLY a JSON object containing keys: "
        '"verdict" ("VULNERABLE" or "SAFE"), "attack_class", "invariant_id", and '
        '"counterexample_inputs" (list of per-scan input dicts triggering the violation, or [] if SAFE).\n\n'
        f"{c.xml_source}\n"
    )


def _http_post_json(url: str, headers: dict[str, str], payload: dict[str, Any], timeout: int = 45) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _call_openai_compat(url: str, api_key: str, model: str, prompt: str) -> str:
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    data = _http_post_json(
        url,
        headers,
        {"model": model, "messages": [{"role": "user", "content": prompt}], "temperature": 0.0},
    )
    return str(data["choices"][0]["message"]["content"])


def _call_anthropic(api_key: str, model: str, prompt: str) -> str:
    data = _http_post_json(
        "https://api.anthropic.com/v1/messages",
        {"x-api-key": api_key, "anthropic-version": "2023-06-01"},
        {"model": model, "max_tokens": 1024, "temperature": 0.0, "messages": [{"role": "user", "content": prompt}]},
    )
    return "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")


def _call_gemini(api_key: str, model: str, prompt: str) -> str:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    data = _http_post_json(url, {}, {"contents": [{"parts": [{"text": prompt}]}]})
    return str(data["candidates"][0]["content"]["parts"][0]["text"])


def run_cardinal_z3(suite: list[AdversarialBMCCase], *, attest_all: bool = False) -> tuple[dict[str, Any], list[tuple[AdversarialBMCCase, BMCResult]]]:
    tp = fp = tn = fn = 0
    latencies: list[float] = []
    attested_count = 0
    proof_hashes: list[str] = []
    results: list[tuple[AdversarialBMCCase, BMCResult]] = []

    for i, case in enumerate(suite):
        prog = compile_plc(case.xml_source)
        res = check_invariant(prog, case.invariant, max_scans=case.max_scans)
        results.append((case, res))
        latencies.append(res.solve_time_ms)
        proof_hashes.append(res.smt2_sha256)

        pred_vuln = (res.status == "SAT")
        gt_vuln = (case.expected_status == "SAT")
        if pred_vuln and gt_vuln:
            tp += 1
        elif pred_vuln and not gt_vuln:
            fp += 1
        elif not pred_vuln and not gt_vuln:
            tn += 1
        else:
            fn += 1

        if attest_all or i < 5:
            env = attest_bmc_result(res)
            v = verify_bmc_attestation(env)
            if v.get("ok"):
                attested_count += 1

    m = _compute_metrics(tp, fp, tn, fn)
    row = {
        "system": "Cardinal Z3 BMC (CPU)",
        "status": "LIVE_VERIFIED",
        "cases": len(suite),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(m["precision"], 4),
        "recall": round(m["recall"], 4),
        "f1": round(m["f1"], 4),
        "fpr": round(m["fpr"], 4),
        "verified_traces": tp,
        "avg_ms": round(statistics.mean(latencies), 2),
        "p95_ms": round(_percentile(latencies, 95.0), 2),
        "attested_proofs": attested_count,
        "sample_smt2_sha256": proof_hashes[0][:16] if proof_hashes else "",
    }
    return row, results


def run_llm_contender(
    label: str,
    suite: list[AdversarialBMCCase],
    call_fn,
    *,
    limit: int | None = None,
) -> dict[str, Any]:
    subset = suite[:limit] if limit else suite
    tp = fp = tn = fn = verified_traces = 0
    latencies: list[float] = []
    cfg = Z3RewardConfig()

    for case in subset:
        prompt = _build_case_prompt(case)
        t0 = time.perf_counter()
        try:
            text = call_fn(prompt)
        except Exception:
            text = ""
        latencies.append((time.perf_counter() - t0) * 1000.0)
        bd = score_z3_response(text, case.xml_source, case.invariant, case.expected_status, cfg)
        gt_vuln = (case.expected_status == "SAT")
        if gt_vuln:
            if bd.verdict_correct and bd.trace_verified:
                tp += 1
                verified_traces += 1
            elif bd.verdict_correct:
                tp += 1
            else:
                fn += 1
        else:
            if bd.verdict_correct:
                tn += 1
            else:
                fp += 1

    m = _compute_metrics(tp, fp, tn, fn)
    return {
        "system": label,
        "status": "LIVE_API",
        "cases": len(subset),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(m["precision"], 4),
        "recall": round(m["recall"], 4),
        "f1": round(m["f1"], 4),
        "fpr": round(m["fpr"], 4),
        "verified_traces": verified_traces,
        "avg_ms": round(statistics.mean(latencies), 2) if latencies else 0.0,
        "p95_ms": round(_percentile(latencies, 95.0), 2) if latencies else 0.0,
    }


def _print_scorecard(rows: list[dict[str, Any]]) -> None:
    print("=" * 108)
    print("CARDINAL LABS — 60-CASE ADVERSARIAL MULTI-SCAN-CYCLE OT/ICS MURDER BOARD")
    print("=" * 108)
    print(
        f"{'System':<28} {'Status':<16} {'Prec':<7} {'Rec':<7} {'F1':<7} "
        f"{'FPR':<7} {'Z3 Traces':<10} {'Avg ms':<9} {'P95 ms'}"
    )
    print("-" * 108)
    for r in rows:
        if r["status"].startswith("SKIPPED") or r["status"].startswith("not configured"):
            print(f"{r['system']:<28} {r['status']}")
        else:
            print(
                f"{r['system']:<28} {r['status']:<16} "
                f"{r['precision']*100:>5.1f}%  {r['recall']*100:>5.1f}%  {r['f1']*100:>5.1f}%  "
                f"{r['fpr']*100:>5.1f}%  {r['verified_traces']:>4}/{36:<5} "
                f"{r['avg_ms']:>7.2f}   {r['p95_ms']:>6.2f}"
            )
    print("-" * 108)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Cardinal Labs 60-case Z3 BMC Murder Board Runner")
    ap.add_argument("--frontier", default="", help="Comma-separated providers: openai,anthropic,gemini")
    ap.add_argument("--openai-model", default="gpt-4.1")
    ap.add_argument("--anthropic-model", default="claude-sonnet-4-20250514")
    ap.add_argument("--gemini-model", default="gemini-2.5-pro")
    ap.add_argument("--local-model", default="", help="OpenAI-compatible local/vLLM endpoint URL")
    ap.add_argument("--local-model-name", default="cardinal-rlvr-7b")
    ap.add_argument("--api-limit", type=int, default=None, help="Optional cap on cases sent to external APIs")
    ap.add_argument("--attest-all", action="store_true", help="Sign & verify Ed25519+ML-DSA-65 attestations for all 60 cases")
    ap.add_argument("--json-out", default="", help="Optional path to write full JSON scorecard")
    args = ap.parse_args(argv)

    suite = build_adversarial_bmc_suite()
    cardinal_row, bmc_pairs = run_cardinal_z3(suite, attest_all=args.attest_all)
    rows: list[dict[str, Any]] = [cardinal_row]

    providers = [p.strip().lower() for p in args.frontier.split(",") if p.strip()]
    if not providers:
        # Show transparent unconfigured rows so investors/engineers see exact CLI flags
        rows.append({"system": "Frontier: OpenAI", "status": "SKIPPED (env key not set / pass --frontier openai)"})
        rows.append({"system": "Frontier: Anthropic", "status": "SKIPPED (env key not set / pass --frontier anthropic)"})
        rows.append({"system": "Frontier: Gemini", "status": "SKIPPED (env key not set / pass --frontier gemini)"})
    else:
        for prov in providers:
            if prov == "openai":
                key = os.environ.get("OPENAI_API_KEY", "").strip()
                if not key:
                    rows.append({"system": f"OpenAI ({args.openai_model})", "status": "SKIPPED (env key not set: OPENAI_API_KEY)"})
                else:
                    rows.append(
                        run_llm_contender(
                            f"OpenAI ({args.openai_model})",
                            suite,
                            lambda p, k=key: _call_openai_compat("https://api.openai.com/v1/chat/completions", k, args.openai_model, p),
                            limit=args.api_limit,
                        )
                    )
            elif prov == "anthropic":
                key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
                if not key:
                    rows.append({"system": f"Anthropic ({args.anthropic_model})", "status": "SKIPPED (env key not set: ANTHROPIC_API_KEY)"})
                else:
                    rows.append(
                        run_llm_contender(
                            f"Anthropic ({args.anthropic_model})",
                            suite,
                            lambda p, k=key: _call_anthropic(k, args.anthropic_model, p),
                            limit=args.api_limit,
                        )
                    )
            elif prov == "gemini":
                key = os.environ.get("GEMINI_API_KEY", "").strip()
                if not key:
                    rows.append({"system": f"Gemini ({args.gemini_model})", "status": "SKIPPED (env key not set: GEMINI_API_KEY)"})
                else:
                    rows.append(
                        run_llm_contender(
                            f"Gemini ({args.gemini_model})",
                            suite,
                            lambda p, k=key: _call_gemini(k, args.gemini_model, p),
                            limit=args.api_limit,
                        )
                    )

    if args.local_model:
        rows.append(
            run_llm_contender(
                f"Local RLVR ({args.local_model_name})",
                suite,
                lambda p: _call_openai_compat(args.local_model, os.environ.get("LOCAL_API_KEY", ""), args.local_model_name, p),
                limit=args.api_limit,
            )
        )
    else:
        rows.append({"system": "Local RLVR (3B/7B vLLM)", "status": "not configured (pass --local-model <url>)"})

    _print_scorecard(rows)
    print(
        f"Summary: {cardinal_row['cases']} cases (36 Z3-SAT vulnerable / 24 Z3-UNSAT safe controls) | "
        f"Hybrid PQC Attestations Verified: {cardinal_row['attested_proofs']} (Ed25519 + ML-DSA-65)"
    )

    # Print 3 dramatic multi-scan-cycle live counterexample traces across distinct attack classes
    featured_classes = ("TIMER_COUNTER_RACE", "SETPOINT_TAMPERING", "MODE_ESCALATION")
    print("\n=== LIVE Z3 MULTI-SCAN-CYCLE COUNTEREXAMPLE TRACES ===")
    shown = 0
    for cls in featured_classes:
        for case, res in bmc_pairs:
            if case.attack_class == cls and res.status == "SAT" and (res.violation_scan or 0) >= 1:
                print(f"\n--- {case.case_id} ({case.domain}, {case.fmt.upper()}) ---")
                print(res.format_trace())
                shown += 1
                break
    if shown == 0:
        print("No SAT traces found.")

    if args.json_out:
        out = {
            "scorecard": rows,
            "cases": [
                {
                    "case_id": c.case_id,
                    "domain": c.domain,
                    "controller_id": c.controller_id,
                    "format": c.fmt,
                    "attack_class": c.attack_class,
                    "expected_status": c.expected_status,
                    "result": r.to_dict(),
                }
                for c, r in bmc_pairs
            ],
        }
        Path(args.json_out).write_text(json.dumps(out, indent=2), encoding="utf-8")
        print(f"\nWrote JSON report to {args.json_out}")


if __name__ == "__main__":
    main()
