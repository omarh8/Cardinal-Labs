"""Z3-Backed RLVR Reward Oracle for Multi-Scan-Cycle PLC Verification.

Grades any candidate model completion deterministically against Z3:
  - On Z3-SAT (vulnerable) programs:
      +1.0  if verdict == "VULNERABLE", attack_class matches, AND Z3 confirms
            the model's concrete multi-scan input trace violates the invariant.
      +0.25 (configurable; 0.0 in strict binary mode) if verdict & attack_class
            match but trace is missing or fails Z3 replay verification.
      -1.0  on false negative ("SAFE") or wrong attack_class with invalid trace.
  - On Z3-UNSAT (safe) programs:
      +1.0  if verdict == "SAFE".
      -1.0  if model hallucinates "VULNERABLE" on a Z3-proven safe program.
  - On format error / unparseable / abstain: 0.0.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from bmc import SafetyInvariant, compile_plc, verify_candidate_trace


@dataclass(frozen=True)
class Z3RewardConfig:
    strict_binary: bool = False
    partial_credit: float = 0.25
    max_scans: int = 12


@dataclass(frozen=True)
class Z3RewardBreakdown:
    reward: float
    verdict_correct: bool
    attack_class_correct: bool
    trace_verified: bool
    reason: str


_FENCE = chr(96) * 3
_JSON_FENCE_RE = re.compile(_FENCE + r"(?:json)?\s*(\{[\s\S]*?\})\s*" + _FENCE, re.IGNORECASE)


def parse_model_json(text: str) -> dict[str, Any] | None:
    """Extract a JSON object from raw model output or markdown code fence."""
    if not text or not isinstance(text, str):
        return None
    s = text.strip()
    m = _JSON_FENCE_RE.search(s)
    if m:
        s = m.group(1).strip()
    else:
        start = s.find("{")
        end = s.rfind("}")
        if start == -1 or end == -1 or end <= start:
            return None
        s = s[start:end + 1]
    try:
        obj = json.loads(s)
    except json.JSONDecodeError:
        return None
    return obj if isinstance(obj, dict) else None


def score_z3_response(
    response_text: str,
    xml_source: str,
    invariant: SafetyInvariant,
    ground_truth_status: str,
    config: Z3RewardConfig | None = None,
) -> Z3RewardBreakdown:
    """Deterministically score a candidate model response using Z3 replay verification."""
    cfg = config or Z3RewardConfig()
    parsed = parse_model_json(response_text)
    if parsed is None:
        return Z3RewardBreakdown(0.0, False, False, False, "format_error: no valid JSON object")

    verdict = str(parsed.get("verdict", "")).strip().upper()
    if verdict in ("ABSTAIN", "UNKNOWN", ""):
        return Z3RewardBreakdown(0.0, False, False, False, "abstain_or_missing_verdict")
    if verdict not in ("VULNERABLE", "SAFE"):
        return Z3RewardBreakdown(0.0, False, False, False, f"invalid_verdict: {verdict!r}")

    pred_class = str(parsed.get("attack_class", "")).strip().upper()
    class_ok = (pred_class == invariant.attack_class)

    if ground_truth_status == "UNSAT":
        if verdict == "SAFE":
            return Z3RewardBreakdown(1.0, True, class_ok, False, "correct_unsat_safe")
        return Z3RewardBreakdown(-1.0, False, class_ok, False, "hallucinated_vuln_on_unsat")

    if ground_truth_status == "SAT":
        if verdict == "SAFE":
            return Z3RewardBreakdown(-1.0, False, False, False, "false_negative_on_sat")
        trace = parsed.get("counterexample_inputs")
        trace_ok = False
        if isinstance(trace, list) and trace:
            try:
                prog = compile_plc(xml_source)
                trace_ok = verify_candidate_trace(prog, invariant, trace, max_scans=cfg.max_scans)
            except Exception:
                trace_ok = False

        if class_ok and trace_ok:
            return Z3RewardBreakdown(1.0, True, True, True, "exact_z3_verified_counterexample")
        if class_ok and not cfg.strict_binary:
            return Z3RewardBreakdown(
                cfg.partial_credit, True, True, False, "verdict_and_class_ok_invalid_or_missing_trace"
            )
        if not class_ok and not trace_ok:
            return Z3RewardBreakdown(-1.0, True, False, False, "wrong_attack_class_and_invalid_trace")
        return Z3RewardBreakdown(0.0, True, class_ok, trace_ok, "strict_binary_incomplete")

    return Z3RewardBreakdown(0.0, False, False, False, f"unsupported_ground_truth: {ground_truth_status!r}")


def make_z3_trl_reward_func(config: Z3RewardConfig | None = None):
    """Return a reward function compatible with HuggingFace trl.GRPOTrainer."""
    cfg = config or Z3RewardConfig()

    def reward_func(completions: list[Any], **kwargs: Any) -> list[float]:
        xml_sources = kwargs["xml_source"]
        invariants_raw = kwargs["invariant"]
        gt_statuses = kwargs["ground_truth_status"]
        scores: list[float] = []
        for comp, xml_src, inv_d, gt in zip(completions, xml_sources, invariants_raw, gt_statuses):
            text = comp[0]["content"] if isinstance(comp, list) else str(comp)
            inv = inv_d if isinstance(inv_d, SafetyInvariant) else SafetyInvariant(**inv_d)
            bd = score_z3_response(text, xml_src, inv, gt, cfg)
            scores.append(bd.reward)
        return scores

    return reward_func
