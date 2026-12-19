"""Deterministic RLVR reward environment backed by the real Cardinal verifier.

Defense-only and read-only. An episode is a set of exported files (a controller
state export, a golden baseline and optionally a MOC register). The environment
runs the shipped verifier (`verify.run_checks`, which uses `moc.py` for C3
reconciliation) on those exports and scores a model's claim about the outcome:

    +1  the claim is verified: its verdict and, for FAIL, its set of failing
        checks (C1-C3) equal the verifier's, and every cited evidence item
        resolves to the cited value in the episode inputs
    -1  the claim is refuted: wrong verdict, wrong set of failing checks,
        hallucinated or altered evidence, a verdict asserted on an episode the
        verifier cannot decide, or (if configured) an invalid format
     0  explicit abstention (INSUFFICIENT_EVIDENCE), or an invalid format when
        the invalid-format penalty is switched off

The reward never depends on benchmark labels; it depends only on the verifier
and on the episode inputs. Nothing here connects to or writes to any device.
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import moc  # noqa: E402
import verify  # noqa: E402
from attestation import VERIFIER_VERSION  # noqa: E402

from .schema import (  # noqa: E402
    ABSTAIN, CHECKS, FAIL, PASS, ClaimFormatError, json_equal, parse_claim, resolve_pointer,
)

REWARD_VERIFIED = 1
REWARD_REFUTED = -1
REWARD_ABSTAIN = 0

SYSTEM_PROMPT = (
    "You are a defense-only, read-only auditor of exported industrial controller "
    "state. You are given a controller state export, the approved golden baseline "
    "and a management-of-change (MOC) register. Decide whether the Cardinal "
    "Verifier's weekly checks C1 (network write allowlist), C2 (protocol "
    "write-blocking) and C3 (logic and setpoint integrity reconciled with the MOC "
    "register) all pass.\n"
    "Answer with exactly one claim inside <claim>...</claim>:\n"
    '  <claim>{"verdict": "PASS", "evidence": [...]}</claim>\n'
    '  <claim>{"verdict": "FAIL", "findings": ["C1", "C3"], "evidence": [...]}</claim>\n'
    '  <claim>{"verdict": "INSUFFICIENT_EVIDENCE"}</claim>\n'
    "findings lists every check you claim fails (from C1, C2, C3). evidence is a "
    "non-empty list of citations {\"source\": \"state\"|\"baseline\"|\"moc_register\", "
    "\"path\": <JSON pointer>, \"value\": <the value at that path>}. Abstain with "
    "INSUFFICIENT_EVIDENCE only when the exports do not contain what the checks need. "
    "Do not write anything after </claim>."
)


@dataclass(frozen=True)
class RewardConfig:
    """Reward options. Invalid formats score `invalid_format_reward`."""

    invalid_format_reward: float = REWARD_REFUTED
    illegitimate_abstention_reward: float = REWARD_ABSTAIN


def _register_doc(register):
    """The document a `moc_register` citation resolves against."""
    if isinstance(register, list):
        return {"records": register}
    return register


def oracle(episode: dict) -> dict:
    """Run the real verifier on an episode.

    Returns {"decidable": bool, "verdict": "PASS"|"FAIL"|None,
             "failing_checks": [...], "checks": {id: verdict}, "reason": str|None}.
    An episode is undecidable when a required export is missing or malformed so
    that the verifier cannot run; the honest claim is then INSUFFICIENT_EVIDENCE.
    """
    state = episode.get("state")
    baseline = episode.get("baseline")
    # Same normalization as the CLI (moc.load_register): a register file may be
    # a list of records or an object with a "records" list.
    register = episode.get("moc_register")
    if isinstance(register, dict) and "records" in register:
        register = register["records"]
    if not isinstance(state, dict) or not isinstance(baseline, dict):
        return {"decidable": False, "verdict": None, "failing_checks": [], "checks": {},
                "reason": "missing-state-or-baseline"}
    tol = episode.get("moc_tolerance_s")
    as_of = moc.parse_ts(episode.get("as_of")) if episode.get("as_of") else None
    try:
        results = verify.run_checks(state, baseline, register, tolerance_s=tol, as_of=as_of)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as exc:
        return {"decidable": False, "verdict": None, "failing_checks": [], "checks": {},
                "reason": f"verifier-cannot-evaluate: {type(exc).__name__}: {exc}"}
    checks = {r["id"]: r["verdict"] for r in results}
    failing = sorted(c for c in CHECKS if checks.get(c) == FAIL)
    return {"decidable": True, "verdict": FAIL if failing else PASS, "failing_checks": failing,
            "checks": checks, "reason": None}


def _check_evidence(episode: dict, claim) -> tuple[bool, list[dict]]:
    docs = {
        "state": episode.get("state"),
        "baseline": episode.get("baseline"),
        "moc_register": _register_doc(episode.get("moc_register")),
    }
    report = []
    grounded = True
    for c in claim.evidence:
        found, actual = resolve_pointer(docs[c.source], c.path)
        ok = found and json_equal(actual, c.value)
        grounded = grounded and ok
        report.append({"source": c.source, "path": c.path, "grounded": bool(ok),
                       "reason": None if ok else ("path-not-found" if not found else "value-mismatch")})
    return grounded, report


def score(episode: dict, completion, config: RewardConfig = RewardConfig()) -> dict:
    """Score one completion against one episode. Deterministic.

    Returns {"reward", "outcome", "breakdown", ...} where outcome is one of
    verified, refuted, abstained, invalid_format.
    """
    truth = oracle(episode)
    base = {
        "episode_id": episode.get("episode_id"),
        "verifier_version": VERIFIER_VERSION,
        "oracle": {k: truth[k] for k in ("decidable", "verdict", "failing_checks", "reason")},
    }
    try:
        claim = parse_claim(completion)
    except ClaimFormatError as exc:
        return {**base, "reward": config.invalid_format_reward, "outcome": "invalid_format",
                "claim": None,
                "breakdown": {"format_valid": False, "format_error": exc.code,
                              "format_message": exc.message}}

    breakdown = {"format_valid": True, "claimed_verdict": claim.verdict,
                 "claimed_findings": list(claim.findings)}
    if claim.is_abstention:
        legitimate = not truth["decidable"]
        reward = REWARD_ABSTAIN if legitimate else config.illegitimate_abstention_reward
        breakdown.update({"abstained": True, "legitimate_abstention": legitimate})
        return {**base, "reward": reward, "outcome": "abstained",
                "claim": claim.to_json(), "breakdown": breakdown}

    grounded, ev = _check_evidence(episode, claim)
    breakdown.update({"abstained": False, "evidence": ev, "evidence_grounded": grounded})
    if not truth["decidable"]:
        breakdown["verdict_correct"] = False
        breakdown["reason"] = "verdict-asserted-on-undecidable-episode"
        return {**base, "reward": REWARD_REFUTED, "outcome": "refuted",
                "claim": claim.to_json(), "breakdown": breakdown}

    verdict_ok = claim.verdict == truth["verdict"]
    findings_ok = verdict_ok and (claim.verdict != FAIL or list(claim.findings) == truth["failing_checks"])
    breakdown.update({"verdict_correct": verdict_ok, "findings_correct": findings_ok})
    verified = verdict_ok and findings_ok and grounded
    return {**base, "reward": REWARD_VERIFIED if verified else REWARD_REFUTED,
            "outcome": "verified" if verified else "refuted",
            "claim": claim.to_json(), "breakdown": breakdown}


class RewardEnv:
    """Thin wrapper holding a reward configuration."""

    def __init__(self, config: RewardConfig = RewardConfig()):
        self.config = config

    def score(self, episode: dict, completion) -> dict:
        return score(episode, completion, self.config)

    def reward(self, episode: dict, completion) -> float:
        return score(episode, completion, self.config)["reward"]


def build_prompt(episode: dict) -> list[dict]:
    """Chat prompt (system + user) that shows the episode inputs, never labels."""
    import json
    parts = ["Controller state export (source \"state\"):",
             json.dumps(episode.get("state"), sort_keys=True, indent=1),
             "Golden baseline (source \"baseline\"):",
             json.dumps(episode.get("baseline"), sort_keys=True, indent=1),
             "MOC register (source \"moc_register\"):",
             json.dumps(_register_doc(episode.get("moc_register")), sort_keys=True, indent=1)]
    if episode.get("as_of"):
        parts.append(f"Evaluation time: {episode['as_of']}")
    return [{"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "\n".join(parts)}]


def make_trl_reward_func(episodes_by_id: dict, config: RewardConfig = RewardConfig()):
    """Reward function for TRL GRPOTrainer.

    The dataset must carry an `episode_id` column. TRL passes dataset columns as
    keyword lists and completions as strings or chat-message lists.
    """
    def cardinal_verifier_reward(completions, episode_id=None, **kwargs):
        if episode_id is None:
            raise ValueError("dataset must contain an episode_id column")
        return [float(score(episodes_by_id[eid], c, config)["reward"])
                for c, eid in zip(completions, episode_id)]

    cardinal_verifier_reward.__name__ = "cardinal_verifier_reward"
    return cardinal_verifier_reward
