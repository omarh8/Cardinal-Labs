#!/usr/bin/env python3
"""CPU end-to-end smoke test of the Cardinal RLVR reward loop.

    python3 -m rlvr.smoke_train            (from the repository root)
    python3 rlvr/smoke_train.py --json

THIS IS NOT A FOUNDATION MODEL AND NOT A TRAINED 8B MODEL. It is a loop
verification test: a tiny tabular softmax policy (pure Python, standard
library only) is trained with a GRPO-style group-relative policy gradient in
which every sampled completion is scored by the real deterministic verifier
through `rlvr.env.score`. Its purpose is to show that episodes, claim parsing,
the +1 / -1 / 0 reward, the policy update and held-out evaluation are wired
together end to end and run deterministically on a CPU in a few seconds.

How it works
* Each episode is reduced to a small key: whether required inputs are missing,
  plus six yes/no observations read directly from the exports (integrity
  monitor degraded, logic fingerprint drift, firmware drift, safety-tag drift,
  write allowlist not limited to the approved HMI, proxy disabled or missing a
  protected tag or write function code). These are observations, not verifier
  verdicts; the reward still comes only from `verify.run_checks`.
* The policy holds logits over 10 actions for each observed key: PASS, FAIL
  with each of the 7 non-empty subsets of {C1, C2, C3}, abstain, and an
  invalid output. PASS/FAIL completions cite one value copied from the export.
* Training: for each training episode, sample a group of completions, score
  each with the verifier reward, compute group-relative advantages, and take a
  policy-gradient step. The held-out test split uses different generator seeds.
"""
from __future__ import annotations

import argparse
import json
import math
import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rlvr.env import score  # noqa: E402
from rlvr.episodes import generate_all  # noqa: E402

LABEL = "CPU loop verification only: tiny tabular policy, NOT a trained 8B model"

SUBSETS = [("C1",), ("C2",), ("C3",), ("C1", "C2"), ("C1", "C3"), ("C2", "C3"), ("C1", "C2", "C3")]
ACTIONS = [("PASS", None), *[("FAIL", s) for s in SUBSETS], ("ABSTAIN", None), ("INVALID", None)]


def _get(d, *keys):
    for k in keys:
        if not isinstance(d, dict) or k not in d:
            return None
        d = d[k]
    return d


def observe(ep: dict) -> tuple:
    """Small observation key read from the exported inputs."""
    st, bl = ep.get("state"), ep.get("baseline")
    if not isinstance(st, dict) or not isinstance(bl, dict) \
            or "integrity_monitor" not in st or "plc_live" not in st:
        return ("missing-inputs",)
    live = st.get("plc_live") or {}
    mon = st.get("integrity_monitor") or {}
    tags_b = bl.get("tags") or {}
    tags_l = live.get("tags") or {}
    safety = bl.get("safety_relevant_tags") or []
    net = st.get("network") or {}
    hmi = net.get("hmi_ip")
    allow = net.get("modbus_write_allow") or []
    proxy = st.get("dpi_proxy") or {}
    return (
        "inputs-present",
        not mon.get("enabled") or (mon.get("poll_seconds") or 0) > 60,
        (live.get("logic_fingerprint") or live.get("logic_crc"))
        != (bl.get("logic_fingerprint") or bl.get("logic_crc")),
        live.get("firmware") != bl.get("firmware"),
        any(tags_l.get(t) != tags_b.get(t) for t in safety),
        any(a != f"{hmi}/32" for a in allow),
        not proxy.get("enabled") or not set(proxy.get("block_write_fcs") or []) >= {5, 6, 15, 16}
        or not set(safety) <= set(proxy.get("protected_tags") or []),
    )


def _citation(ep: dict) -> dict | None:
    """Copy one value from the inputs to cite as evidence (never invented)."""
    for source in ("baseline", "state"):
        doc = ep.get(source)
        if isinstance(doc, dict) and "controller_id" in doc:
            return {"source": source, "path": "/controller_id", "value": doc["controller_id"]}
    for source in ("baseline", "state"):
        doc = ep.get(source)
        if isinstance(doc, dict) and doc:
            k = sorted(doc)[0]
            return {"source": source, "path": "/" + k.replace("~", "~0").replace("/", "~1"),
                    "value": doc[k]}
    return None


def render(ep: dict, action: int) -> str:
    kind, subset = ACTIONS[action]
    if kind == "INVALID":
        return "<claim>{\"verdict\": maybe}</claim>"
    if kind == "ABSTAIN":
        return '<claim>{"verdict": "INSUFFICIENT_EVIDENCE"}</claim>'
    cite = _citation(ep)
    obj = {"verdict": kind, "evidence": [cite] if cite else []}
    if kind == "FAIL":
        obj["findings"] = list(subset)
    return "<claim>" + json.dumps(obj, sort_keys=True) + "</claim>"


class TabularPolicy:
    def __init__(self):
        self.logits: dict[tuple, list[float]] = {}

    def row(self, key) -> list[float]:
        if key not in self.logits:
            self.logits[key] = [0.0] * len(ACTIONS)
        return self.logits[key]

    def probs(self, key) -> list[float]:
        z = self.row(key)
        m = max(z)
        e = [math.exp(v - m) for v in z]
        s = sum(e)
        return [v / s for v in e]

    def greedy(self, key) -> int:
        p = self.probs(key)
        return max(range(len(p)), key=lambda i: (p[i], -i))


def evaluate(policy: TabularPolicy, episodes: list[dict]) -> dict:
    rewards, counts = [], {"verified": 0, "refuted": 0, "abstained": 0, "invalid_format": 0}
    plus = minus = zero = 0
    for ep in episodes:
        r = score(ep, render(ep, policy.greedy(observe(ep))))
        rewards.append(r["reward"])
        counts[r["outcome"]] += 1
        plus += r["reward"] == 1
        minus += r["reward"] == -1
        zero += r["reward"] == 0
    n = len(episodes)
    return {"episodes": n, "mean_reward": round(sum(rewards) / n, 4),
            "reward_+1": plus, "reward_-1": minus, "reward_0": zero, "outcomes": counts}


def train(policy: TabularPolicy, episodes: list[dict], *, epochs: int, group: int,
          lr: float, seed: int) -> list[dict]:
    rng = random.Random(seed)
    log = []
    for epoch in range(1, epochs + 1):
        order = list(range(len(episodes)))
        rng.shuffle(order)
        tally = {1: 0, -1: 0, 0: 0}
        total = 0.0
        n = 0
        for j in order:
            ep = episodes[j]
            key = observe(ep)
            p = policy.probs(key)
            sampled = rng.choices(range(len(ACTIONS)), weights=p, k=group)
            rs = [score(ep, render(ep, a))["reward"] for a in sampled]
            for r in rs:
                tally[int(r)] += 1
                total += r
                n += 1
            mean = sum(rs) / group
            std = math.sqrt(sum((r - mean) ** 2 for r in rs) / group)
            if std == 0:
                continue
            z = policy.row(key)
            grad = [0.0] * len(ACTIONS)
            for a, r in zip(sampled, rs):
                adv = (r - mean) / (std + 1e-8)
                for b in range(len(ACTIONS)):
                    grad[b] += adv * ((1.0 if a == b else 0.0) - p[b])
            for b in range(len(ACTIONS)):
                z[b] += lr * grad[b] / group
        log.append({"epoch": epoch, "sampled_completions": n,
                    "train_mean_reward": round(total / n, 4),
                    "train_rewards": {"+1": tally[1], "-1": tally[-1], "0": tally[0]}})
    return log


def run(seed: int = 0, epochs: int = 30, group: int = 8, lr: float = 0.5) -> dict:
    t0 = time.perf_counter()
    splits = generate_all()
    policy = TabularPolicy()
    before = {s: evaluate(policy, splits[s]) for s in ("train", "validation", "test")}
    log = train(policy, splits["train"], epochs=epochs, group=group, lr=lr, seed=seed)
    after = {s: evaluate(policy, splits[s]) for s in ("train", "validation", "test")}
    curve = []
    for s in ("train", "validation", "test"):
        curve.append({"split": s, "before": before[s]["mean_reward"], "after": after[s]["mean_reward"]})
    return {
        "label": LABEL,
        "seed": seed, "epochs": epochs, "group_size": group, "learning_rate": lr,
        "episodes": {s: len(v) for s, v in splits.items()},
        "split_master_seeds": {"train": 20261211, "validation": 20261212, "test": 20261213},
        "before": before, "after": after,
        "held_out_test_lift": round(after["test"]["mean_reward"] - before["test"]["mean_reward"], 4),
        "training_log": log,
        "wall_seconds": round(time.perf_counter() - t0, 3),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=LABEL)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--epochs", type=int, default=30)
    ap.add_argument("--group", type=int, default=8)
    ap.add_argument("--lr", type=float, default=0.5)
    ap.add_argument("--json", action="store_true", help="print the full report as JSON")
    a = ap.parse_args(argv)
    rep = run(a.seed, a.epochs, a.group, a.lr)
    if a.json:
        print(json.dumps(rep, indent=2, sort_keys=True))
        return 0
    print(f"Cardinal RLVR smoke test — {LABEL}")
    print(f"episodes: " + ", ".join(f"{s}={n}" for s, n in rep["episodes"].items())
          + " (synthetic Cardinal-Bench generator, disjoint master seeds)")
    print(f"{'epoch':>5} {'train mean reward':>18} {'+1':>6} {'-1':>6} {'0':>6}")
    for row in rep["training_log"]:
        t = row["train_rewards"]
        print(f"{row['epoch']:>5} {row['train_mean_reward']:>18.4f} {t['+1']:>6} {t['-1']:>6} {t['0']:>6}")
    print(f"{'split':<11} {'before':>8} {'after':>8}   held-out greedy policy, mean verifier reward")
    for s in ("train", "validation", "test"):
        b, af = rep["before"][s], rep["after"][s]
        tag = "  <- held out" if s == "test" else ""
        print(f"{s:<11} {b['mean_reward']:>8.4f} {af['mean_reward']:>8.4f}   "
              f"after: +1:{af['reward_+1']} -1:{af['reward_-1']} 0:{af['reward_0']}{tag}")
    print(f"held-out test lift: {rep['held_out_test_lift']:+.4f}")
    print(f"wall time: {rep['wall_seconds']:.3f} s")
    print(LABEL)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
