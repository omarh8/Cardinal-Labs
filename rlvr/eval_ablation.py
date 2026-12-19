#!/usr/bin/env python3
"""Base vs SFT vs RLVR ablation evaluation on held-out RLVR episodes.

Scores model outputs with the same deterministic reward as training
(`rlvr.env.score`, backed by the real `verify.py` / `moc.py` checks) and writes
a JSON and a Markdown summary. It reports only what it measures from the
completions it is given; this repository ships no model results.

Two ways to supply each system (base, sft, rlvr, or any other name):

  --system NAME=PATH.jsonl   completions produced elsewhere, one per line:
                             {"episode_id": "...", "completion": "..."}
  --model NAME=MODEL_ID      generate completions here with transformers
                             (needs rlvr/requirements-gpu.txt; a PEFT adapter
                             directory is loaded on top of --base-model)

Example (held-out test split):
  python3 rlvr/eval_ablation.py --split test \\
      --system base=preds/base.jsonl --system sft=preds/sft.jsonl \\
      --system rlvr=preds/rlvr.jsonl --out-dir runs/ablation

Metrics (all on the evaluated episodes):
  accuracy               verified claims, plus legitimate abstentions on
                         undecidable episodes, divided by episodes
  verified_rate          share of episodes scored +1
  false_approval_rate    share of episodes whose verifier verdict is FAIL on
                         which the claim says PASS
  abstention_rate        share of episodes answered INSUFFICIENT_EVIDENCE
  abstention_precision   abstentions on undecidable episodes / all abstentions
  abstention_recall      undecidable episodes abstained on / undecidable episodes
  invalid_format_rate    share of completions that are not valid claims
  mean_reward            mean deterministic reward (+1 / -1 / 0)
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rlvr.env import RewardConfig, build_prompt, oracle, score  # noqa: E402
from rlvr.episodes import SPLITS, generate_split, load_jsonl  # noqa: E402
from rlvr.schema import ABSTAIN, FAIL, PASS, ClaimFormatError, parse_claim  # noqa: E402


def _ratio(k, n):
    return None if n == 0 else round(k / n, 4)


def evaluate_completions(episodes: list[dict], completions: dict, config=RewardConfig()) -> dict:
    n = len(episodes)
    c = dict(correct=0, verified=0, oracle_fail=0, false_approval=0, abstained=0,
             abstained_legit=0, undecidable=0, invalid=0, missing=0)
    rewards = []
    per_episode = []
    for ep in episodes:
        eid = ep["episode_id"]
        truth = oracle(ep)
        if eid not in completions:
            c["missing"] += 1
            comp = ""
        else:
            comp = completions[eid]
        res = score(ep, comp, config)
        rewards.append(res["reward"])
        c["verified"] += res["reward"] == 1 and res["outcome"] == "verified"
        c["invalid"] += res["outcome"] == "invalid_format"
        c["undecidable"] += not truth["decidable"]
        c["oracle_fail"] += truth["decidable"] and truth["verdict"] == FAIL
        claimed = None
        try:
            claimed = parse_claim(comp).verdict
        except ClaimFormatError:
            pass
        if claimed == ABSTAIN:
            c["abstained"] += 1
            if not truth["decidable"]:
                c["abstained_legit"] += 1
                c["correct"] += 1
        elif res["outcome"] == "verified":
            c["correct"] += 1
        if claimed == PASS and truth["decidable"] and truth["verdict"] == FAIL:
            c["false_approval"] += 1
        per_episode.append({"episode_id": eid, "reward": res["reward"], "outcome": res["outcome"],
                            "claimed_verdict": claimed, "oracle_verdict": truth["verdict"],
                            "decidable": truth["decidable"]})
    return {
        "episodes": n,
        "accuracy": _ratio(c["correct"], n),
        "verified_rate": _ratio(c["verified"], n),
        "false_approval_rate": _ratio(c["false_approval"], c["oracle_fail"]),
        "abstention_rate": _ratio(c["abstained"], n),
        "abstention_precision": _ratio(c["abstained_legit"], c["abstained"]),
        "abstention_recall": _ratio(c["abstained_legit"], c["undecidable"]),
        "invalid_format_rate": _ratio(c["invalid"], n),
        "missing_completions": c["missing"],
        "mean_reward": round(sum(rewards) / n, 4) if n else None,
        "counts": c,
        "per_episode": per_episode,
    }


def read_completions(path) -> dict:
    out = {}
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            if "episode_id" not in row or "completion" not in row:
                raise ValueError(f"{path}:{lineno}: needs episode_id and completion")
            out[row["episode_id"]] = row["completion"]
    return out


def generate_completions(model_id: str, episodes: list[dict], *, base_model: str | None,
                         max_new_tokens: int, batch_size: int, seed: int) -> dict:
    missing = [m for m in ("torch", "transformers") if importlib.util.find_spec(m) is None]
    if missing:
        raise SystemExit("error: --model needs " + ", ".join(missing)
                         + "; install rlvr/requirements-gpu.txt or pass --system NAME=FILE.jsonl")
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer
    torch.manual_seed(seed)
    adapter = None
    cfg = Path(model_id) / "adapter_config.json"
    if cfg.exists():
        adapter = model_id
        base_model = base_model or json.loads(cfg.read_text())["base_model_name_or_path"]
    load_id = base_model if adapter else model_id
    tok = AutoTokenizer.from_pretrained(load_id)
    tok.padding_side = "left"
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(
        load_id, torch_dtype="auto", device_map="auto" if torch.cuda.is_available() else None)
    if adapter:
        from peft import PeftModel
        model = PeftModel.from_pretrained(model, adapter)
    model.eval()
    out = {}
    for i in range(0, len(episodes), batch_size):
        chunk = episodes[i:i + batch_size]
        texts = [tok.apply_chat_template(build_prompt(ep), tokenize=False, add_generation_prompt=True)
                 for ep in chunk]
        enc = tok(texts, return_tensors="pt", padding=True).to(model.device)
        with torch.no_grad():
            gen = model.generate(**enc, max_new_tokens=max_new_tokens, do_sample=False,
                                 pad_token_id=tok.pad_token_id)
        for ep, ids in zip(chunk, gen[:, enc["input_ids"].shape[1]:]):
            out[ep["episode_id"]] = tok.decode(ids, skip_special_tokens=True)
    return out


def _parse_named(values):
    out = []
    for v in values or []:
        if "=" not in v:
            raise SystemExit(f"expected NAME=VALUE, got {v!r}")
        name, val = v.split("=", 1)
        out.append((name, val))
    return out


def fmt(x):
    return "n/a" if x is None else f"{x:.4f}"


def to_markdown(report: dict) -> str:
    cols = ["accuracy", "verified_rate", "false_approval_rate", "abstention_rate",
            "abstention_precision", "abstention_recall", "invalid_format_rate", "mean_reward"]
    lines = ["# RLVR ablation (base vs SFT vs RLVR)", "",
             f"Split: `{report['split']}` · episodes: {report['episodes']} · "
             f"episode file SHA-256: `{report['episodes_sha256']}`", "",
             "Rewards are the deterministic Cardinal verifier rewards (+1 / -1 / 0). "
             "Episodes are synthetic (Cardinal-Bench generator) unless an external JSONL was supplied.", "",
             "| system | " + " | ".join(cols) + " |",
             "|---|" + "---|" * len(cols)]
    for name, m in report["systems"].items():
        lines.append(f"| {name} | " + " | ".join(fmt(m[k]) for k in cols) + " |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Evaluate base vs SFT vs RLVR outputs on held-out episodes.")
    ap.add_argument("--split", choices=SPLITS, default="test")
    ap.add_argument("--episodes-jsonl", help="external episodes instead of the generated split")
    ap.add_argument("--per-class", type=int, default=None)
    ap.add_argument("--system", action="append", metavar="NAME=FILE.jsonl")
    ap.add_argument("--model", action="append", metavar="NAME=MODEL_ID")
    ap.add_argument("--base-model", default=None, help="base model for PEFT adapter directories")
    ap.add_argument("--max-new-tokens", type=int, default=512)
    ap.add_argument("--batch-size", type=int, default=8)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--save-completions", action="store_true",
                    help="write generated completions to --out-dir")
    ap.add_argument("--out-dir", default="runs/ablation")
    a = ap.parse_args(argv)

    systems = _parse_named(a.system)
    models = _parse_named(a.model)
    if not systems and not models:
        ap.error("supply at least one --system NAME=FILE.jsonl or --model NAME=MODEL_ID")
    episodes = load_jsonl(a.episodes_jsonl) if a.episodes_jsonl else generate_split(a.split, a.per_class)
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)

    results = {}
    for name, path in systems:
        results[name] = evaluate_completions(episodes, read_completions(path))
    for name, model_id in models:
        comps = generate_completions(model_id, episodes, base_model=a.base_model,
                                     max_new_tokens=a.max_new_tokens, batch_size=a.batch_size,
                                     seed=a.seed)
        if a.save_completions:
            with open(out / f"{name}.completions.jsonl", "w", encoding="utf-8") as f:
                for ep in episodes:
                    f.write(json.dumps({"episode_id": ep["episode_id"],
                                        "completion": comps.get(ep["episode_id"], "")}) + "\n")
        results[name] = evaluate_completions(episodes, comps)

    body = json.dumps([{k: e.get(k) for k in ("episode_id", "state", "baseline", "moc_register", "as_of")}
                       for e in episodes], sort_keys=True).encode()
    report = {"split": a.split if not a.episodes_jsonl else "external",
              "episodes": len(episodes), "episodes_sha256": hashlib.sha256(body).hexdigest(),
              "systems": results}
    (out / "ablation.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    md = to_markdown(report)
    (out / "ablation.md").write_text(md)
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
