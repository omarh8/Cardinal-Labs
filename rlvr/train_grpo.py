#!/usr/bin/env python3
"""GPU-ready GRPO training with the Cardinal deterministic verifier as reward.

    python3 rlvr/train_grpo.py --output-dir runs/qwen2.5-7b-rlvr

Trains an open-weight instruct model (default Qwen/Qwen2.5-7B-Instruct; any
chat model TRL supports, e.g. meta-llama/Llama-3.1-8B-Instruct) with TRL's
GRPOTrainer. Every sampled completion is scored by `rlvr.env.score`, the same
deterministic +1 / -1 / 0 reward used by the CPU smoke test, which runs the
shipped `verify.py` / `moc.py` checks on the episode's exported inputs.

Defense-only and read-only: training only reads exported JSON and writes
checkpoints and logs to --output-dir. Needs a CUDA GPU and the packages in
`rlvr/requirements-gpu.txt`; without them the script exits with a clear
message. This repository ships no trained weights and no training results.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rlvr.env import RewardConfig, build_prompt, make_trl_reward_func  # noqa: E402
from rlvr.episodes import generate_split, load_jsonl  # noqa: E402

GPU_MODULES = ("torch", "transformers", "trl", "datasets", "accelerate")


def missing_gpu_modules(need_peft: bool = False) -> list[str]:
    mods = GPU_MODULES + (("peft",) if need_peft else ())
    return [m for m in mods if importlib.util.find_spec(m) is None]


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--model", default="Qwen/Qwen2.5-7B-Instruct",
                    help="base model id or path (e.g. meta-llama/Llama-3.1-8B-Instruct, "
                         "or an SFT checkpoint for the SFT -> RLVR stage)")
    ap.add_argument("--output-dir", default="runs/rlvr-grpo")
    ap.add_argument("--train-jsonl", help="external training episodes (default: generated train split)")
    ap.add_argument("--eval-jsonl", help="external validation episodes (default: generated validation split)")
    ap.add_argument("--per-class", type=int, default=None,
                    help="generated episodes per Cardinal-Bench class (default 8 train, 4 validation)")
    ap.add_argument("--tuning", choices=("lora", "full"), default="lora")
    ap.add_argument("--lora-r", type=int, default=16)
    ap.add_argument("--lora-alpha", type=int, default=32)
    ap.add_argument("--lora-dropout", type=float, default=0.05)
    ap.add_argument("--learning-rate", type=float, default=None,
                    help="default 1e-5 for LoRA, 1e-6 for full fine-tuning")
    ap.add_argument("--epochs", type=float, default=1.0)
    ap.add_argument("--max-steps", type=int, default=-1)
    ap.add_argument("--num-generations", type=int, default=8, help="GRPO group size")
    ap.add_argument("--per-device-batch-size", type=int, default=8,
                    help="completions per device per step; must be a multiple of --num-generations "
                         "across the batch when using several GPUs")
    ap.add_argument("--grad-accum", type=int, default=4)
    ap.add_argument("--max-prompt-length", type=int, default=6144)
    ap.add_argument("--max-completion-length", type=int, default=512)
    ap.add_argument("--beta", type=float, default=0.0, help="KL coefficient (0 disables the reference model)")
    ap.add_argument("--temperature", type=float, default=1.0)
    ap.add_argument("--invalid-format-reward", type=float, default=-1.0, choices=(-1.0, 0.0))
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--save-steps", type=int, default=50)
    ap.add_argument("--save-total-limit", type=int, default=3)
    ap.add_argument("--resume-from-checkpoint", default=None)
    ap.add_argument("--no-bf16", action="store_true")
    ap.add_argument("--gradient-checkpointing", action="store_true", default=True)
    ap.add_argument("--report-to", default="none")
    ap.add_argument("--dry-run", action="store_true",
                    help="build the episodes and prompts and print a summary without loading a model "
                         "(works without GPU dependencies)")
    return ap


def load_episodes(path, split, per_class):
    return load_jsonl(path) if path else generate_split(split, per_class)


def to_rows(episodes):
    return [{"prompt": build_prompt(ep), "episode_id": ep["episode_id"]} for ep in episodes]


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    train_eps = load_episodes(a.train_jsonl, "train", a.per_class)
    eval_eps = load_episodes(a.eval_jsonl, "validation", a.per_class)
    by_id = {ep["episode_id"]: ep for ep in train_eps + eval_eps}
    if len(by_id) != len(train_eps) + len(eval_eps):
        print("error: duplicate episode_id across training and validation episodes", file=sys.stderr)
        return 2
    overlap = {e["episode_id"] for e in train_eps} & {e["episode_id"] for e in eval_eps}
    if overlap:
        print("error: training and validation episodes overlap", file=sys.stderr)
        return 2

    if a.dry_run:
        from rlvr.env import oracle
        summary = {
            "model": a.model, "tuning": a.tuning, "seed": a.seed,
            "train_episodes": len(train_eps), "validation_episodes": len(eval_eps),
            "decidable": {s: sum(oracle(e)["decidable"] for e in eps)
                          for s, eps in (("train", train_eps), ("validation", eval_eps))},
            "missing_gpu_modules": missing_gpu_modules(a.tuning == "lora"),
            "example_prompt_chars": len(json.dumps(build_prompt(train_eps[0]))),
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0

    missing = missing_gpu_modules(a.tuning == "lora")
    if missing:
        print("error: GPU training dependencies are not installed: " + ", ".join(missing) + "\n"
              "Install them on a CUDA machine with:\n"
              "  pip install -r rlvr/requirements-gpu.txt\n"
              "For a CPU-only check of the reward loop run: python3 -m rlvr.smoke_train",
              file=sys.stderr)
        return 3

    import torch
    from datasets import Dataset
    from trl import GRPOConfig, GRPOTrainer

    if not torch.cuda.is_available():
        print("warning: no CUDA GPU detected; GRPO on 7B-8B models is not practical on CPU",
              file=sys.stderr)

    peft_config = None
    if a.tuning == "lora":
        if importlib.util.find_spec("peft") is None:
            print("error: --tuning lora needs peft (pip install -r rlvr/requirements-gpu.txt)",
                  file=sys.stderr)
            return 3
        from peft import LoraConfig
        peft_config = LoraConfig(r=a.lora_r, lora_alpha=a.lora_alpha, lora_dropout=a.lora_dropout,
                                 bias="none", task_type="CAUSAL_LM", target_modules="all-linear")

    lr = a.learning_rate if a.learning_rate is not None else (1e-5 if a.tuning == "lora" else 1e-6)
    cfg_kwargs = dict(
        output_dir=a.output_dir,
        learning_rate=lr,
        num_train_epochs=a.epochs,
        max_steps=a.max_steps,
        per_device_train_batch_size=a.per_device_batch_size,
        gradient_accumulation_steps=a.grad_accum,
        num_generations=a.num_generations,
        max_completion_length=a.max_completion_length,
        beta=a.beta,
        temperature=a.temperature,
        bf16=not a.no_bf16,
        gradient_checkpointing=a.gradient_checkpointing,
        seed=a.seed,
        save_steps=a.save_steps,
        save_total_limit=a.save_total_limit,
        logging_steps=1,
        eval_strategy="steps" if eval_eps else "no",
        eval_steps=a.save_steps,
        report_to=a.report_to,
        remove_unused_columns=False,
    )
    # max_prompt_length was removed from GRPOConfig in newer TRL releases.
    import dataclasses
    fields = {f.name for f in dataclasses.fields(GRPOConfig)}
    if "max_prompt_length" in fields:
        cfg_kwargs["max_prompt_length"] = a.max_prompt_length
    args = GRPOConfig(**{k: v for k, v in cfg_kwargs.items() if k in fields})

    reward_fn = make_trl_reward_func(
        by_id, RewardConfig(invalid_format_reward=a.invalid_format_reward))
    trainer = GRPOTrainer(
        model=a.model,
        reward_funcs=[reward_fn],
        args=args,
        train_dataset=Dataset.from_list(to_rows(train_eps)),
        eval_dataset=Dataset.from_list(to_rows(eval_eps)) if eval_eps else None,
        peft_config=peft_config,
    )
    trainer.train(resume_from_checkpoint=a.resume_from_checkpoint)
    trainer.save_model(a.output_dir)
    Path(a.output_dir).mkdir(parents=True, exist_ok=True)
    (Path(a.output_dir) / "rlvr_run_config.json").write_text(
        json.dumps({**vars(a), "learning_rate_used": lr,
                    "train_episodes": len(train_eps), "validation_episodes": len(eval_eps)},
                   indent=2, sort_keys=True, default=str) + "\n")
    print(f"saved to {a.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
