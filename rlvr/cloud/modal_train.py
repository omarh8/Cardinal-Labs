#!/usr/bin/env python3
"""Modal serverless GPU runner for Cardinal-Labs RLVR (GRPO training + ablation).

Usage (requires `pip install modal && modal setup`):
    modal run rlvr/cloud/modal_train.py --model Qwen/Qwen2.5-7B-Instruct
    modal run rlvr/cloud/modal_train.py --model meta-llama/Llama-3.1-8B-Instruct --run-name llama31-8b
    modal run rlvr/cloud/modal_train.py --action ablate --run-name qwen25-7b

Select GPU type via environment variable before running (default: H100):
    CARDINAL_MODAL_GPU=A100-80GB modal run rlvr/cloud/modal_train.py

For gated Hugging Face models (e.g. Llama-3.1-8B-Instruct), create a Modal
secret named `huggingface-secret` containing `HF_TOKEN` and set:
    CARDINAL_MODAL_HF_SECRET=huggingface-secret modal run rlvr/cloud/modal_train.py --model meta-llama/Llama-3.1-8B-Instruct

Defense-only and read-only verification harness. Checkpoints and ablation
reports are persisted to a private Modal Volume (`cardinal-labs-rlvr-runs`),
never committed to this public repository.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

try:
    import modal
except ImportError:  # pragma: no cover - tested without modal in core CI
    modal = None

APP_NAME = "cardinal-labs-rlvr"
VOLUME_NAME = os.environ.get("CARDINAL_MODAL_VOLUME", "cardinal-labs-rlvr-runs")
GPU_SPEC = os.environ.get("CARDINAL_MODAL_GPU", "H100")
HF_SECRET_NAME = os.environ.get("CARDINAL_MODAL_HF_SECRET", "")
REMOTE_REPO_DIR = "/app"
VOLUME_MOUNT = "/runs"

REPO_ROOT = Path(__file__).resolve().parents[2]
IGNORE_PATTERNS = [
    ".git",
    ".venv",
    ".venv-gpu",
    "__pycache__",
    "*.pyc",
    "keys",
    "reports",
    "runs",
    "preds",
    "checkpoints",
]


def _run_checked(cmd: list[str]) -> str:
    proc = subprocess.run(
        cmd,
        cwd=REMOTE_REPO_DIR,
        check=True,
        text=True,
        capture_output=True,
    )
    if proc.stdout:
        print(proc.stdout)
    if proc.stderr:
        print(proc.stderr, file=sys.stderr)
    return proc.stdout


if modal is not None:
    app = modal.App(APP_NAME)
    volume = modal.Volume.from_name(VOLUME_NAME, create_if_missing=True)
    secrets = [modal.Secret.from_name(HF_SECRET_NAME)] if HF_SECRET_NAME else []

    image = (
        modal.Image.debian_slim(python_version="3.12")
        .pip_install_from_requirements(str(REPO_ROOT / "requirements.txt"))
        .pip_install_from_requirements(str(REPO_ROOT / "rlvr" / "requirements-gpu.txt"))
        .add_local_dir(str(REPO_ROOT), remote_path=REMOTE_REPO_DIR, ignore=IGNORE_PATTERNS)
    )

    @app.function(
        image=image,
        gpu=GPU_SPEC,
        volumes={VOLUME_MOUNT: volume},
        secrets=secrets,
        timeout=60 * 60 * 6,
    )
    def train(
        model: str = "Qwen/Qwen2.5-7B-Instruct",
        run_name: str = "qwen25-7b-rlvr",
        tuning: str = "lora",
        epochs: float = 1.0,
        seed: int = 42,
        num_generations: int = 8,
        per_class: int | None = None,
    ) -> dict:
        out_dir = f"{VOLUME_MOUNT}/{run_name}/checkpoint"
        cmd = [
            sys.executable,
            "rlvr/train_grpo.py",
            "--model", model,
            "--tuning", tuning,
            "--epochs", str(epochs),
            "--seed", str(seed),
            "--num-generations", str(num_generations),
            "--output-dir", out_dir,
        ]
        if per_class is not None:
            cmd += ["--per-class", str(per_class)]
        _run_checked(cmd)
        volume.commit()
        return {"run_name": run_name, "checkpoint_dir": out_dir, "gpu": GPU_SPEC}

    @app.function(
        image=image,
        gpu=GPU_SPEC,
        volumes={VOLUME_MOUNT: volume},
        secrets=secrets,
        timeout=60 * 60 * 2,
    )
    def ablate(
        model: str = "Qwen/Qwen2.5-7B-Instruct",
        run_name: str = "qwen25-7b-rlvr",
        sft_checkpoint: str = "",
        split: str = "test",
        seed: int = 42,
    ) -> dict:
        volume.reload()
        ckpt_dir = f"{VOLUME_MOUNT}/{run_name}/checkpoint"
        out_dir = f"{VOLUME_MOUNT}/{run_name}/ablation"
        cmd = [
            sys.executable,
            "rlvr/eval_ablation.py",
            "--split", split,
            "--model", f"base={model}",
            "--model", f"rlvr={ckpt_dir}",
            "--base-model", model,
            "--seed", str(seed),
            "--save-completions",
            "--out-dir", out_dir,
        ]
        if sft_checkpoint:
            cmd += ["--model", f"sft={sft_checkpoint}"]
        md = _run_checked(cmd)
        volume.commit()
        return {
            "run_name": run_name,
            "ablation_json": f"{out_dir}/ablation.json",
            "ablation_md": f"{out_dir}/ablation.md",
            "summary_markdown": md,
        }

    @app.local_entrypoint()
    def main(
        model: str = "Qwen/Qwen2.5-7B-Instruct",
        run_name: str = "qwen25-7b-rlvr",
        tuning: str = "lora",
        epochs: float = 1.0,
        seed: int = 42,
        num_generations: int = 8,
        sft_checkpoint: str = "",
        action: str = "both",
    ) -> None:
        """Run GRPO training, held-out ablation, or both on Modal GPUs."""
        if action in ("train", "both"):
            res = train.remote(
                model=model,
                run_name=run_name,
                tuning=tuning,
                epochs=epochs,
                seed=seed,
                num_generations=num_generations,
            )
            print("Training complete:", res)
        if action in ("ablate", "both"):
            res = ablate.remote(
                model=model,
                run_name=run_name,
                sft_checkpoint=sft_checkpoint,
                seed=seed,
            )
            print("Ablation complete:", res["ablation_md"])
        if action not in ("train", "ablate", "both"):
            raise ValueError(f"unknown action {action!r}; choose 'train', 'ablate', or 'both'")


if __name__ == "__main__":
    if modal is None:
        print(
            "error: 'modal' is not installed in this environment.\n"
            "Install and authenticate on your machine with:\n"
            "  pip install modal && modal setup\n"
            "Then launch GPU training with:\n"
            "  modal run rlvr/cloud/modal_train.py --model Qwen/Qwen2.5-7B-Instruct",
            file=sys.stderr,
        )
        raise SystemExit(3)
    print("Run this file with the Modal CLI: modal run rlvr/cloud/modal_train.py --model Qwen/Qwen2.5-7B-Instruct")
