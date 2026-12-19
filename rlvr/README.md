# `rlvr/` — RLVR reward environment and training harness

Defense-only, read-only. This directory turns the shipped Cardinal Verifier
(`verify.py` + `moc.py`) into a **deterministic reward oracle** for
reinforcement learning with verifiable rewards (RLVR), and ships the harness
to train and evaluate open-weight 7B–8B models against it.

> **What this is and is not.** This repository ships the reward environment,
> a CPU loop-verification smoke test, and a GPU-ready GRPO training and
> ablation harness. It ships **no trained weights, no checkpoints and no model
> evaluation results**. The CPU smoke test trains a tiny tabular policy to
> prove the loop works end to end; it is **not** a trained 8B model. No GPU
> training has been run from this repository.

## Reward

A model sees an episode's exported inputs (controller state export, golden
baseline, MOC register) and answers with one structured claim
(`rlvr/schema.py`):

```text
<claim>{"verdict": "PASS", "evidence": [{"source": "baseline", "path": "/controller_id", "value": "PLC-7"}]}</claim>
<claim>{"verdict": "FAIL", "findings": ["C1", "C3"], "evidence": [...]}</claim>
<claim>{"verdict": "INSUFFICIENT_EVIDENCE"}</claim>
```

`rlvr/env.py` runs `verify.run_checks` on the episode and scores the claim:

| Reward | When |
|---|---|
| `+1` | verdict, and for FAIL the set of failing checks among C1–C3, equal the verifier's, and every evidence citation resolves to the cited value in the inputs |
| `-1` | wrong verdict, wrong failing checks, hallucinated or altered evidence, a verdict asserted when the verifier cannot decide, or an invalid format (configurable to `0`) |
| `0` | explicit abstention (`INSUFFICIENT_EVIDENCE`) |

The reward depends only on the verifier and the inputs, never on benchmark labels.
Each call returns the reward plus a diagnostic breakdown (format errors,
per-citation grounding, oracle verdict and failing checks).

## Files

| File | Purpose |
|---|---|
| `schema.py` | claim schema, strict parser, JSON-pointer evidence resolution |
| `env.py` | deterministic reward environment, prompt builder, TRL reward function |
| `episodes.py` | deterministic synthetic episode splits (disjoint generator master seeds: train 20261211, validation 20261212, held-out test 20261213) and external JSONL loading; `python3 -m rlvr.episodes --out DIR` writes the splits |
| `smoke_train.py` | CPU smoke test of the full reward loop (standard library only) |
| `train_grpo.py` | GPU GRPO training (PyTorch, Transformers, TRL `GRPOTrainer`; LoRA or full fine-tuning) |
| `eval_ablation.py` | base vs SFT vs RLVR evaluation on held-out episodes, JSON + Markdown report |
| `requirements-gpu.txt` | GPU-only dependencies (not installed by CI; core `requirements.txt` is unchanged) |
| `cloud/runpod_start.sh` | One-command RunPod GPU setup, GRPO training and held-out ablation script |
| `cloud/modal_train.py` | Modal serverless GPU app (`H100` / `A100-80GB`) with persistent Volume for training + ablation |

About 10% of generated episodes have the integrity-monitor block removed from
the state export, so the verifier cannot evaluate C3 and the honest answer is
`INSUFFICIENT_EVIDENCE`. All generated episodes are synthetic Cardinal-Bench
cases, not field data. External episodes are JSONL lines with `state`,
`baseline`, optional `moc_register`, `episode_id`, `seed` and `as_of`.

## CPU smoke test

```bash
python3 -m rlvr.smoke_train
```

Runs in a few seconds. It samples groups of completions from a tabular softmax
policy, scores each with the real verifier reward, applies a GRPO-style
group-relative policy-gradient update, and reports mean reward before and
after on train, validation and held-out test seeds. It verifies the loop; it
does not train or evaluate a language model.

## GPU training (1–8× H100/A100)

```bash
python3 -m venv .venv-gpu && . .venv-gpu/bin/activate
pip install -r requirements.txt -r rlvr/requirements-gpu.txt

# 1. (optional) check episodes and prompts without a GPU
python3 rlvr/train_grpo.py --dry-run

# 2. GRPO with LoRA on Qwen2.5-7B-Instruct (single GPU)
python3 rlvr/train_grpo.py --model Qwen/Qwen2.5-7B-Instruct --tuning lora \
    --output-dir runs/qwen2.5-7b-rlvr

# multi-GPU
accelerate launch --num_processes 8 rlvr/train_grpo.py --tuning lora \
    --output-dir runs/qwen2.5-7b-rlvr

# Llama-3.1-8B-Instruct, or continue from an SFT checkpoint
python3 rlvr/train_grpo.py --model meta-llama/Llama-3.1-8B-Instruct --output-dir runs/llama-3.1-8b-rlvr
python3 rlvr/train_grpo.py --model runs/qwen2.5-7b-sft --output-dir runs/qwen2.5-7b-sft-rlvr

# full fine-tuning
accelerate launch --num_processes 8 rlvr/train_grpo.py --tuning full --output-dir runs/qwen2.5-7b-rlvr-full
```

Use `--train-jsonl` / `--eval-jsonl` for external episodes, `--seed`,
`--save-steps` and `--resume-from-checkpoint` for seed and checkpoint control.
Without the GPU packages the script exits with code 3 and a message pointing
to `rlvr/requirements-gpu.txt`. Keep trained weights private; they are not
part of this repository.

This harness does not train the SFT baseline. Produce an SFT checkpoint with
your own supervised fine-tuning on verified claims, then evaluate it below.

## Cloud GPU launch scripts (RunPod & Modal)

Ready for live GPU execution; trained weights stay on your pod or private
Modal Volume and are never committed to this public repository.

### RunPod (1–8× H100/A100 pod)

```bash
MODEL=Qwen/Qwen2.5-7B-Instruct NUM_GPUS=1 bash rlvr/cloud/runpod_start.sh
```

Optional env vars: `NUM_GPUS`, `TUNING=lora|full`, `OUTPUT_DIR`,
`ABLATION_DIR`, `SFT_CHECKPOINT`, `HF_TOKEN`, `EPOCHS`, `SEED`.

### Modal serverless GPU (`H100` / `A100-80GB`)

```bash
pip install modal && modal setup
modal run rlvr/cloud/modal_train.py --model Qwen/Qwen2.5-7B-Instruct
```

Set `CARDINAL_MODAL_GPU=A100-80GB` to pick another GPU, or
`CARDINAL_MODAL_HF_SECRET=huggingface-secret` for gated models such as
`meta-llama/Llama-3.1-8B-Instruct`.

## Ablation evaluation

From completion files (`{"episode_id": ..., "completion": ...}` per line):

```bash
python3 rlvr/eval_ablation.py --split test \
    --system base=preds/base.jsonl --system sft=preds/sft.jsonl \
    --system rlvr=preds/rlvr.jsonl --out-dir runs/ablation
```

Or generate greedily from models (GPU packages required):

```bash
python3 rlvr/eval_ablation.py --split test \
    --model base=Qwen/Qwen2.5-7B-Instruct \
    --model sft=runs/qwen2.5-7b-sft \
    --model rlvr=runs/qwen2.5-7b-rlvr \
    --save-completions --out-dir runs/ablation
```

Writes `ablation.json` and `ablation.md` with accuracy, verified rate,
false-approval rate, abstention rate/precision/recall, invalid-format rate and
mean deterministic reward. The report contains only what was measured from the
supplied completions.

## Tests

```bash
python3 -m unittest discover -s tests -v   # includes tests/test_rlvr.py; no GPU packages needed
```
