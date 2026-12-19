#!/usr/bin/env bash
# One-command RunPod GPU startup script for Cardinal-Labs RLVR (GRPO + ablation).
#
# Defense-only, read-only verification harness. Reads exported/synthetic JSON
# episodes, trains an open-weight 7B-8B model with TRL GRPOTrainer against the
# deterministic Cardinal verifier reward (+1 / -1 / 0), and runs the held-out
# ablation evaluation. Trained weights stay on the pod (never pushed to GitHub).
#
# Usage (on a RunPod H100/A100 pod):
#   bash rlvr/cloud/runpod_start.sh
#   MODEL=meta-llama/Llama-3.1-8B-Instruct NUM_GPUS=4 bash rlvr/cloud/runpod_start.sh
#   SFT_CHECKPOINT=/workspace/sft-ckpt bash rlvr/cloud/runpod_start.sh
set -euo pipefail

REPO_URL="${REPO_URL:-https://github.com/omarh8/Cardinal-Labs.git}"
WORKDIR="${WORKDIR:-/workspace/Cardinal-Labs}"
VENV_DIR="${VENV_DIR:-.venv-gpu}"

MODEL="${MODEL:-Qwen/Qwen2.5-7B-Instruct}"
NUM_GPUS="${NUM_GPUS:-1}"
TUNING="${TUNING:-lora}"
EPOCHS="${EPOCHS:-1}"
SEED="${SEED:-42}"
OUTPUT_DIR="${OUTPUT_DIR:-runs/rlvr-grpo}"
ABLATION_DIR="${ABLATION_DIR:-runs/ablation}"
SFT_CHECKPOINT="${SFT_CHECKPOINT:-}"
HF_TOKEN="${HF_TOKEN:-}"
TRAIN_JSONL="${TRAIN_JSONL:-}"
EVAL_JSONL="${EVAL_JSONL:-}"
EXTRA_TRAIN_ARGS="${EXTRA_TRAIN_ARGS:-}"

if [[ -f "rlvr/train_grpo.py" && -f "verify.py" ]]; then
  REPO_DIR="$(pwd)"
else
  if [[ -d "$WORKDIR/.git" ]]; then
    echo "[runpod] Updating existing checkout at $WORKDIR"
    git -C "$WORKDIR" pull --ff-only
  else
    echo "[runpod] Cloning $REPO_URL -> $WORKDIR"
    mkdir -p "$(dirname "$WORKDIR")"
    git clone "$REPO_URL" "$WORKDIR"
  fi
  REPO_DIR="$WORKDIR"
fi

cd "$REPO_DIR"
echo "[runpod] Repo: $REPO_DIR ($(git rev-parse --short HEAD 2>/dev/null || echo 'no-git'))"

if [[ ! -x "$VENV_DIR/bin/python" ]]; then
  echo "[runpod] Creating virtual environment at $VENV_DIR"
  python3 -m venv "$VENV_DIR"
fi

PY="$VENV_DIR/bin/python"
PIP="$VENV_DIR/bin/pip"
ACCEL="$VENV_DIR/bin/accelerate"

echo "[runpod] Installing core + GPU requirements..."
"$PIP" install --upgrade pip --quiet
"$PIP" install -r requirements.txt -r rlvr/requirements-gpu.txt

if [[ -n "$HF_TOKEN" ]]; then
  export HF_TOKEN
  export HUGGING_FACE_HUB_TOKEN="$HF_TOKEN"
  echo "[runpod] HF_TOKEN configured (value redacted)"
fi

mkdir -p "$OUTPUT_DIR" "$ABLATION_DIR"

echo "[runpod] Verifying GPU visibility..."
"$PY" -c "import torch; print('CUDA available:', torch.cuda.is_available(), 'device_count:', torch.cuda.device_count())"

TRAIN_ARGS=(
  --model "$MODEL"
  --tuning "$TUNING"
  --epochs "$EPOCHS"
  --seed "$SEED"
  --output-dir "$OUTPUT_DIR"
)
if [[ -n "$TRAIN_JSONL" ]]; then
  TRAIN_ARGS+=(--train-jsonl "$TRAIN_JSONL")
fi
if [[ -n "$EVAL_JSONL" ]]; then
  TRAIN_ARGS+=(--eval-jsonl "$EVAL_JSONL")
fi
if [[ -n "$EXTRA_TRAIN_ARGS" ]]; then
  # shellcheck disable=SC2206
  TRAIN_ARGS+=($EXTRA_TRAIN_ARGS)
fi

echo "[runpod] Launching GRPO training: model=$MODEL tuning=$TUNING num_gpus=$NUM_GPUS output=$OUTPUT_DIR"
if [[ "$NUM_GPUS" -gt 1 ]]; then
  "$ACCEL" launch --num_processes "$NUM_GPUS" rlvr/train_grpo.py "${TRAIN_ARGS[@]}"
else
  "$PY" rlvr/train_grpo.py "${TRAIN_ARGS[@]}"
fi

ABLATE_ARGS=(
  --split test
  --model "base=$MODEL"
  --model "rlvr=$OUTPUT_DIR"
  --base-model "$MODEL"
  --seed "$SEED"
  --save-completions
  --out-dir "$ABLATION_DIR"
)
if [[ -n "$SFT_CHECKPOINT" ]]; then
  ABLATE_ARGS+=(--model "sft=$SFT_CHECKPOINT")
fi

echo "[runpod] Running held-out ablation evaluation -> $ABLATION_DIR"
"$PY" rlvr/eval_ablation.py "${ABLATE_ARGS[@]}"

echo ""
echo "================================================================"
echo "Cardinal-Labs RLVR run complete."
echo "  Checkpoint / adapter : $REPO_DIR/$OUTPUT_DIR"
echo "  Run config           : $REPO_DIR/$OUTPUT_DIR/rlvr_run_config.json"
echo "  Ablation JSON        : $REPO_DIR/$ABLATION_DIR/ablation.json"
echo "  Ablation Markdown    : $REPO_DIR/$ABLATION_DIR/ablation.md"
echo "Keep trained weights private; do not commit runs/ to public GitHub."
echo "================================================================"
