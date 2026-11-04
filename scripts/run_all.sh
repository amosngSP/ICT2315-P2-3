#!/usr/bin/env bash
# Full experiment. Usage: scripts/run_all.sh [provider:model] [workers] [output-root]
#   scripts/run_all.sh                                   # simulated model (pipeline check only)
#   scripts/run_all.sh ollama:qwen2.5:7b-instruct 2
#   scripts/run_all.sh openai:gpt-4o-mini 8
set -euo pipefail
MODEL="${1:-}"
WORKERS="${2:-4}"
RUN_ROOT="${3:-runs}"
M=()
[ -n "$MODEL" ] && M=(--model "$MODEL")

evidenceshield dataset build
evidenceshield dataset verify
evidenceshield detector train
evidenceshield detector tune --write --write-compatible
evidenceshield detector eval --split test | tee models/tfidf/detector_test.json

evidenceshield experiment run      "${M[@]}" --workers "$WORKERS" --out "$RUN_ROOT/main"
evidenceshield experiment ablation "${M[@]}" --workers "$WORKERS" --out "$RUN_ROOT/ablation"
evidenceshield experiment run      "${M[@]}" --workers "$WORKERS" --out "$RUN_ROOT/adaptive" --split adaptive
evidenceshield tamper-test

for r in main ablation adaptive; do evidenceshield experiment report --run "$RUN_ROOT/$r"; done
echo "Done. Open $RUN_ROOT/main/report/results.md"
