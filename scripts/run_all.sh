#!/usr/bin/env bash
# Full EvidenceShield experiment. Usage: scripts/run_all.sh [provider:model] [workers]
#   scripts/run_all.sh                                   # simulated model (pipeline check only)
#   scripts/run_all.sh ollama:qwen2.5:7b-instruct 2
#   scripts/run_all.sh openai:gpt-4o-mini 8
set -euo pipefail
MODEL="${1:-}"
WORKERS="${2:-4}"
M=()
[ -n "$MODEL" ] && M=(--model "$MODEL")

evidenceshield dataset build
evidenceshield dataset verify
evidenceshield detector train
evidenceshield detector tune --write
evidenceshield detector eval --split test | tee models/detector_test.json

evidenceshield experiment run      "${M[@]}" --workers "$WORKERS" --out runs/main
evidenceshield experiment ablation "${M[@]}" --workers "$WORKERS" --out runs/ablation
evidenceshield experiment run      "${M[@]}" --workers "$WORKERS" --out runs/adaptive --split adaptive
evidenceshield tamper-test

for r in main ablation adaptive; do evidenceshield experiment report --run "runs/$r"; done
echo "Done. Open runs/main/report/results.md"
