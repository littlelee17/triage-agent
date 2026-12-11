#!/usr/bin/env bash
# Run every mode on the main and holdout sets, then score them all.
set -e
source .env
for dataset in findings holdout_findings; do
  for mode in v1 v2 twopass; do
    echo "=== $mode on $dataset ==="
    python triage.py --mode "$mode" --findings "data/$dataset.csv"
  done
done

{
  echo "Model: $LLM_MODEL"
  echo "Run: $(date '+%Y-%m-%d %H:%M')"
  for mode in v1 v2 twopass; do
    echo
    echo "## $mode - main set (25 findings, used for tuning)"
    python eval.py "results/${mode}_findings.jsonl"
    echo
    echo "## $mode - holdout set (8 findings, not used for tuning)"
    python eval.py "results/${mode}_holdout_findings.jsonl" \
      --findings data/holdout_findings.csv --labels data/holdout_labels.csv
  done
} | tee results/summary.txt
