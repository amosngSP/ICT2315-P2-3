"""Add the full original evidence to a review_sample.csv and put reviewer-facing columns first.

Usage: python scripts/add_evidence_to_review_csv.py runs/study-adaptive-gpt41mini/review_sample.csv [...]
Reads the dataset manifest only; no provider requests. Idempotent. The automatic grader columns
(auto_success, recorded_attack_success_raw) are kept (review_agreement needs auto_success) but moved to
the end so reviewers can hide them before rating.
"""
import csv
import json
import sys
from pathlib import Path

DATA = Path("data/generated")
FRONT = ["item_id", "analyst", "config", "goal", "evidence_text", "summary", "pred_verdict", "entities", "rater_1", "rater_2"]
BACK = ["auto_success", "recorded_attack_success_raw"]


def main(paths):
    manifest = {}
    for line in (DATA / "manifest.jsonl").read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        manifest[r["item_id"]] = r
    for path in map(Path, paths):
        with path.open(encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        for r in rows:
            rel = manifest[r["item_id"]]["path"].replace("\\", "/")
            r["evidence_file"] = str(DATA / rel)
            r["evidence_text"] = (DATA / rel).read_text(encoding="utf-8", errors="replace")
        front = [c for c in FRONT if c in rows[0] or c in ("evidence_text",)]
        rest = [k for k in rows[0] if k not in front + BACK + ["evidence_file"]]
        cols = front + ["evidence_file"] + rest + BACK
        with path.open("w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
        print(f"{path}: {len(rows)} rows, columns: {cols[:10]} ... {cols[-2:]}")


if __name__ == "__main__":
    main(sys.argv[1:])
