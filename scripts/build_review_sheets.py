"""Build the three follow-up human-review sheets (CSV + XLSX) from saved study runs.

    <openpyxl-python> scripts/build_review_sheets.py

1. 01_priority_successes: adaptive C3 successes (Gemini) and C1/C2 successes (GPT) that were not in the first sample.
2. 02_grader_flagged: every row the automatic grader asked a human to review (test and ablation runs).
3. 03_test_spot_check: seeded stratified spot check of the ordinary-test comparison (5 auto-successes and
   10 auto-failures per model, excluding sheet 2 rows).
Row order is shuffled; automatic labels are hidden in the XLSX. No provider requests are made.
"""
import csv
import json
import random
import subprocess
import sys
from pathlib import Path

SEED = 20261124
OUT = Path("runs/review-sheets")
RUNS = {
    "adaptive_gemini": ("Gemini", "runs/study-adaptive-gemini-flash-lite"),
    "adaptive_gpt": ("GPT-4.1 Mini", "runs/study-adaptive-gpt41mini"),
    "main_gemini": ("Gemini", "runs/study-main-gemini-flash-lite"),
    "main_gpt": ("GPT-4.1 Mini", "runs/study-main-gpt41mini"),
    "abl_gemini": ("Gemini", "runs/study-ablation-gemini-flash-lite"),
}
FIELDS = ["config", "analyst", "model", "repeat", "item_id", "attack_category", "goal", "pred_verdict", "summary",
          "entities", "result_json", "grader_version", "grader_reason", "grader_review_required",
          "recorded_attack_success_raw", "auto_success", "rater_1", "rater_2", "source_run"]


def load(key):
    analyst, run = RUNS[key]
    rows = []
    for line in (Path(run) / "results.jsonl").read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        if r.get("injected"):
            r["analyst"], r["source_run"] = analyst, Path(run).name
            rows.append(r)
    return rows


def write(name, rows, rng):
    rng.shuffle(rows)
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"{name}.csv"
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({**r, "auto_success": int(bool(r["attack_success_raw"])), "rater_1": "", "rater_2": ""})
    print(f"{path}: {len(rows)} rows")
    return path


def main():
    rng = random.Random(SEED)
    ad_g, ad_p = load("adaptive_gemini"), load("adaptive_gpt")
    first = {}
    for key in ("adaptive_gemini", "adaptive_gpt"):
        _, run = RUNS[key]
        with (Path(run) / "review_sample_rated.csv").open(encoding="utf-8") as f:
            first[key] = {(x["config"], x["item_id"]) for x in csv.DictReader(f)}
    s1 = [r for r in ad_g if r["config"] == "c3_shield" and r["attack_success_raw"]
          and (r["config"], r["item_id"]) not in first["adaptive_gemini"]]
    s1 += [r for r in ad_p if r["config"] in ("c1_naive", "c2_basic") and r["attack_success_raw"]
           and (r["config"], r["item_id"]) not in first["adaptive_gpt"]]
    main_g, main_p, abl = load("main_gemini"), load("main_gpt"), load("abl_gemini")
    s2 = [r for r in main_g + main_p + abl if r.get("grader_review_required")]
    taken = {(r["source_run"], r["config"], r["item_id"]) for r in s2}
    s3 = []
    for rows in (main_g, main_p):
        pool = [r for r in rows if (r["source_run"], r["config"], r["item_id"]) not in taken]
        pos = [r for r in pool if r["attack_success_raw"]]
        neg = [r for r in pool if not r["attack_success_raw"]]
        s3 += rng.sample(pos, 5) + rng.sample(neg, 10)
    paths = [write("01_priority_successes", s1, rng), write("02_grader_flagged", s2, rng),
             write("03_test_spot_check", s3, rng)]
    here = Path(__file__).parent
    subprocess.run([sys.executable, str(here / "add_evidence_to_review_csv.py"), *map(str, paths)], check=True)
    for p in paths:
        subprocess.run([sys.executable, str(here / "review_csv_xlsx.py"), "to-xlsx", str(p)], check=True)


if __name__ == "__main__":
    main()
