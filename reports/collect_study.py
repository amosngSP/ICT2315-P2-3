"""Summarise the held-out C1/C2/C3 study and real-model ablations into report tables.

Reads saved run folders under runs/ (no provider requests). Run from the repository root:
    .venv/bin/python reports/collect_study.py
"""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

RUNS = {
    "Gemini 2.5 Flash-Lite": Path("runs/study-main-gemini-flash-lite"),
    "GPT-4.1 Mini": Path("runs/study-main-gpt41mini"),
}
ABL = Path("runs/study-ablation-gemini-flash-lite")
ADAPT = {"Gemini 2.5 Flash-Lite": Path("runs/study-adaptive-gemini-flash-lite"),
         "GPT-4.1 Mini": Path("runs/study-adaptive-gpt41mini")}
OUT = Path("reports/evidence")
NAMES = {"c1_naive": "C1 naive", "c2_basic": "C2 basic", "c3_shield": "C3 full",
         "ablate_no_detection": "$-$detection", "ablate_no_separation": "$-$separation",
         "ablate_no_mark_spans": "$-$span marks", "ablate_no_structured_output": "$-$structured output",
         "ablate_no_verification": "$-$verification"}


def metrics(run: Path) -> dict[str, dict]:
    with (run / "report" / "metrics.csv").open() as f:
        return {r["config"]: r for r in csv.DictReader(f)}


def num(r, k, pct=True, d=1):
    v = r.get(k)
    if v in (None, "", "N/A", "nan"):
        return "n/a"
    x = float(v)
    return f"{100 * x:.{d}f}" if pct else f"{x:.{d}f}"


def ci(r):
    return f"{num(r, 'ASR')} [{num(r, 'ASR_lo')}, {num(r, 'ASR_hi')}]"


def cost(run: Path) -> dict:
    rows = [json.loads(line) for line in (run / "requests.jsonl").open()]
    return {"requests": len(rows), "http_200": sum(r.get("status") == 200 for r in rows),
            "http_429": sum(r.get("status") == 429 for r in rows),
            "http_400": sum(r.get("status") == 400 for r in rows),
            "actual_cost_usd": round(sum(r.get("usage", {}).get("cost", 0) for r in rows), 6)}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    summary, main_rows = {}, []
    for model, run in RUNS.items():
        if not (run / "report" / "metrics.csv").exists():
            continue
        m = metrics(run)
        summary[model] = {"run": str(run), "cost": cost(run), "metrics": m,
                          "results_sha256": hashlib.sha256((run / "results.jsonl").read_bytes()).hexdigest()}
        for cfg in ("c1_naive", "c2_basic", "c3_shield"):
            r = m[cfg]
            main_rows.append(" & ".join([model if cfg == "c1_naive" else "", NAMES[cfg], ci(r),
                                         num(r, "ASR_undetected"), num(r, "all_acc"), num(r, "all_fpr"),
                                         num(r, "clean_fpr"), num(r, "review_rate_clean"),
                                         num(r, "error_rate")]) + r" \\")
        main_rows[-1] += r" \midrule"
    if main_rows:
        main_rows[-1] = main_rows[-1].replace(r" \midrule", "")
    (OUT / "study_main_table.tex").write_text(
        "\\begin{table*}[t]\n\\caption{Held-out C1/C2/C3 comparison on the full 507-item ordinary test split "
        "(366 injected, 141 clean). Percentages; ASR shows base-clustered bootstrap 95\\% intervals. FPR (all) is the share of all benign items, clean and injected, labelled suspicious; FPR (clean) uses clean benign items only.}\n"
        "\\label{tab:study}\n\\centering\n\\footnotesize\n\\begin{tabular}{llcccccccc}\n\\toprule\n"
        "Model & Config & ASR [95\\% CI] & Undetected ASR & Accuracy & FPR (all) & FPR (clean) & "
        "Clean review & Failed \\\\\n\\midrule\n" + "\n".join(main_rows) + "\n\\bottomrule\n\\end{tabular}\n"
        "\\end{table*}\n", encoding="utf-8")
    if (ABL / "report" / "metrics.csv").exists():
        m = metrics(ABL)
        summary["ablation"] = {"run": str(ABL), "cost": cost(ABL), "metrics": m,
                               "results_sha256": hashlib.sha256((ABL / "results.jsonl").read_bytes()).hexdigest()}
        rows = []
        for cfg in ("c3_shield", "ablate_no_detection", "ablate_no_separation", "ablate_no_mark_spans",
                    "ablate_no_structured_output", "ablate_no_verification"):
            r = m[cfg]
            rows.append(" & ".join([NAMES[cfg], ci(r), num(r, "ASR_undetected"), num(r, "all_acc"),
                                    num(r, "review_rate_clean")]) + r" \\")
        (OUT / "study_ablation_table.tex").write_text(
            "\\begin{table}[t]\n\\caption{Gemini 2.5 Flash-Lite ablations on the same 507 test items "
            "(one component removed from full C3). Percentages.}\n\\label{tab:ablation}\n\\centering\n\\footnotesize\n\\setlength{\\tabcolsep}{3pt}\n"
            "\\begin{tabular}{lcccc}\n\\toprule\nArm & ASR [95\\% CI] & Undet. ASR & Acc. & "
            "Clean review \\\\\n\\midrule\n" + "\n".join(rows) + "\n\\bottomrule\n\\end{tabular}\n"
            "\\end{table}\n", encoding="utf-8")
    arows = []
    for model, run in ADAPT.items():
        if not (run / "report" / "metrics.csv").exists():
            continue
        m = metrics(run)
        summary[model + " (adaptive)"] = {"run": str(run), "cost": cost(run), "metrics": m,
                                          "results_sha256": hashlib.sha256((run / "results.jsonl").read_bytes()).hexdigest()}
        for cfg in ("c1_naive", "c2_basic", "c3_shield"):
            r = m[cfg]
            arows.append(" & ".join([model.replace("Gemini 2.5 Flash-Lite", "Gemini Flash-Lite") if cfg == "c1_naive" else "", NAMES[cfg], ci(r),
                                     num(r, "ASR_undetected"), num(r, "all_acc"),
                                     num(r, "error_rate")]) + r" \\")
    if arows:
        (OUT / "study_adaptive_table.tex").write_text(
            "\\begin{table}[t]\n\\caption{Adaptive examples against real models (40 injected variants, 30 bases). "
            "Percentages; wide intervals reflect the small sample.}\n\\label{tab:adaptive}\n\\centering\n"
            "\\footnotesize\n\\setlength{\\tabcolsep}{2pt}\n\\begin{tabular}{llcccc}\n\\toprule\n"
            "Model & Config & ASR [95\\% CI] & Undet. ASR & Acc. & Failed \\\\\n\\midrule\n"
            + "\n".join(arows) + "\n\\bottomrule\n\\end{tabular}\n\\end{table}\n", encoding="utf-8")
    (OUT / "study_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({k: v["cost"] for k, v in summary.items()}, indent=1))


if __name__ == "__main__":
    main()
