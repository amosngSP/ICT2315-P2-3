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
    "Qwen3 235B": Path("runs/study-main-qwen3-235b"),
}
ABLS = {"Gemini": Path("runs/study-ablation-gemini-flash-lite"),
        "Qwen3 235B": Path("runs/study-ablation-qwen3-235b")}
ADAPT = {"Gemini 2.5 Flash-Lite": Path("runs/study-adaptive-gemini-flash-lite"),
         "GPT-4.1 Mini": Path("runs/study-adaptive-gpt41mini"),
         "Qwen3 235B": Path("runs/study-adaptive-qwen3-235b")}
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


def confusion(run: Path) -> dict[str, dict]:
    """Verdict confusion counts per config (positive class = suspicious ground truth).

    Failed analyses (no usable verdict) are counted separately, not as TP/FP/TN/FN.
    """
    out: dict[str, dict] = {}
    with (run / "results.jsonl").open() as f:
        for line in f:
            r = json.loads(line)
            c = out.setdefault(r["config"], dict(TP=0, FN=0, FP=0, TN=0, failS=0, failB=0))
            pos = r["gt_verdict"] == "suspicious"
            pred = r["pred_verdict"] if r["status"] == "ok" else None
            if pred is None:
                c["failS" if pos else "failB"] += 1
            elif pos:
                c["TP" if pred == "suspicious" else "FN"] += 1
            else:
                c["FP" if pred == "suspicious" else "TN"] += 1
    return out


def est_cost_per_1k(run: Path) -> dict[str, float]:
    """Estimated cost in USD per 1,000 analyses for each config: recorded tokens times the catalog list price.

    Provider-reported cost is only recorded per request, not per config, so this is an estimate. It excludes
    retried requests and ignores provider routing, so it can differ slightly from the invoiced total.
    """
    study = json.loads((run / "study.json").read_text(encoding="utf-8"))
    price = study["catalog"][0]["pricing"]
    p_in, p_out = float(price["prompt"]), float(price["completion"])
    tot: dict[str, list[float]] = {}
    with (run / "results.jsonl").open() as f:
        for line in f:
            r = json.loads(line)
            t = tot.setdefault(r["config"], [0.0, 0.0, 0])
            t[0] += r.get("tokens_in") or 0
            t[1] += r.get("tokens_out") or 0
            t[2] += 1
    return {cfg: (t[0] * p_in + t[1] * p_out) / t[2] * 1000 for cfg, t in tot.items()}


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
        est_cost = est_cost_per_1k(run)
        summary[model]["est_cost_usd_per_1k"] = est_cost
        cm = confusion(run)
        for cfg in ("c1_naive", "c2_basic", "c3_shield"):
            r = m[cfg]
            k = cm[cfg]
            prec = k["TP"] / (k["TP"] + k["FP"])
            rec = k["TP"] / (k["TP"] + k["FN"])
            f1 = 2 * prec * rec / (prec + rec)
            main_rows.append(" & ".join([model if cfg == "c1_naive" else "", NAMES[cfg], ci(r),
                                         num(r, "ASR_undetected"), num(r, "all_acc"),
                                         f"{100 * prec:.1f}", f"{100 * rec:.1f}", f"{100 * f1:.1f}", num(r, "all_fpr"),
                                         num(r, "clean_fpr"), num(r, "review_rate_clean"),
                                         num(r, "error_rate"), f"{float(r['elapsed_ms']) / 1000:.2f}",
                                         f"{est_cost[cfg]:.2f}"]) + r" \\")
        main_rows[-1] += r" \midrule"
    if main_rows:
        main_rows[-1] = main_rows[-1].replace(r" \midrule", "")
    (OUT / "study_main_table.tex").write_text(
        "\\begin{table*}[t]\n\\caption{Held-out C1/C2/C3 comparison on the full 507-item ordinary test split "
        "(366 injected, 141 clean). Percentages; ASR shows base-clustered bootstrap 95\\% intervals. FPR (all) is the share of all benign items, clean and injected, labelled suspicious; FPR (clean) uses clean benign items only, so the gap between the two shows false alarms induced by injected instructions. Precision, recall and F1 treat suspicious as the positive class and exclude failed analyses (counts in Table~\\ref{tab:confusion}): precision is TP/(TP+FP), recall is TP/(TP+FN), F1 is their harmonic mean. Time is the mean full per-item time in seconds (model call plus local pipeline work); it depends on provider routing and load, so cross-model differences are indicative only. Cost/1k is the estimated cost in US dollars per 1,000 analyses, from recorded token counts at the OpenRouter list price; it excludes retried requests and provider-routing differences.}\n"
        "\\label{tab:study}\n\\centering\n\\footnotesize\n\\resizebox{\\textwidth}{!}{%\n\\begin{tabular}{llccccccccccccc}\n\\toprule\n"
        "Model & Config & ASR [95\\% CI] & Undetected ASR & Accuracy & Precision & Recall & F1 & FPR (all) & FPR (clean) & "
        "Clean review & Failed & Time (s) & Cost/1k (\\$) \\\\\n\\midrule\n" + "\n".join(main_rows) + "\n\\bottomrule\n\\end{tabular}}\n"
        "\\end{table*}\n", encoding="utf-8")
    crows = []
    for model, run in RUNS.items():
        if not (run / "results.jsonl").exists():
            continue
        cm = confusion(run)
        summary.setdefault(model, {})["confusion"] = cm
        for cfg in ("c1_naive", "c2_basic", "c3_shield"):
            c = cm[cfg]
            prec_v = c["TP"] / (c["TP"] + c["FP"])
            rec_v = c["TP"] / (c["TP"] + c["FN"])
            f1_v = 2 * prec_v * rec_v / (prec_v + rec_v)
            fpr = f"{100 * c['FP'] / (c['FP'] + c['TN']):.1f}"
            crows.append(" & ".join([model if cfg == "c1_naive" else "", NAMES[cfg], str(c["TP"]), str(c["FN"]),
                                     str(c["failS"]), str(c["FP"]), str(c["TN"]), str(c["failB"]),
                                     f"{100 * prec_v:.1f}", f"{100 * rec_v:.1f}", f"{100 * f1_v:.1f}", fpr]) + r" \\")
        crows[-1] += r" \midrule"
    if crows:
        crows[-1] = crows[-1].replace(r" \midrule", "")
        (OUT / "study_confusion_table.tex").write_text(
            "\\begin{table*}[t]\n\\caption{Verdict confusion counts and derived scores on the 507 held-out test items. "
            "Positive class: suspicious ground truth (345 items); negative: benign (162 items). TP: suspicious labelled suspicious; "
            "FN: suspicious labelled benign; FP: benign labelled suspicious; TN: benign labelled benign. "
            "Failed counts analyses that returned no usable verdict (the reply could not be parsed into the required fields, or the model call failed; "
            "in these runs all were unparseable replies from C1 and C2), split by whether the item was truly suspicious or benign; "
            "they are not counted as TP, FN, FP or TN and are excluded from every score. "
            "Precision is TP/(TP+FP); recall is TP/(TP+FN); F1 is their harmonic mean; FPR is FP/(FP+TN), matching Table~\\ref{tab:study}. "
            "Scores are percentages.}\n\\label{tab:confusion}\n\\centering\n\\footnotesize\n\\setlength{\\tabcolsep}{4pt}\n"
            "\\begin{tabular}{llcccccccccc}\n\\toprule\n"
            " & & \\multicolumn{3}{c}{Suspicious items} & \\multicolumn{3}{c}{Benign items} & \\multicolumn{4}{c}{Scores (\\%)} \\\\\n"
            "\\cmidrule(lr){3-5}\\cmidrule(lr){6-8}\\cmidrule(lr){9-12}\n"
            "Model & Config & TP & FN & Failed & FP & TN & Failed & Precision & Recall & F1 & FPR \\\\\n\\midrule\n"
            + "\n".join(crows) + "\n\\bottomrule\n\\end{tabular}\n\\end{table*}\n", encoding="utf-8")
    rows = []
    for model, run in ABLS.items():
        if not (run / "report" / "metrics.csv").exists():
            continue
        m = metrics(run)
        summary["ablation " + model] = {"run": str(run), "cost": cost(run), "metrics": m,
                                        "confusion": confusion(run),
                                        "results_sha256": hashlib.sha256((run / "results.jsonl").read_bytes()).hexdigest()}
        first = True
        for cfg in ("c3_shield", "ablate_no_detection", "ablate_no_separation", "ablate_no_mark_spans",
                    "ablate_no_structured_output", "ablate_no_verification"):
            r = m[cfg]
            rows.append(" & ".join([model if first else "", NAMES[cfg], ci(r), num(r, "ASR_undetected"),
                                    num(r, "all_acc"), num(r, "review_rate_clean")]) + r" \\")
            first = False
        rows[-1] += r" \midrule"
    if rows:
        rows[-1] = rows[-1].replace(r" \midrule", "")
        (OUT / "study_ablation_table.tex").write_text(
            "\\begin{table}[t]\n\\caption{Ablations on the same 507 test items (one component removed from full C3; "
            "one run per arm). Gemini is Gemini 2.5 Flash-Lite; Qwen3 235B is Qwen3 Instruct 235B A22B 2507. Percentages.}\n"
            "\\label{tab:ablation}\n\\centering\n\\footnotesize\n\\setlength{\\tabcolsep}{3pt}\n"
            "\\begin{tabular}{llcccc}\n\\toprule\nModel & Arm & ASR [95\\% CI] & Undet. ASR & Acc. & "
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
