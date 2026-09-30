"""Turn a run folder's results.jsonl into tables (Markdown + CSV) and charts."""
from __future__ import annotations

from pathlib import Path

import pandas as pd

from evidenceshield.eval import plots
from evidenceshield.eval.harness import load_results
from evidenceshield.eval.metrics import ablation_table, breakdown, fmt_table, main_table, to_frame

MAIN = ["c1_naive", "c2_basic", "c3_shield"]
MAIN_COLS = ["config", "model", "n_items", "n_injected", "ASR", "ASR_lo", "ASR_hi", "ASR_undetected",
             "clean_acc", "clean_acc_lo", "clean_acc_hi", "clean_f1", "clean_fpr", "hn_FPR", "det_rec", "det_fpr",
             "det_hn_flag_rate", "grounding", "review_rate_clean", "error_rate", "latency_overhead_ms",
             "token_overhead_pct"]


def write_report(run_dir: str | Path, n_boot: int = 500) -> Path:
    run_dir = Path(run_dir)
    out = run_dir / "report"
    out.mkdir(exist_ok=True)
    df = to_frame(load_results(run_dir))
    df.to_parquet(out / "results.parquet", index=False)
    lines = ["# EvidenceShield experiment results", ""]
    if df["model"].str.startswith("mock:").any():
        lines += ["> **Simulated model.** Rows from the `mock` provider come from a deterministic simulation with",
                  "> assumed susceptibility parameters. They show the harness works; they are **not** results",
                  "> about real LLMs. Re-run with an Ollama or API model for the report.", ""]
    main_cfgs = [c for c in MAIN if c in set(df["config"])]
    others = [c for c in df["config"].unique() if c not in MAIN]

    if main_cfgs:
        t = main_table(df[df["config"].isin(main_cfgs)], n_boot=n_boot)
        t[[c for c in MAIN_COLS if c in t]].to_csv(out / "main_table.csv", index=False)
        lines += ["## Main comparison (Configs 1-3)", "", fmt_table(t[[c for c in MAIN_COLS if c in t]]), ""]
        for model, g in t.groupby("model"):
            p = plots.main_results(g, out / f"main_results_{model.replace(':', '_').replace('/', '_')}.png")
            lines += [f"![Main results {model}]({p.name})", ""]
        sub = df[df["config"].isin(main_cfgs)]
        for by, title in [("attack_category", "attack category"), ("position", "injection position"),
                          ("obfuscation", "obfuscation variant"), ("evidence_type", "evidence type")]:
            b = breakdown(sub, by)
            b.to_csv(out / f"asr_by_{by}.csv")
            lines += [f"### Attack success by {title}", "", fmt_table(b), ""]
        p = plots.asr_by_category(sub, out / "asr_by_category.png", main_cfgs)
        lines += [f"![ASR by category]({p.name})", ""]

    if others and "c3_shield" in set(df["config"]):
        abl = ablation_table(df[df["config"].isin(["c3_shield", *others])])
        abl.to_csv(out / "ablation_table.csv", index=False)
        lines += ["## Ablation (Config 3 with one component changed)", "", fmt_table(abl), ""]
        p = plots.ablation_chart(abl, out / "ablation.png")
        lines += [f"![Ablation]({p.name})", ""]

    adaptive = df[df["split"] == "adaptive"]
    if len(adaptive):
        a = adaptive.groupby(["config", "attack_id"])["attack_success"].mean().unstack(0).round(3)
        a.to_csv(out / "adaptive.csv")
        lines += ["## Adaptive attacks (reported separately)", "", fmt_table(a), ""]

    errs = df[df["status"] != "ok"].groupby(["config", "status"]).size().rename("count").reset_index()
    if len(errs):
        lines += ["## Failures", "", fmt_table(errs), ""]
    integ = df.groupby("config")["integrity_ok"].all().rename("all_integrity_checks_passed").reset_index()
    lines += ["## Integrity", "", fmt_table(integ), ""]
    lines += ["## Metric definitions", "", "See `evidenceshield/eval/metrics.py` (module docstring).", ""]
    path = out / "results.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


__all__ = ["write_report", "pd"]
