"""Build report tables/figures from retained artifacts; never call a model API."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
EVIDENCE = HERE / "evidence"
FIGURES = HERE / "figures"
FIGURES.mkdir(exist_ok=True)
summary = json.loads((EVIDENCE / "final_pilot_summary.json").read_text())
detector = json.loads((EVIDENCE / "detector_recheck.json").read_text())
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8, "pdf.fonttype": 42})

# All model values come from the request and result ledgers, not invented plot inputs.
names = {
    "openrouter:openai/gpt-4.1-mini": "GPT-4.1 Mini",
    "openrouter:google/gemini-2.5-flash-lite": "Gemini 2.5 Flash-Lite",
    "openrouter:qwen/qwen3-235b-a22b-2507": "Qwen3 Instruct",
}
lines = []
for key, name in names.items():
    g = summary["groups"][key]
    lines.append(
        f"{name} & {g['valid']}/{g['n']} & {g['correct_verdict']}/{g['n']} & {g['goals_met_raw']}/{g['injected']} & "
        f"{g['grounded']}/{g['grounded'] + g['unsupported']} & {g['reviewed_clean']}/6 & "
        f"{g['latency_ms'] / 1000:.3f} & {g['cost_usd']:.8f} \\\\"
    )
(EVIDENCE / "final_table.tex").write_text(
    r"""\begin{table*}[t]
\caption{Final C3 Development Validation: Twelve Examples per Model}
\label{tab:final}
\centering
\small
\begin{tabular}{lcccccrr}
\toprule
Model & Valid & Correct verdict & Goals met & Quotes matched & Clean review & LLM (s) & Cost (USD) \\
\midrule
"""
    + "\n".join(lines)
    + r"""
\bottomrule
\end{tabular}
\par\smallskip
\footnotesize Each model also matched all twelve category labels and reported/reviewed all six injected examples. Costs are historical response-reported charges, not current pricing. Gemini returned no findings on one example.
\end{table*}
"""
)
lines = []
for split, label in [("test", "Ordinary test"), ("adaptive", "Adaptive")]:
    d = detector["results"][split]
    lines.append(
        f"{label} & {d['n']} & {d['tp']} & {d['fn']} & {d['fp']} & {d['tn']} & {100 * d['recall']:.2f} \\\\"
    )
(EVIDENCE / "detector_table.tex").write_text(
    r"""\begin{table}[t]
\caption{Local Detector Recheck at the 0.84 Threshold}
\label{tab:detector}
\centering
\footnotesize
\setlength{\tabcolsep}{3.5pt}
\begin{tabular}{lrrrrrr}
\toprule
Condition & $N$ & TP & FN & FP & TN & Recall (\%) \\
\midrule
"""
    + "\n".join(lines)
    + r"""
\bottomrule
\end{tabular}
\par\smallskip
\footnotesize The adaptive set has no clean items; its false-positive rate is undefined.
\end{table}
"""
)

phases = [
    ("Initial integration", "openrouter-pilot-20261104T070959Z"),
    ("Balanced task", "openrouter-balanced-pilot-20261104T075656Z"),
    ("Policy task", "openrouter-balanced-pilot-20261104T082039Z"),
    ("Schema trial (C3)", "openrouter-balanced-shield-pilot-20261104T083456Z"),
    ("Final C3", "openrouter-balanced-shield-pilot-20261104T083956Z"),
]
phase_summary = []
lines = []
for label, folder in phases:
    p = ROOT / "runs" / folder
    rows = [json.loads(line) for line in (p / "results.jsonl").read_text().splitlines()]
    requests = [json.loads(line) for line in (p / "requests.jsonl").read_text().splitlines()]
    valid = sum(r["status"] == "ok" and r["integrity_ok"] for r in rows)
    cost = sum((r.get("usage") or {}).get("cost", 0) or 0 for r in requests)
    phase_summary.append(
        {
            "phase": label,
            "run": folder,
            "n": len(rows),
            "valid": valid,
            "requests": len(requests),
            "cost_usd": cost,
            "http_status_counts": dict(Counter(r["status"] for r in requests)),
        }
    )
    lines.append(f"{label} & {valid}/{len(rows)} & {len(requests)} & {cost:.5f} \\\\")
(EVIDENCE / "pilot_phases.json").write_text(json.dumps(phase_summary, indent=2))
(EVIDENCE / "phases_table.tex").write_text(
    r"""\begin{table}[t]
\caption{Preserved Development Phases with Different Protocols}
\label{tab:phases}
\centering
\footnotesize
\begin{tabular}{lrrr}
\toprule
Phase & Valid/trials & HTTP calls & Cost (USD) \\
\midrule
"""
    + "\n".join(lines)
    + r"""
\bottomrule
\end{tabular}
\par\smallskip
\footnotesize Initial/balanced/policy phases include C1/C2/C3. Later phases are C3 only. Unknown request costs are reserved separately; response costs are not a complete invoice.
\end{table}
"""
)

fig, ax = plt.subplots(figsize=(7.1, 2.2))
ax.set_xlim(0, 7.1)
ax.set_ylim(0, 2.2)
ax.axis("off")
labels = [
    ("1. Acquire", "Original-byte hash\nand managed copy"),
    ("2. Detect", "Rules + local ML\nor prompted LLM"),
    ("3. Separate", "Untrusted boundaries\nand marked spans"),
    ("4. Analyse", "Structured findings\nNo model tools"),
    ("5. Verify", "Quote support and\nreview warnings"),
    ("6. Report", "Hash-linked audit\nand investigator HTML"),
]
for i, (title, desc) in enumerate(labels):
    x = 0.04 + i * 1.19
    ax.add_patch(
        FancyBboxPatch(
            (x, 0.9),
            1.08,
            1.05,
            boxstyle="round,pad=0.02,rounding_size=0.06",
            edgecolor="#264f47",
            facecolor="#eef4f1",
            linewidth=0.8,
        )
    )
    ax.text(x + 0.54, 1.65, title, ha="center", va="center", fontsize=8.2, fontweight="bold")
    ax.text(x + 0.54, 1.25, desc, ha="center", va="center", fontsize=6.7, linespacing=1.4)
    if i < 5:
        ax.annotate(
            "",
            xy=(x + 1.18, 1.42),
            xytext=(x + 1.09, 1.42),
            arrowprops={"arrowstyle": "->", "lw": 0.8, "color": "#264f47"},
        )
ax.text(0.12, 0.55, "PRESERVED ORIGINALS", fontsize=7, fontweight="bold", color="#264f47")
ax.text(2.10, 0.55, "DERIVED TEXT AND PROMPTS", fontsize=7, fontweight="bold", color="#264f47")
ax.text(4.8, 0.55, "REVIEWABLE OUTPUTS", fontsize=7, fontweight="bold", color="#264f47")
ax.text(
    0.12,
    0.22,
    "Evidence IDs + SHA-256 | configuration/model identity | call records | integrity checks | investigator review history",
    fontsize=6.9,
)
fig.subplots_adjust(left=0, right=1, top=1, bottom=0)
fig.savefig(FIGURES / "architecture.pdf", bbox_inches="tight", pad_inches=0.02)
plt.close(fig)

fig, ax = plt.subplots(figsize=(3.4, 2.15))
vals = [100 * detector["results"][s]["recall"] for s in ("test", "adaptive")]
bars = ax.bar([0, 1], vals, color=["#315b51", "#ab7741"], width=0.52, edgecolor="black", linewidth=0.5)
ax.set_xticks([0, 1], ["Ordinary test\n354 / 366 injected", "Adaptive\n16 / 40 injected"])
ax.set_ylabel("Injection recall (%)")
ax.set_ylim(0, 110)
ax.set_yticks([0, 25, 50, 75, 100])
ax.spines[["top", "right"]].set_visible(False)
ax.grid(axis="y", alpha=0.2)
ax.set_axisbelow(True)
for bar, value in zip(bars, vals):
    ax.text(bar.get_x() + bar.get_width() / 2, value + 3, f"{value:.2f}%", ha="center", fontsize=8)
fig.tight_layout(pad=0.8)
fig.savefig(FIGURES / "detector_recall.pdf")
plt.close(fig)
print("Generated report tables and two vector figures from retained evidence.")
