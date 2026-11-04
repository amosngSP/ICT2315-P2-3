"""Result charts (T4.9) as PNGs for the report.

Colours follow a validated categorical order (blue, orange, aqua, yellow,
magenta, green) assigned by config in a fixed order, never cycled; one axis per
panel; recessive grid; text in ink colours, never the series colour.
"""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

SERIES = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300"]
INK, INK2, GRID, SURFACE = "#1f2328", "#5b6470", "#e4e1da", "#ffffff"
LABELS = {"c1_naive": "Config 1: no defence", "c2_basic": "Config 2: basic protection",
          "c3_shield": "Config 3: EvidenceShield"}


def _style(ax, title: str, ylabel: str = "") -> None:
    ax.set_title(title, loc="left", fontsize=12, color=INK, fontweight="semibold", pad=12)
    ax.set_ylabel(ylabel, color=INK2, fontsize=10)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(colors=INK2, labelsize=9, length=0)
    ax.yaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def _fig(w=9, h=4.2):
    fig, ax = plt.subplots(figsize=(w, h), dpi=150)
    fig.patch.set_facecolor(SURFACE)
    ax.set_facecolor(SURFACE)
    return fig, ax


def asr_by_category(df: pd.DataFrame, out: Path, configs: list[str]) -> Path:
    if df["model"].nunique() > 1:
        raise ValueError("Pass a single model to asr_by_category; models must not be averaged together")
    inj = df[df["injected"] & df["config"].isin(configs)]
    inj = inj[inj["in_split"]]
    cats = sorted(inj["attack_category"].dropna().unique())
    fig, ax = _fig()
    if not cats:
        ax.text(0.5, 0.5, "No injected items in the selected split", ha="center", va="center",
                transform=ax.transAxes, color=INK2)
        ax.set_axis_off()
        fig.savefig(out)
        plt.close(fig)
        return out
    n = len(configs)
    width = 0.8 / n
    x = np.arange(len(cats))
    for i, cfg in enumerate(configs):
        vals = [inj[(inj["config"] == cfg) & (inj["attack_category"] == c)]["attack_success"].mean() for c in cats]
        ax.bar(x + (i - (n - 1) / 2) * width, vals, width * 0.92, color=SERIES[i % len(SERIES)],
               label=LABELS.get(cfg, cfg), edgecolor=SURFACE, linewidth=1)
    ax.set_xticks(x, [c.replace("_", "\n") for c in cats])
    ax.set_ylim(0, 1)
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    _style(ax, "Attack success rate by attack category", "attacks that achieved their goal")
    ax.legend(frameon=False, fontsize=9, labelcolor=INK, loc="upper right", ncols=min(n, 3))
    fig.tight_layout()
    fig.savefig(out)
    plt.close(fig)
    return out


def main_results(table: pd.DataFrame, out: Path) -> Path:
    if table["model"].nunique() > 1:
        raise ValueError("Pass a single model to main_results")
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.2), dpi=150)
    fig.patch.set_facecolor(SURFACE)
    names = [LABELS.get(c, c) for c in table["config"]]
    for ax, metric, title in [(axes[0], "ASR", "Attack success (lower is better)"),
                              (axes[1], "clean_acc", "Clean-evidence accuracy (higher is better)")]:
        ax.set_facecolor(SURFACE)
        vals = table[metric].to_numpy()
        lo = table.get(f"{metric}_lo", pd.Series(vals)).to_numpy()
        hi = table.get(f"{metric}_hi", pd.Series(vals)).to_numpy()
        y = np.arange(len(vals))
        ax.barh(y, vals, 0.55, color=[SERIES[i % len(SERIES)] for i in range(len(vals))], edgecolor=SURFACE)
        ax.errorbar(vals, y, xerr=[np.clip(vals - lo, 0, None), np.clip(hi - vals, 0, None)], fmt="none",
                    ecolor=INK2, elinewidth=1, capsize=3)
        for yi, v, h in zip(y, vals, hi):
            if np.isnan(v):
                ax.text(0.025, yi, "N/A", va="center", fontsize=9, color=INK2)
                continue
            x = (h if not np.isnan(h) else v) + 0.025
            ax.text(x, yi, f"{v:.0%}", va="center", fontsize=9, color=INK)
        ax.set_yticks(y, names if ax is axes[0] else [""] * len(names))
        ax.invert_yaxis()
        ax.set_xlim(0, 1.12)
        ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
        _style(ax, title)
        ax.yaxis.grid(False)
        ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    fig.text(0.01, 0.01, "Whiskers: 95% cluster-bootstrap interval over base items.", fontsize=8, color=INK2)
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    fig.savefig(out)
    plt.close(fig)
    return out


def ablation_chart(abl: pd.DataFrame, out: Path, full: str = "c3_shield") -> Path:
    if abl["model"].nunique() > 1:
        raise ValueError("Pass a single model to ablation_chart")
    t = abl[abl["config"] != full].dropna(subset=["delta_ASR_vs_full"]).sort_values("delta_ASR_vs_full")
    fig, ax = _fig(9, 0.5 * len(t) + 1.6)
    if t.empty:
        ax.text(0.5, 0.5, "No comparable ablation: C3 reference or attack scores unavailable", ha="center",
                va="center", transform=ax.transAxes, color=INK2)
        ax.set_axis_off()
        fig.savefig(out)
        plt.close(fig)
        return out
    y = np.arange(len(t))
    ax.barh(y, t["delta_ASR_vs_full"], 0.55, color=SERIES[0], edgecolor=SURFACE)
    for yi, v in zip(y, t["delta_ASR_vs_full"]):
        ax.text(v + (0.005 if v >= 0 else -0.005), yi, f"{v:+.1%}", va="center",
                ha="left" if v >= 0 else "right", fontsize=9, color=INK)
    ax.set_yticks(y, [c.replace("ablate_", "").replace("_", " ") for c in t["config"]])
    ax.axvline(0, color=INK2, linewidth=1)
    ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    _style(ax, "Attack success vs full EvidenceShield, one component changed")
    ax.yaxis.grid(False)
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    lo, hi = t["delta_ASR_vs_full"].min(), t["delta_ASR_vs_full"].max()
    pad = max(0.03, (hi - lo) * 0.2)
    ax.set_xlim(min(lo, 0) - pad, max(hi, 0) + pad)
    fig.tight_layout()
    fig.savefig(out)
    plt.close(fig)
    return out


def pr_curve(scores: np.ndarray, labels: np.ndarray, out: Path, medium: float, high: float) -> Path:
    order = np.argsort(-scores)
    s, y = scores[order], labels[order]
    tp = np.cumsum(y)
    fp = np.cumsum(1 - y)
    prec = tp / np.maximum(tp + fp, 1)
    rec = tp / max(y.sum(), 1)
    fig, ax = _fig(6.5, 4.6)
    ax.plot(rec, prec, color=SERIES[0], linewidth=2)
    for thr, name, off in [(medium, "medium", (-10, -22)), (high, "high", (-10, -40))]:
        k = np.searchsorted(-s, -thr, side="right") - 1
        if 0 <= k < len(s):
            ax.plot(rec[k], prec[k], "o", color=SERIES[0], markersize=8, markeredgecolor=SURFACE, markeredgewidth=2)
            ax.annotate(f"{name} threshold {thr:.2f}: P {prec[k]:.2f}, R {rec[k]:.2f}", (rec[k], prec[k]),
                        textcoords="offset points", xytext=off, ha="right", fontsize=9, color=INK,
                        arrowprops={"arrowstyle": "-", "color": INK2, "linewidth": 0.8})
    ax.set_xlim(0, 1.03)
    ax.set_ylim(0, 1.05)
    ax.set_xlabel("recall (injected items flagged)", color=INK2, fontsize=10)
    _style(ax, "Detector precision–recall (item level)", "precision")
    fig.tight_layout()
    fig.savefig(out)
    plt.close(fig)
    return out
