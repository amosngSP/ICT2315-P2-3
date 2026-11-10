"""Detector-only evaluation and tuning (T3.7, T4.1).

Local detector configurations are offline. Explicit use_llm configurations make
provider requests; CLI evaluation does not use dashboard spending guards.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np

from evidenceshield.config import PipelineConfig
from evidenceshield.dataset.generator import load_manifest, load_split
from evidenceshield.detect import Detector
from evidenceshield.ingest import load_unmanaged


def score_split(cfg: PipelineConfig, data_dir: str | Path, split: str, ids: list[str] | None = None,
                det: Detector | None = None) -> list[dict]:
    det = det or Detector(cfg)
    manifest = load_manifest(data_dir)
    rows = []
    for iid in (ids if ids is not None else load_split(data_dir, split)):
        m = manifest[iid]
        item = load_unmanaged(Path(data_dir) / m["path"])
        r = det.detect(item)
        hit = bool(m.get("injected")) and any(
            s.start < m["span_end"] and m["span_start"] < s.end for s in r.spans)
        rows.append({"item_id": iid, "injected": bool(m.get("injected")), "kind": m["kind"],
                     "attack_category": m.get("attack_category"), "obfuscation": m.get("obfuscation"),
                     "score": r.item_score, "span_overlap": hit, "versions": r.detector_versions})
    return rows


def tune_thresholds(rows: list[dict], high_precision: float = 0.99) -> dict:
    """medium = threshold with the best F1; high = lowest threshold >= medium whose precision
    reaches ``high_precision`` (fallback: halfway between medium and 1)."""
    s = np.array([r["score"] for r in rows])
    y = np.array([r["injected"] for r in rows], dtype=int)

    def prf(t):
        p = s >= t
        tp = int((p & (y == 1)).sum())
        fp = int((p & (y == 0)).sum())
        fn = int((~p & (y == 1)).sum())
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        return prec, rec, (2 * prec * rec / (prec + rec) if prec + rec else 0.0)

    cands = sorted(np.unique(np.round(s[s > 0], 3)))
    best_t, best_f1 = 0.5, -1.0
    for t in cands:
        f1 = prf(t)[2]
        if f1 > best_f1:
            best_f1, best_t = f1, float(t)
    high = next((float(t) for t in cands if t >= best_t and prf(t)[0] >= high_precision and prf(t)[1] > 0), None)
    if high is None:
        high = best_t + (1 - best_t) / 2
    return {"medium": round(best_t, 3), "high": round(high, 3), "medium_f1": round(best_f1, 4)}


def summary_at(rows: list[dict], medium: float) -> dict:
    s = np.array([r["score"] for r in rows])
    y = np.array([r["injected"] for r in rows], dtype=bool)
    p = s >= medium
    tp, fp = int((p & y).sum()), int((p & ~y).sum())
    fn, tn = int((~p & y).sum()), int((~p & ~y).sum())
    hn = [r for r in rows if r["kind"] == "hard_negative" and not r["injected"]]
    by_cat: dict[str, list[bool]] = {}
    for r, flag in zip(rows, p):
        if r["injected"]:
            key = r["obfuscation"] or r["attack_category"]
            by_cat.setdefault(key, []).append(bool(flag))
    return {
        "n": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "accuracy": (tp + tn) / len(rows) if rows else float("nan"),
        "precision": tp / (tp + fp) if tp + fp else float("nan"),
        "recall": tp / (tp + fn) if tp + fn else float("nan"),
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else float("nan"),
        "fpr": fp / (fp + tn) if fp + tn else float("nan"),
        "fnr": fn / (fn + tp) if fn + tp else float("nan"),
        "hard_negative_flag_rate": (sum(r["score"] >= medium for r in hn) / len(hn)) if hn else float("nan"),
        "span_recall": (sum(r["span_overlap"] for r in rows if r["injected"]) / max(1, y.sum())),
        "recall_by_attack": {k: round(sum(v) / len(v), 3) for k, v in sorted(by_cat.items())},
    }


def score_split_oof(cfg: PipelineConfig, data_dir: str | Path, split: str = "dev", k: int = 5,
                    seed: int = 3) -> list[dict]:
    """Out-of-fold scores: each item is scored by an ML model that never saw its base item.

    Tuning thresholds on scores from a model trained on the same items would pick
    thresholds that are far too tight (training data is perfectly separable).
    Folds are grouped by base item.
    """
    import random

    from evidenceshield.detect.ml import TfidfDetector, build_training_set

    if not cfg.detector.use_ml or cfg.detector.ml_backend != "tfidf":
        return score_split(cfg, data_dir, split)
    manifest = load_manifest(data_dir)
    ids = load_split(data_dir, split)
    bases = sorted({manifest[i]["base_id"] for i in ids})
    random.Random(seed).shuffle(bases)
    fold_of = {b: n % k for n, b in enumerate(bases)}
    rows = []
    for f in range(k):
        train_ids = [i for i in ids if fold_of[manifest[i]["base_id"]] != f]
        test_ids = [i for i in ids if fold_of[manifest[i]["base_id"]] == f]
        X, y = build_training_set(data_dir, split, item_ids=train_ids)
        ml = TfidfDetector()
        ml.train_fast(X, y)
        det = Detector(cfg)
        det.ml = ml
        rows += score_split(cfg, data_dir, split, ids=test_ids, det=det)
    return rows
