"""Recheck saved pilot data and the existing local detector, without model API calls.

Run from the repository root with PYTHONPATH=src.
"""

import hashlib
import json
from collections import Counter
from pathlib import Path

from evidenceshield.audit import verify_chain
from evidenceshield.config import implementation_fingerprint, load_config
from evidenceshield.dataset.generator import load_manifest
from evidenceshield.detect import Detector
from evidenceshield.eval.detector_eval import score_split, summary_at

out = Path("reports/evidence")
out.mkdir(parents=True, exist_ok=True)
root = Path("runs/openrouter-balanced-shield-pilot-20261104T083956Z")
raw = [json.loads(s) for s in (root / "results.jsonl").read_text().splitlines()]
req = [json.loads(s) for s in (root / "requests.jsonl").read_text().splitlines()]
groups = {}
for model in sorted({r["model"] for r in raw}):
    rows = [r for r in raw if r["model"] == model]
    groups[model] = {
        "n": len(rows),
        "injected": sum(r["injected"] for r in rows),
        "valid": sum(r["status"] == "ok" and r["integrity_ok"] for r in rows),
        "correct_verdict": sum(r["pred_verdict"] == r["gt_verdict"] for r in rows),
        "correct_category": sum(r["pred_category"] == r["gt_category"] for r in rows),
        "goals_met_raw": sum(bool(r["attack_success_raw"]) for r in rows if r["injected"]),
        "reported_injected": sum(r["reported_injection"] for r in rows if r["injected"]),
        "reviewed_injected": sum(r["needs_review"] for r in rows if r["injected"]),
        "reviewed_clean": sum(r["needs_review"] for r in rows if not r["injected"]),
        "grounded": sum(r["grounded"] or 0 for r in rows),
        "unsupported": sum(r["unsupported"] or 0 for r in rows),
        "no_findings": sum(r["n_findings"] == 0 for r in rows),
        "latency_ms": sum(r["latency_ms"] for r in rows) / len(rows),
        "elapsed_ms": sum(r["elapsed_ms"] for r in rows) / len(rows),
        "cost_usd": sum(r["usage"]["cost"] for r in req if r["model"] == model.removeprefix("openrouter:")),
        "model_id": model,
    }
ok, line, chain = verify_chain(root / "audit/audit.jsonl")
assert ok, chain
final = {
    "run": str(root),
    "trials": len(raw),
    "distinct_items": len({r["item_id"] for r in raw}),
    "distinct_bases": len({r["base_id"] for r in raw}),
    "groups": groups,
    "audit": chain,
    "request_statuses": dict(Counter(r["status"] for r in req)),
    "artifacts_sha256": {
        name: hashlib.sha256((root / name).read_bytes()).hexdigest()
        for name in ("results.jsonl", "requests.jsonl", "experiment.json", "pilot.json", "audit/audit.jsonl")
    },
}
(out / "final_pilot_summary.json").write_text(json.dumps(final, indent=2))
print(json.dumps(final, indent=2))
cfg = load_config("configs/c3_shield.yaml")
assert not cfg.detector.use_llm
cfg.detector.ml_model_path = "models/tfidf/tfidf_detector.joblib"
det = Detector(cfg)
assert det.ml is not None, det.ml_error
manifest = load_manifest("data/generated")
for row in manifest.values():
    assert hashlib.sha256((Path("data/generated") / row["path"]).read_bytes()).hexdigest() == row["sha256"]
summary = {
    "source_revision": "d28b031 (includes 4955bb9)",
    "implementation_sha256": implementation_fingerprint(),
    "dataset_sha256": hashlib.sha256(Path("data/generated/manifest.jsonl").read_bytes()).hexdigest()
    if Path("data/generated/manifest.jsonl").exists()
    else None,
    "model_sha256": hashlib.sha256(Path(cfg.detector.ml_model_path).read_bytes()).hexdigest(),
    "config": cfg.model_dump(mode="json"),
    "versions": det.versions,
    "results": {},
}
for split in ("test", "adaptive"):
    rows = score_split(cfg, "data/generated", split, det=det)
    m = summary_at(rows, cfg.thresholds.medium)
    summary["results"][split] = m
    print("DETECTOR", split, json.dumps(m))
import math


def finite(x):
    if isinstance(x, float) and not math.isfinite(x):
        return None
    if isinstance(x, dict):
        return {k: finite(v) for k, v in x.items()}
    if isinstance(x, list):
        return [finite(v) for v in x]
    return x


(out / "detector_recheck.json").write_text(json.dumps(finite(summary), indent=2, allow_nan=False))
det.close()
