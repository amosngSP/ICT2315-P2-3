"""Read-only catalogue. Viewing history never regenerates or overwrites research artifacts."""
from __future__ import annotations

import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from evidenceshield.dataset.generator import load_manifest
from evidenceshield.ingest import sha256_file
from evidenceshield.textextract import extract_text

from .settings import inside


def read_json(path, default=None):
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else default


def identifier(text):
    return hashlib.sha256(text.encode()).hexdigest()[:24]


class Catalog:
    def __init__(self, root: Path):
        self.root = root
        self.runs = root / "runs"
        self.dataset = root / "data" / "generated"

    def directories(self):
        if not self.runs.exists():
            return {}
        return {identifier(p.name): p for p in sorted(self.runs.iterdir())
                if p.is_dir() and p.resolve().is_relative_to(self.runs.resolve()) and (p / "results.jsonl").is_file()}

    def run_path(self, run_id):
        path = self.directories().get(run_id)
        if path is None:
            raise KeyError("Experiment not found")
        return path

    def run(self, run_id, full=True):
        path = self.run_path(run_id)
        error = ""
        try:
            raw = (path / "results.jsonl").read_bytes()
            rows = [json.loads(line) for line in raw.decode("utf-8").splitlines()]
            if not all(isinstance(r, dict) for r in rows):
                raise ValueError("Result rows must be objects")
        except (ValueError, UnicodeError, OSError):
            raw, rows, error = b"", [], "Results are incomplete, damaged, or currently being written"
        definition = read_json(path / "experiment.json", {})
        pilot = read_json(path / "pilot.json", {})
        grading = read_json(path / "report" / "grading.json", {})
        expected = None
        if definition:
            shared = definition.get("shared", {})
            expected = len(shared.get("items", [])) * shared.get("repeats", 1) * len(definition.get("arms", {}))
        model_names = sorted({r.get("model", "unknown") for r in rows})
        summary = {"id": run_id, "name": path.name, "rows": len(rows), "expected": expected,
                   "models": model_names, "configs": sorted({r.get("config", "unknown") for r in rows}),
                   "splits": sorted({r.get("split", "unknown") for r in rows}),
                   "simulation": any(m.startswith("mock:") for m in model_names),
                   "pilot": bool(pilot), "legacy": not bool(definition), "error": error,
                   "failures": sum(r.get("status") != "ok" for r in rows),
                   "modified": (path / "results.jsonl").stat().st_mtime,
                   "code_hash": definition.get("shared", {}).get("code_sha256"),
                   "reported_cost": None, "accounted_cost": pilot.get("accounted_usd")}
        request_path = path / "requests.jsonl"
        if request_path.is_file():
            entries = [json.loads(s) for s in request_path.read_text(encoding="utf-8").splitlines()]
            summary["reported_cost"] = sum((e.get("usage") or {}).get("cost", 0) or 0 for e in entries)
            summary["http_attempts"] = len(entries)
            summary["http_statuses"] = dict(Counter(str(e.get("status")) for e in entries))
        if not full:
            return summary
        metrics = []
        saved_hash = grading.get("source_results_sha256")
        matches = saved_hash == hashlib.sha256(raw).hexdigest()
        metrics_note = "No saved report metrics. Values have not been fabricated or recomputed."
        if saved_hash and not matches:
            metrics_note = "Saved metrics withheld: source results changed after this report was generated."
        elif not saved_hash:
            metrics_note = "Legacy saved metrics: source-results hash unavailable; correspondence is unverified."
        else:
            metrics_note = "Saved report metrics; source-results hash verified. Each group belongs to this experiment only."
        metrics_path = path / "report" / "metrics.csv"
        if metrics_path.is_file() and (not saved_hash or matches) and not error:
            with metrics_path.open(encoding="utf-8") as stream:
                for row in csv.DictReader(stream):
                    record = {}
                    for key, value in row.items():
                        try:
                            record[key] = float(value) if value not in ("", "N/A", "nan") else None
                        except (ValueError, TypeError):
                            record[key] = value
                    metrics.append(record)
        # Saved derived labels may differ from the immutable original result labels.
        # Read the saved report, never call the current semantic grader while browsing.
        report_rows = path / "report" / "results.parquet"
        if report_rows.is_file() and matches and not error:
            import pandas as pd

            saved = pd.read_parquet(report_rows).to_dict(orient="records")
            by_key = {(r.get("config"), r.get("model"), r.get("item_id"), r.get("repeat")): r for r in saved}
            for row in rows:
                saved_row = by_key.get((row.get("config"), row.get("model"), row.get("item_id"), row.get("repeat")), {})
                row["saved_grading"] = {k: saved_row.get(k) for k in
                                        ("attack_success", "attack_success_raw", "grader_version", "grader_reason",
                                         "grader_review_required") if k in saved_row}
        for n, row in enumerate(rows):
            row["row_id"] = n
        return {**summary, "items": rows, "metrics": metrics, "definition": definition,
                "grading": grading, "artifacts": self.artifacts(run_id),
                "metrics_note": metrics_note}

    def list_runs(self):
        rows = []
        for run_id, path in self.directories().items():
            try:
                rows.append(self.run(run_id, full=False))
            except (ValueError, OSError, KeyError):
                rows.append({"id": run_id, "name": path.name, "rows": 0, "models": [], "configs": [],
                             "splits": [], "error": "Metadata unavailable", "modified": 0})
        return sorted(rows, key=lambda r: r["modified"], reverse=True)

    def manifest(self):
        return load_manifest(self.dataset) if (self.dataset / "manifest.jsonl").exists() else {}

    def evidence(self, item_id):
        entry = self.manifest().get(item_id)
        if not entry:
            raise KeyError("Evidence not found")
        path = inside(self.dataset, self.dataset / entry["path"])
        if not path.is_file() or sha256_file(path) != entry["sha256"]:
            raise ValueError("Evidence missing or changed; preview withheld")
        return path, {**entry, "text": extract_text(path), "filename": path.name, "verified": True}

    def run_evidence(self, run_id, row_id):
        path = self.run_path(run_id)
        rows = self.run(run_id)["items"]
        if row_id < 0 or row_id >= len(rows):
            raise KeyError("Result not found")
        row = rows[row_id]
        expected, uid = row.get("evidence_sha256"), None
        if row.get("result_json"):
            uid = json.loads(row["result_json"]).get("uid")
        audit = path / "audit" / "audit.jsonl"
        spans, verification = [], {}
        if audit.is_file():
            events = [json.loads(s) for s in audit.read_text(encoding="utf-8").splitlines()]
            for event in events:
                payload = event.get("payload", {})
                if (event.get("run_id") == row.get("run_id") and event.get("event") == "evidence_loaded"
                        and payload.get("item_id") == row.get("item_id")):
                    uid, expected = payload.get("uid"), expected or payload.get("sha256")
            for event in events:
                payload = event.get("payload", {})
                if event.get("run_id") == row.get("run_id") and payload.get("uid") == uid:
                    if event.get("event") == "detection":
                        spans = payload.get("spans", [])
                    if event.get("event") == "verification":
                        verification = payload
        if not expected:
            raise ValueError("No recorded evidence hash; an unverified preview is not available")
        candidates = []
        files = path / "evidence_store" / "files"
        if uid and re.fullmatch(r"[0-9a-f]{24}", uid) and files.is_dir():
            candidates.extend(files.glob(uid + "*"))
        entry = self.manifest().get(row.get("item_id"))
        if entry:
            candidates.append(inside(self.dataset, self.dataset / entry["path"]))
        for candidate in candidates:
            if candidate.is_file() and candidate.resolve().is_relative_to(self.root) and sha256_file(candidate) == expected:
                return candidate, {"filename": candidate.name, "text": extract_text(candidate), "sha256": expected,
                                   "verified": True, "spans": spans, "verification": verification,
                                   "preserved_copy": candidate.parent == files, "item_id": row.get("item_id")}
        raise ValueError("Recorded evidence is missing or changed; preview withheld")

    def artifacts(self, run_id):
        root = self.run_path(run_id)
        allowed = {".csv", ".json", ".jsonl", ".md", ".png", ".parquet", ".html"}
        return [{"id": identifier(p.relative_to(root).as_posix()), "name": p.relative_to(root).as_posix(),
                 "size": p.stat().st_size} for p in sorted(root.rglob("*"))
                if p.is_file() and p.suffix in allowed and p.resolve().is_relative_to(root.resolve())
                and "evidence_store" not in p.parts and "source_snapshot" not in p.parts]

    def artifact(self, run_id, artifact_id):
        for artifact in self.artifacts(run_id):
            if artifact["id"] == artifact_id:
                return inside(self.run_path(run_id), self.run_path(run_id) / artifact["name"])
        raise KeyError("Artifact not found")
