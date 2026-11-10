"""Experiment definitions, artifact fingerprints and exclusive cross-platform run locks."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
from contextlib import contextmanager
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from evidenceshield.config import ModelConfig, PipelineConfig, implementation_fingerprint
from evidenceshield.ingest import sha256_file


class ExperimentError(ValueError):
    """A run cannot safely start or resume under the requested definition."""


def fingerprint(value: dict) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def source_fingerprint() -> str:
    return implementation_fingerprint()


def environment() -> dict:
    packages = {}
    for name in ("pydantic", "PyYAML", "numpy", "pandas", "scikit-learn", "joblib", "rapidfuzz",
                 "httpx", "transformers", "torch"):
        try:
            packages[name] = version(name)
        except PackageNotFoundError:
            packages[name] = None
    return {"python": platform.python_version(), "os": platform.system(), "packages": packages}


def validate_model_settings(model: ModelConfig) -> None:
    if model.provider not in ("mock", "ollama", "openai", "anthropic", "openrouter") or not model.id.strip():
        raise ExperimentError("Select a supported model provider and a non-empty model ID")
    key_name = {"openrouter": "OPENROUTER_API_KEY", "openai": "OPENAI_API_KEY",
                "anthropic": "ANTHROPIC_API_KEY"}.get(model.provider)
    if (key_name and (model.provider == "openrouter" or not model.base_url)
            and not os.environ.get(key_name, "").strip()):
        raise ExperimentError(f"Set {key_name} before starting this experiment; no inference was started.")


def detector_definition(cfg: PipelineConfig) -> dict:
    """Identity of the enabled detector, excluding thresholds and other pipeline stages."""
    d = cfg.detector
    info = {"use_rules": d.use_rules, "use_ml": d.use_ml}
    if d.use_llm:
        from evidenceshield.detect.llm import VERSION

        validate_model_settings(d.llm_model)
        info.update(use_llm=True, llm_model=d.llm_model.model_dump(mode="json"), llm_prompt=VERSION)
    if not d.use_ml:
        return info
    info["backend"] = d.ml_backend
    if d.ml_backend == "tfidf":
        path = Path(d.ml_model_path)
        if not path.is_file():
            raise ExperimentError(f"Required TF-IDF detector is missing: {path}. Train or restore it first.")
        info.update(path=str(path.resolve()), sha256=sha256_file(path))
    elif d.ml_backend == "hf":
        path = Path(d.hf_model)
        if path.is_dir():
            files = {p.relative_to(path).as_posix(): sha256_file(p) for p in sorted(path.rglob("*"))
                     if p.is_file() and not any(part.startswith(".") or part == "__pycache__"
                                               for part in p.relative_to(path).parts)}
            if not files:
                raise ExperimentError(f"Detector checkpoint directory is empty: {path}")
            info.update(path=str(path.resolve()), files=files)
        elif d.hf_model.startswith(("./", "../", ".\\", "..\\")) or path.is_absolute():
            raise ExperimentError(f"Required local HF checkpoint is missing: {d.hf_model}")
        else:
            if not d.hf_revision or not re.fullmatch(r"[0-9a-fA-F]{40}", d.hf_revision):
                raise ExperimentError("HF Hub experiments require detector.hf_revision set to a full commit hash, "
                                      "or a downloaded local checkpoint directory.")
            info.update(repository=d.hf_model, revision=d.hf_revision)
    else:
        raise ExperimentError(f"Unknown detector backend: {d.ml_backend}")
    return info


def dataset_definition(data_dir: Path, manifest: dict) -> dict:
    for iid, row in manifest.items():
        path = data_dir / row["path"]
        if not path.is_file() or sha256_file(path) != row["sha256"]:
            raise ExperimentError(f"Dataset hash mismatch or missing file: {iid}. Verify/rebuild the dataset first.")
    return {"path": str(data_dir.resolve()), "manifest_sha256": fingerprint(manifest)}


@contextmanager
def experiment_lock(run_dir: Path):
    """OS releases this lock after a crash; the small lock file intentionally remains."""
    run_dir.mkdir(parents=True, exist_ok=True)
    with open(run_dir / ".experiment.lock", "a+b") as lock:
        if os.name == "nt":
            import msvcrt

            lock.seek(0, 2)
            if lock.tell() == 0:
                lock.write(b"\0")
                lock.flush()
            lock.seek(0)
            def acquire():
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)

            def release():
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            def acquire():
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

            def release():
                fcntl.flock(lock, fcntl.LOCK_UN)
        try:
            acquire()
        except OSError as exc:
            raise ExperimentError(f"Another experiment is using {run_dir}; wait for it to finish.") from exc
        try:
            yield
        finally:
            release()


def read_definition(path: Path) -> dict:
    try:
        saved = json.loads(path.read_text(encoding="utf-8"))
        if saved["shared"]["version"] != 1 or not isinstance(saved["arms"], dict):
            raise ExperimentError(f"Unsupported experiment definition: {path}")
        if fingerprint(saved["shared"]) != saved["shared_fingerprint"]:
            raise ExperimentError(f"Experiment definition fingerprint is invalid: {path}")
        for arm in saved["arms"].values():
            if fingerprint(arm["definition"]) != arm["fingerprint"]:
                raise ExperimentError(f"Arm definition fingerprint is invalid: {path}")
        return saved
    except (KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ExperimentError(f"Invalid experiment definition: {path}. Restore it or use a new output directory.") from exc


def prepare_definition(run_dir: Path, shared: dict, arms: dict) -> dict:
    path = run_dir / "experiment.json"
    shared_hash = fingerprint(shared)
    results = run_dir / "results.jsonl"
    if path.exists():
        saved = read_definition(path)
        if saved["shared_fingerprint"] != shared_hash or saved["shared"] != shared:
            raise ExperimentError("Experiment settings, code, environment, dataset or selected items changed. "
                                  "Use a new --out directory; existing results were preserved.")
        known = saved["arms"]
        for label, arm in arms.items():
            if label in known and known[label] != arm:
                raise ExperimentError(f"Config/model/detector definition changed for {label}. "
                                      "Use a new --out directory; existing results were preserved.")
    else:
        if results.exists() and results.stat().st_size:
            raise ExperimentError("Legacy results have no experiment definition and cannot be safely resumed. "
                                  "They can still be reported; use a new --out directory for new runs.")
        saved = {"shared_fingerprint": shared_hash, "shared": shared, "arms": {}}
    templates, models = {}, {}
    for arm in [*saved["arms"].values(), *arms.values()]:
        detail = arm["definition"]
        config = detail["config"]
        model = config["model"]
        model_label = f"{model['provider']}:{model['id']}"
        if model_label in models and models[model_label] != model:
            raise ExperimentError(f"Model settings differ across configs for {model_label}. "
                                  "Use consistent model parameters or a separate --out directory.")
        models[model_label] = model
        template = {"config": {k: v for k, v in config.items() if k != "model"},
                    "detector": detail["detector"]}
        if config["name"] in templates and templates[config["name"]] != template:
            raise ExperimentError(f"Config {config['name']} differs across models. Keep non-model settings and "
                                  "detector artifacts identical, or use a new --out directory/config name.")
        templates[config["name"]] = template
    saved["arms"].update(arms)
    temp = path.with_suffix(".json.tmp")
    temp.write_text(json.dumps(saved, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temp.replace(path)
    return saved


def read_rows(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    with open(path, encoding="utf-8") as stream:
        for n, line in enumerate(stream, 1):
            try:
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ExperimentError(f"Result at {path}:{n} is not an object")
                rows.append(row)
            except json.JSONDecodeError as exc:
                raise ExperimentError(f"Malformed/incomplete result at {path}:{n}. Restore the file or use "
                                      "a new output directory; no rows were discarded.") from exc
    return rows


def validate_rows(rows: list[dict], definition: dict | None = None) -> None:
    definitions = {}
    shared = set()
    seen = set()
    for row in rows:
        if not all(key in row for key in ("config", "model", "repeat", "item_id")):
            raise ExperimentError("Result row is missing config/model/repeat/item identifiers")
        label = (row["config"], row["model"])
        identity = (row.get("experiment_fingerprint"), row.get("arm_fingerprint"))
        if bool(identity[0]) != bool(identity[1]):
            raise ExperimentError(f"Incomplete provenance for {label}")
        shared.add(identity[0])
        definitions.setdefault(label, set()).add(identity)
        key = (*label, row["repeat"], row["item_id"])
        if key in seen:
            raise ExperimentError(f"Duplicate result for {key}; refusing to count it twice.")
        seen.add(key)
        if definition is not None:
            arm = definition["arms"].get(json.dumps(label))
            if (not arm or identity != (definition["shared_fingerprint"], arm["fingerprint"])):
                raise ExperimentError(f"Result provenance does not match the saved definition for {label}.")
            expected = dict(definition["shared"]["items"])
            if (row["item_id"] not in expected or not 1 <= row["repeat"] <= definition["shared"]["repeats"]
                    or row["in_split"] != expected[row["item_id"]]):
                raise ExperimentError(f"Unexpected item/repeat/split membership in result {key}")
    if len(shared) > 1 or any(len(values) > 1 for values in definitions.values()):
        raise ExperimentError("Results combine incompatible experiment definitions; report them separately.")
