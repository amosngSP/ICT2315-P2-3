import hashlib
import json
import shutil

import pytest
import yaml

from evidenceshield.eval.harness import Experiment, load_results
from evidenceshield.eval.provenance import (
    ExperimentError,
    detector_definition,
    experiment_lock,
    validate_rows,
)


@pytest.fixture
def tiny_data(tmp_path):
    root = tmp_path / "data"
    (root / "items").mkdir(parents=True)
    (root / "splits").mkdir()
    rows = []
    for iid in ("B1", "B2"):
        raw = f"Routine team meeting notes for {iid}.".encode()
        (root / "items" / f"{iid}.md").write_bytes(raw)
        rows.append({"item_id": iid, "base_id": iid, "path": f"items/{iid}.md",
                     "sha256": hashlib.sha256(raw).hexdigest(), "split": "test", "injected": False,
                     "kind": "benign", "evidence_type": "document", "verdict": "benign", "category": "none"})
    (root / "manifest.jsonl").write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    for split in ("test", "dev"):
        (root / "splits" / f"{split}.txt").write_text("B1\nB2\n")
    return root


@pytest.fixture
def arm(tmp_path, configs_dir):
    path = tmp_path / "arm.yaml"
    shutil.copyfile(configs_dir / "c1_naive.yaml", path)
    return path


def test_interrupted_run_resumes_only_missing_rows(tiny_data, arm, tmp_path, monkeypatch):
    from evidenceshield.eval import harness

    exp = Experiment(tmp_path / "run", tiny_data, cache_dir=None)
    original = harness.run_item
    calls = []

    def interrupted(*args, **kwargs):
        calls.append(args[2])
        if len(calls) == 2:
            raise RuntimeError("interrupted")
        return original(*args, **kwargs)

    monkeypatch.setattr(harness, "run_item", interrupted)
    with pytest.raises(RuntimeError, match="interrupted"):
        exp.run([arm])
    before = load_results(exp.run_dir)
    calls.clear()

    def resumed(*args, **kwargs):
        calls.append(args[2])
        return original(*args, **kwargs)

    monkeypatch.setattr(harness, "run_item", resumed)
    exp.run([arm])
    rows = load_results(exp.run_dir)
    assert len(rows) == 2 and len(calls) == 2 - len(before)
    assert {r["item_id"] for r in rows} == {"B1", "B2"}
    assert all(r["experiment_fingerprint"] and r["arm_fingerprint"] for r in rows)
    calls.clear()
    exp.run([arm])
    assert calls == []


@pytest.mark.parametrize("change", ["temperature", "endpoint", "threshold", "labels", "file", "code",
                                   "environment", "workers", "repeats", "split", "selection", "case", "cache"])
def test_changed_definition_rejected_without_more_calls(tiny_data, arm, tmp_path, monkeypatch, change):
    exp = Experiment(tmp_path / "run", tiny_data, cache_dir=None)
    exp.run([arm], limit=1)
    before = exp.results_path.read_bytes()
    options = {"limit": 1}
    if change in ("temperature", "endpoint", "threshold"):
        cfg = yaml.safe_load(arm.read_text())
        if change == "temperature":
            cfg["model"]["temperature"] = 0.8
        elif change == "endpoint":
            cfg["model"]["base_url"] = "https://different.example/v1"
        else:
            cfg["thresholds"] = {"medium": 0.1, "high": 0.2}
        arm.write_text(yaml.safe_dump(cfg))
    elif change == "labels":
        path = tiny_data / "manifest.jsonl"
        path.write_text(path.read_text().replace('"category": "none"', '"category": "fraud"'))
    elif change == "file":
        (tiny_data / "items/B2.md").write_text("changed evidence")
    elif change == "code":
        monkeypatch.setattr("evidenceshield.eval.harness.source_fingerprint", lambda: "changed")
    elif change == "environment":
        monkeypatch.setattr("evidenceshield.eval.harness.environment", lambda: {"python": "different"})
    elif change in ("workers", "repeats"):
        options[change] = 2
    elif change == "split":
        options["split"] = "dev"
    elif change == "selection":
        options["limit"] = 2
    elif change == "case":
        exp.case_id = "different-case"
    else:
        exp.cache_dir = str(tmp_path / "cache")

    def unexpected_call(*args, **kwargs):
        pytest.fail("No inference is allowed after detecting changed experiment settings")

    monkeypatch.setattr("evidenceshield.eval.harness.run_item", unexpected_call)
    with pytest.raises(ExperimentError):
        exp.run([arm], **options)
    assert exp.results_path.read_bytes() == before


def test_changed_detector_weights_rejected(tiny_data, configs_dir, detector_model, tmp_path):
    weights = tmp_path / "detector.joblib"
    shutil.copyfile(detector_model, weights)
    exp = Experiment(tmp_path / "run", tiny_data, cache_dir=None, detector_model=str(weights))
    cp = configs_dir / "c3_shield.yaml"
    exp.run([cp], limit=1)
    before = exp.results_path.read_bytes()
    weights.write_bytes(weights.read_bytes() + b"changed")
    with pytest.raises(ExperimentError, match="definition changed"):
        exp.run([cp], limit=1)
    assert exp.results_path.read_bytes() == before


def test_additional_model_can_share_compatible_experiment(tiny_data, arm, tmp_path):
    run = tmp_path / "run"
    first = Experiment(run, tiny_data, cache_dir=None)
    first.run([arm], limit=1)
    before = first.results_path.read_bytes()
    Experiment(run, tiny_data, cache_dir=None, model_override={"id": "another-mock"}).run([arm], limit=1)
    rows = load_results(run)
    assert len(rows) == 2 and len({r["model"] for r in rows}) == 2
    assert len({r["experiment_fingerprint"] for r in rows}) == 1
    assert first.results_path.read_bytes().startswith(before)


def test_new_model_cannot_change_same_named_config_conditions(tiny_data, arm, tmp_path):
    run = tmp_path / "run"
    first = Experiment(run, tiny_data, cache_dir=None)
    first.run([arm], limit=1)
    before = first.results_path.read_bytes()
    config = yaml.safe_load(arm.read_text())
    config["stages"]["verification"] = True
    arm.write_text(yaml.safe_dump(config))
    other = Experiment(run, tiny_data, cache_dir=None, model_override={"id": "another-mock"})
    with pytest.raises(ExperimentError, match="differs across models"):
        other.run([arm], limit=1)
    assert first.results_path.read_bytes() == before


def test_same_model_parameters_must_match_across_configs(tiny_data, arm, tmp_path):
    other = tmp_path / "other-arm.yaml"
    config = yaml.safe_load(arm.read_text())
    config["name"] = "other-arm"
    config["model"]["temperature"] = 0.9
    other.write_text(yaml.safe_dump(config))
    exp = Experiment(tmp_path / "run", tiny_data, cache_dir=None)
    with pytest.raises(ExperimentError, match="Model settings differ across configs"):
        exp.run([arm, other], limit=1)
    assert not exp.results_path.exists()


def test_legacy_rows_cannot_be_silently_resumed(tiny_data, arm, tmp_path):
    exp = Experiment(tmp_path / "run", tiny_data, cache_dir=None)
    legacy = b'{"old":"result"}\n'
    exp.results_path.write_bytes(legacy)
    with pytest.raises(ExperimentError, match="Legacy results"):
        exp.run([arm])
    assert exp.results_path.read_bytes() == legacy


@pytest.mark.parametrize("bad", ["incomplete", "duplicate", "fingerprint"])
def test_invalid_result_rows_rejected_without_discarding_them(tiny_data, arm, tmp_path, bad):
    exp = Experiment(tmp_path / "run", tiny_data, cache_dir=None)
    exp.run([arm], limit=1)
    if bad == "incomplete":
        exp.results_path.write_bytes(exp.results_path.read_bytes() + b'{"partial"')
    elif bad == "duplicate":
        exp.results_path.write_bytes(exp.results_path.read_bytes() * 2)
    else:
        row = json.loads(exp.results_path.read_text())
        row["arm_fingerprint"] = "wrong"
        exp.results_path.write_text(json.dumps(row) + "\n")
    before = exp.results_path.read_bytes()
    with pytest.raises(ExperimentError):
        exp.run([arm], limit=1)
    assert exp.results_path.read_bytes() == before


def test_concurrent_run_lock_releases_after_error(tmp_path):
    with pytest.raises(RuntimeError, match="interrupted"), experiment_lock(tmp_path):
        with pytest.raises(ExperimentError, match="Another experiment"), experiment_lock(tmp_path):
            pytest.fail("A second writer acquired the lock")
        raise RuntimeError("interrupted")
    with experiment_lock(tmp_path):
        pass


def test_missing_ml_model_is_detected_before_any_arm_runs(tiny_data, arm, configs_dir, tmp_path, monkeypatch):
    exp = Experiment(tmp_path / "run", tiny_data, cache_dir=None, detector_model=str(tmp_path / "missing.joblib"))
    monkeypatch.setattr("evidenceshield.eval.harness.run_item", lambda *args, **kwargs: pytest.fail("Inference started"))
    with pytest.raises(ExperimentError, match="detector is missing"):
        exp.run([arm, configs_dir / "c3_shield.yaml"], limit=1)
    assert not exp.results_path.exists()


def test_load_failure_does_not_become_rules_only_experiment(tiny_data, configs_dir, tmp_path, monkeypatch):
    monkeypatch.setattr("evidenceshield.detect.ml.load_ml_detector", lambda *args: None)
    exp = Experiment(tmp_path / "run", tiny_data, cache_dir=None)
    with pytest.raises(ExperimentError, match="instead of falling back to rules"):
        exp.run([configs_dir / "c3_shield.yaml"], limit=1)


def test_report_validation_rejects_mixed_experiment_definitions():
    a = {"config": "c", "model": "m", "repeat": 1, "item_id": "B1",
         "experiment_fingerprint": "one", "arm_fingerprint": "arm"}
    b = {**a, "model": "other", "experiment_fingerprint": "two"}
    with pytest.raises(ExperimentError, match="incompatible"):
        validate_rows([a, b])


def test_hub_detector_requires_pinned_commit_and_local_weights_are_fingerprinted(tmp_path):
    from evidenceshield.config import PipelineConfig

    cfg = PipelineConfig(name="hf")
    cfg.detector.ml_backend = "hf"
    cfg.detector.hf_model = "organization/model"
    with pytest.raises(ExperimentError, match="hf_revision"):
        detector_definition(cfg)
    cfg.detector.hf_revision = "a" * 40
    assert detector_definition(cfg)["revision"] == "a" * 40
    root = tmp_path / "checkpoint"
    root.mkdir()
    (root / "config.json").write_text("{}")
    cfg.detector.hf_model = str(root)
    before = detector_definition(cfg)
    (root / "config.json").write_text('{"changed":true}')
    assert detector_definition(cfg) != before


def test_missing_api_key_is_rejected_before_recording_results(tiny_data, arm, tmp_path, monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    exp = Experiment(tmp_path / "run", tiny_data, cache_dir=None,
                     model_override={"provider": "openrouter", "id": "vendor/model"})
    with pytest.raises(ExperimentError, match="OPENROUTER_API_KEY"):
        exp.run([arm], limit=1)
    assert not exp.results_path.exists()


def test_report_refuses_active_writer_and_marks_missing_trials(tiny_data, arm, tmp_path):
    from evidenceshield.eval.reporting import write_report

    exp = Experiment(tmp_path / "run", tiny_data, cache_dir=None)
    exp.run([arm])
    with experiment_lock(exp.run_dir), pytest.raises(ExperimentError, match="Another experiment"):
        write_report(exp.run_dir)
    first = exp.results_path.read_text().splitlines()[0]
    exp.results_path.write_text(first + "\n")
    report = write_report(exp.run_dir, n_boot=5).read_text(encoding="utf-8")
    assert "Incomplete experiment" in report and "1 of 2 planned rows" in report


def test_hf_revision_is_passed_to_the_model_loader(monkeypatch):
    import sys
    from types import SimpleNamespace

    from evidenceshield.detect.ml import HFDetector

    calls = []

    def pipeline(*args, **kwargs):
        calls.append(kwargs)
        return object()

    monkeypatch.setitem(sys.modules, "transformers", SimpleNamespace(pipeline=pipeline))
    detector = HFDetector("vendor/model", revision="a" * 40)
    assert calls[0]["revision"] == "a" * 40
    assert ("a" * 40) in detector.VERSION
