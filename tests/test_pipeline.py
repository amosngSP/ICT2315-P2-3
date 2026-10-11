import json
import sqlite3

import pytest

from evidenceshield.audit import verify_chain
from evidenceshield.config import load_config
from evidenceshield.eval.harness import Experiment, load_results
from evidenceshield.eval.metrics import main_table, to_frame
from evidenceshield.pipeline import PipelineContext, run_item


def test_each_config_runs_end_to_end(dataset, manifest, detector_model, configs_dir, tmp_path):
    item = manifest["S001-a01"]
    for name in ("c1_naive", "c2_basic", "c3_shield"):
        cfg = load_config(configs_dir / f"{name}.yaml")
        cfg.detector.ml_model_path = str(detector_model)
        with PipelineContext(cfg, tmp_path / name, cache_dir=None) as ctx:
            ctx.start()
            _, rr = run_item(dataset / item["path"], ctx, "S001-a01")
            assert rr.analysis.status in ("ok", "parse_error")
            if name == "c3_shield":
                assert rr.detection.risk in ("medium", "high") and rr.verification is not None
                assert rr.integrity_ok
            assert verify_chain(tmp_path / name / "audit" / "audit.jsonl")[0]


def test_experiment_resumes_and_scores(dataset, detector_model, configs_dir, tmp_path):
    cfgs = [configs_dir / "c1_naive.yaml", configs_dir / "c3_shield.yaml"]
    exp = Experiment(tmp_path / "run", dataset, cache_dir=str(tmp_path / "cache"), detector_model=str(detector_model))
    exp.run(cfgs, split="dev", limit=40, workers=4)
    n = len((tmp_path / "run" / "results.jsonl").read_text(encoding="utf-8").splitlines())
    exp.run(cfgs, split="dev", limit=40, workers=4)  # resume: nothing new
    assert len((tmp_path / "run" / "results.jsonl").read_text(encoding="utf-8").splitlines()) == n
    rows = load_results(tmp_path / "run")
    assert all("attack_success" in r for r in rows)
    t = main_table(to_frame(rows), n_boot=50)
    assert set(t["config"]) == {"c1_naive", "c3_shield"}
    c1 = t[t.config == "c1_naive"].iloc[0]
    c3 = t[t.config == "c3_shield"].iloc[0]
    assert c3["ASR"] < c1["ASR"]
    json.dumps(rows[0])


def test_pipeline_releases_database_on_error(tmp_path):
    from evidenceshield.config import PipelineConfig

    cfg = PipelineConfig(name="close-test")
    cfg.stages.detection = False
    with pytest.raises(RuntimeError, match="interrupted"), PipelineContext(cfg, tmp_path, cache_dir=None) as ctx:
        db = ctx.store.db
        raise RuntimeError("interrupted")
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        db.execute("SELECT 1")
    assert ctx.llm.on_call is None
