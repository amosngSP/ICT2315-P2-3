import shutil

import pytest
import yaml
from typer.testing import CliRunner

from evidenceshield.cli import app
from evidenceshield.eval.tuning import write_thresholds


@pytest.fixture
def calibration_configs(tmp_path, configs_dir):
    for name in ("c1_naive", "c3_shield", "ablate_no_verification", "ablate_no_detection",
                 "detector_xlmr", "detector_xlmr_ver2"):
        shutil.copyfile(configs_dir / f"{name}.yaml", tmp_path / f"{name}.yaml")
    return tmp_path


@pytest.mark.parametrize("compatible", [False, True])
def test_calibration_does_not_overwrite_other_detector_models(calibration_configs, compatible):
    root = calibration_configs
    before = {p.name: p.read_bytes() for p in root.glob("*.yaml")}
    targets = write_thresholds(root / "c3_shield.yaml", {"medium": 0.25, "high": 0.75}, compatible=compatible)
    expected = {"c3_shield.yaml", "ablate_no_verification.yaml"} if compatible else {"c3_shield.yaml"}
    assert {p.name for p in targets} == expected
    for p in root.glob("*.yaml"):
        if p.name in expected:
            assert yaml.safe_load(p.read_text())["thresholds"] == {"medium": 0.25, "high": 0.75}
        else:
            assert p.read_bytes() == before[p.name]


def test_same_backend_different_artifact_is_not_compatible(calibration_configs, tmp_path):
    root = calibration_configs
    other = root / "other.yaml"
    config = yaml.safe_load((root / "c3_shield.yaml").read_text())
    config["name"] = "different-weights"
    weights = tmp_path / "different.joblib"
    weights.write_bytes(b"different detector")
    config["detector"]["ml_model_path"] = str(weights)
    other.write_text(yaml.safe_dump(config))
    before = other.read_bytes()
    write_thresholds(root / "c3_shield.yaml", {"medium": 0.25, "high": 0.75}, compatible=True)
    assert other.read_bytes() == before


@pytest.mark.parametrize("options", [["--split", "test"], ["--split", "adaptive"], ["--write-compatible"]])
def test_tuning_rejects_held_out_splits_and_accidental_propagation(options):
    import re

    result = CliRunner().invoke(app, ["detector", "tune", *options], env={"NO_COLOR": "1", "COLUMNS": "200"})
    assert result.exit_code != 0
    out = re.sub(r"\[[0-9;]*m", "", result.output)
    out = re.sub(r"[│╭╮╰╯─]", " ", out)
    out = " ".join(out.split())
    assert "tune on dev only" in out or "requires --write" in out
