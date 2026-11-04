"""Write calibration only to the selected detector or explicitly compatible arms."""
from __future__ import annotations

from pathlib import Path

import yaml

from evidenceshield.config import load_config
from evidenceshield.eval.provenance import ExperimentError, detector_definition


def write_thresholds(config: str | Path, thresholds: dict, compatible: bool = False) -> list[Path]:
    config = Path(config)
    selected = load_config(config)
    if not selected.stages.detection:
        raise ExperimentError("Cannot calibrate a config with detection disabled")
    identity = detector_definition(selected)
    targets = [config]
    if compatible:
        for candidate in sorted(config.parent.glob("*.yaml")):
            if candidate.resolve() == config.resolve():
                continue
            cfg = load_config(candidate)
            if not cfg.stages.detection:
                continue
            try:
                if detector_definition(cfg) == identity:
                    targets.append(candidate)
            except ExperimentError:
                # Unavailable/different model artifacts are not a compatible calibration target.
                continue
    for target in targets:
        data = yaml.safe_load(target.read_text(encoding="utf-8"))
        data["thresholds"] = {"medium": thresholds["medium"], "high": thresholds["high"]}
        temp = target.with_suffix(target.suffix + ".tmp")
        temp.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        temp.replace(target)
    return targets
