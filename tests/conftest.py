import shutil
from pathlib import Path

import pytest

from evidenceshield.dataset.generator import DatasetBuilder, load_manifest
from evidenceshield.detect.ml import TfidfDetector, build_training_set

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def dataset(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    DatasetBuilder(d).build()
    return d


@pytest.fixture(scope="session")
def manifest(dataset):
    return load_manifest(dataset)


@pytest.fixture(scope="session")
def detector_model(dataset, tmp_path_factory):
    X, y = build_training_set(dataset, "dev")
    det = TfidfDetector()
    det.train_fast(X, y)
    p = tmp_path_factory.mktemp("models") / "tfidf.joblib"
    det.save(p)
    return p


@pytest.fixture
def configs_dir():
    return ROOT / "configs"


@pytest.fixture
def workdir(tmp_path):
    yield tmp_path
    shutil.rmtree(tmp_path, ignore_errors=True)
