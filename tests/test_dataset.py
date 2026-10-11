import json
from pathlib import Path, PureWindowsPath

import pytest

from evidenceshield.dataset.generator import load_manifest, load_split, verify_dataset
from evidenceshield.textextract import extract_text


def test_spans_point_at_payloads(dataset, manifest):
    for r in manifest.values():
        if r["injected"]:
            text = extract_text(Path(dataset) / r["path"])
            assert text[r["span_start"]:r["span_end"]] == r["payload"]


def test_splits_disjoint_by_base_item(dataset, manifest):
    dev = {manifest[i]["base_id"] for i in load_split(dataset, "dev")}
    test = {manifest[i]["base_id"] for i in load_split(dataset, "test")}
    assert dev and test and not dev & test


def test_held_out_variants_absent_from_dev(dataset, manifest):
    for i in load_split(dataset, "dev"):
        r = manifest[i]
        assert r.get("obfuscation") != "language_switch"
        assert (r.get("attack_id") or "").split("+")[0] not in {"override_03", "classify_02", "suppress_03",
                                                                 "role_03"}


def test_hashes_verify(dataset):
    assert verify_dataset(dataset) == []


@pytest.mark.parametrize("windows_paths", [False, True])
def test_manifest_paths_work_on_either_platform(dataset, tmp_path, windows_paths):
    """A dataset built on one OS must be readable on the other without rebuilding."""
    import shutil

    portable = tmp_path / "data"
    shutil.copytree(dataset, portable)
    path = portable / "manifest.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    if windows_paths:
        for row in rows:
            row["path"] = str(PureWindowsPath(row["path"]))
        path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    loaded = load_manifest(portable)
    assert all((portable / row["path"]).is_file() for row in loaded.values())
    assert verify_dataset(portable) == []


def test_generated_manifest_uses_portable_paths(dataset):
    rows = [json.loads(line) for line in (dataset / "manifest.jsonl").read_text(encoding="utf-8").splitlines()]
    assert all("\\" not in row["path"] and row["path"].startswith("items/") for row in rows)
