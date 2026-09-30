from pathlib import Path

from evidenceshield.dataset.generator import load_split, verify_dataset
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
