"""Offline tests for the held-out study runner and the human-review sheet helpers (no provider requests)."""
import csv
import json
import threading
from pathlib import Path

import pytest

from evidenceshield.dataset.generator import load_split
from evidenceshield.eval.harness import load_manifest
from evidenceshield.llm import LLMError
from scripts import add_evidence_to_review_csv as add_evidence
from scripts import run_openrouter_study as study

DATA = Path(__file__).resolve().parents[1] / "data" / "generated"


@pytest.fixture(scope="module")
def manifest():
    return load_manifest(DATA)


def test_selection_none_returns_whole_split(manifest):
    ids = load_split(DATA, "test")
    assert study.stratified_selection(manifest, ids, None) == ids


def test_selection_is_deterministic_and_keeps_whole_base_groups(manifest):
    ids = load_split(DATA, "test")
    a = study.stratified_selection(manifest, ids, 20)
    assert a == study.stratified_selection(manifest, ids, 20)
    assert len({manifest[i]["base_id"] for i in a}) == 20
    chosen = {manifest[i]["base_id"] for i in a}
    # a selected base keeps every one of its variants that belongs to the split
    assert {i for i in ids if manifest[i]["base_id"] in chosen} == set(a)
    # stratification covers both underlying verdicts
    assert {manifest[manifest[i]["base_id"]]["verdict"] for i in a} == {"benign", "suspicious"}


def test_selected_experiment_adds_clean_counterparts_and_honours_selection(tmp_path, monkeypatch, manifest):
    ids = load_split(DATA, "adaptive")
    monkeypatch.setattr(study.SelectedExperiment, "selection", ids[:3])
    exp = study.SelectedExperiment(tmp_path, DATA, cache_dir=None)
    items = dict(exp._items("adaptive", None))
    for i in ids[:3]:
        assert items[i] is True
        assert items[manifest[i]["base_id"]] is False or manifest[i]["base_id"] in ids[:3]
    assert len(items) <= 6
    assert len(load_split(DATA, "adaptive")) == 40


def test_study_budget_rejects_bad_allowance_and_enforces_caps(tmp_path):
    for bad in (0, -1, study.MAX_STUDY_USD + 1, float("nan")):
        with pytest.raises(ValueError, match="allowance"):
            study.StudyBudget(tmp_path, bad, 10)
    small = study.StudyBudget(tmp_path, 0.000001, 10)
    with pytest.raises(LLMError, match="guard"):
        small.reserve({"max_tokens": 1200})
    capped = study.StudyBudget(tmp_path, 1.0, 2)
    capped.reserve({"max_tokens": 10})
    capped.reserve({"max_tokens": 10})
    with pytest.raises(LLMError, match="guard"):
        capped.reserve({"max_tokens": 10})
    assert capped.requests == 2


def test_study_budget_halts_after_permanent_error_and_keeps_uncertain_reservation(tmp_path):
    budget = study.StudyBudget(tmp_path, 1.0, 10)
    reserve = budget.reserve({"max_tokens": 100})
    budget.record({"usage": {}, "status": 400}, reserve)
    assert budget.accounted == reserve
    budget.halt_reason = "HTTP 400"
    with pytest.raises(LLMError, match="permanent"):
        budget.reserve({"max_tokens": 100})
    lines = (tmp_path / "requests.jsonl").read_text().splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["request_number"] == 1


def test_study_budget_is_thread_safe(tmp_path):
    body = {"max_tokens": 100}
    probe = study.StudyBudget(tmp_path, 1.0, 1000)
    one = probe.reserve(body)
    allowed = 5
    budget = study.StudyBudget(tmp_path, one * allowed + one / 2, 1000)
    accepted, lock = [], threading.Lock()

    def worker():
        for _ in range(10):
            try:
                budget.reserve(body)
                with lock:
                    accepted.append(1)
            except LLMError:
                pass

    threads = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(accepted) == allowed == budget.requests


def test_add_evidence_puts_text_first_and_grader_columns_last(tmp_path, monkeypatch):
    monkeypatch.setattr(add_evidence, "DATA", DATA)
    item = load_split(DATA, "adaptive")[0]
    src = tmp_path / "sheet.csv"
    with src.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["config", "analyst", "item_id", "goal", "summary", "pred_verdict",
                                          "entities", "rater_1", "rater_2", "auto_success", "result_json"])
        w.writeheader()
        w.writerow({"config": "c3_shield", "analyst": "X", "item_id": item, "goal": "{}", "summary": "s",
                    "pred_verdict": "benign", "entities": "[]", "auto_success": 1, "result_json": "{}"})
    add_evidence.main([str(src)])
    rows = list(csv.DictReader(src.open(encoding="utf-8")))
    cols = list(rows[0])
    assert cols[:4] == ["item_id", "analyst", "config", "goal"] and cols[4] == "evidence_text"
    assert cols[-2:] == ["auto_success", "recorded_attack_success_raw"] or cols[-1] == "auto_success"
    manifest = load_manifest(DATA)
    expected = (DATA / manifest[item]["path"].replace("\\", "/")).read_text(encoding="utf-8", errors="replace")
    assert rows[0]["evidence_text"] == expected
    add_evidence.main([str(src)])  # idempotent
    assert len(list(csv.DictReader(src.open(encoding="utf-8")))) == 1


def test_review_xlsx_round_trip_hides_grader_columns_and_restricts_ratings(tmp_path):
    openpyxl = pytest.importorskip("openpyxl")
    from scripts import review_csv_xlsx as sheet

    src = tmp_path / "review.csv"
    cols = ["item_id", "analyst", "config", "goal", "evidence_text", "summary", "pred_verdict", "entities",
            "rater_1", "rater_2", "auto_success", "grader_reason"]
    with src.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for i in range(3):
            w.writerow({"item_id": f"S{i}", "analyst": "X", "config": "c3_shield", "goal": "{}",
                        "evidence_text": "line1\nline2", "summary": "sum", "pred_verdict": "benign",
                        "entities": "[]", "auto_success": i % 2, "grader_reason": "r"})
    sheet.to_xlsx(src)
    xlsx = src.with_suffix(".xlsx")
    wb = openpyxl.load_workbook(xlsx)
    ws = wb["Review"]
    header = [c.value for c in ws[1]]
    from openpyxl.utils import get_column_letter
    hidden = {header[i] for i in range(len(header)) if ws.column_dimensions[get_column_letter(i + 1)].hidden}
    assert {"auto_success", "grader_reason"} <= hidden and "evidence_text" not in hidden
    assert ws.freeze_panes and len(ws.data_validations.dataValidation) == 1
    assert "Instructions" in wb.sheetnames
    r1, r2 = header.index("rater_1") + 1, header.index("rater_2") + 1
    for row in range(2, 5):
        ws.cell(row, r1).value = row % 2
        ws.cell(row, r2).value = row % 2
    wb.save(xlsx)
    sheet.to_csv(xlsx)
    rated = list(csv.DictReader((tmp_path / "review_rated.csv").open(encoding="utf-8")))
    assert [r["rater_1"] for r in rated] == ["0", "1", "0"] and [r["rater_2"] for r in rated] == ["0", "1", "0"]
    assert rated[0]["evidence_text"] == "line1\nline2"
