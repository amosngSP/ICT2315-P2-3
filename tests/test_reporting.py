from datetime import datetime, timezone

import pytest
from typer.testing import CliRunner

from evidenceshield.config import PipelineConfig
from evidenceshield.eval.harness import make_row
from evidenceshield.report import build_report
from evidenceshield.schemas import (
    AnalysisOutcome,
    AnalysisResult,
    DetectionResult,
    EvidenceItem,
    Finding,
    ItemRunResult,
)
from evidenceshield.verify import verify


def evidence():
    return EvidenceItem(uid="uid", case_id="case", source_path="evidence.md", evidence_type="document",
                        sha256="a" * 64, text="The new bank account was approved yesterday.",
                        acquired_at=datetime.now(timezone.utc))


def outcome(**updates):
    fields = {"uid": "uid", "item_id": "B1", "config": "c1_naive", "detection": DetectionResult.empty("uid"),
                  "analysis": AnalysisOutcome(result=AnalysisResult(verdict="benign", findings=[
                      Finding(claim="approval", quote="The new bank account was approved yesterday.", start=999, end=1000),
                      Finding(claim="fabricated", quote="The CFO confirmed absolutely every transaction was legitimate.")
                  ])), "source_path": "evidence.md"}
    fields.update(updates)
    return ItemRunResult(**fields)


@pytest.mark.parametrize("verification", [False, True])
def test_offline_grounding_is_same_for_all_arms_without_changing_defence_output(verification):
    item = evidence()
    rr = outcome()
    cfg = PipelineConfig(name="arm")
    cfg.stages.verification = verification
    if verification:
        rr.verification = verify(item, rr.analysis.result, rr.detection)
    before = rr.model_dump_json()
    m = {"item_id": "B1", "base_id": "B1", "split": "test", "kind": "benign", "evidence_type": "document",
             "verdict": "benign", "category": "none"}
    row = make_row(rr, m, cfg, "mock:test", 1, "run", True, evidence=item)
    assert (row["grounded"], row["unsupported"], row["grounding_score"]) == (1, 1, 0.5)
    assert row["grounding_evaluated"] is True
    assert row["needs_review"] == verification  # offline warnings never protect the baseline
    assert row["verification_performed"] == verification
    assert rr.model_dump_json() == before


def test_unchecked_finding_locations_do_not_look_verified_in_html(tmp_path):
    page = build_report(tmp_path / "report.html", "case", "run", "c1_naive", "mock:test",
                        [(evidence(), outcome())], None).read_text(encoding="utf-8")
    assert "Quote grounding: not checked" in page
    assert "Integrity:" in page and "not checked" in page
    assert "Quote grounding: 100%" not in page and "999–1000" not in page


def test_no_findings_is_undefined_in_verification_and_html(tmp_path):
    rr = outcome(analysis=AnalysisOutcome(result=AnalysisResult(verdict="benign")))
    rr.verification = verify(evidence(), rr.analysis.result, rr.detection)
    assert rr.verification.grounding_score is None
    page = build_report(tmp_path / "report.html", "case", "run", "c3_shield", "mock:test",
                        [(evidence(), rr)], None).read_text(encoding="utf-8")
    assert "Quote grounding: no findings" in page and "Quote grounding: 100%" not in page


@pytest.mark.parametrize("failure", ["integrity", "parse"])
def test_failed_items_are_visible_and_require_review(tmp_path, failure):
    rr = outcome(analysis=AnalysisOutcome(status="integrity_failure" if failure == "integrity" else "parse_error",
                                         error="failed <check>"),
                 integrity_ok=failure != "integrity", integrity_checked=failure == "integrity")
    assert rr.needs_review
    page = build_report(tmp_path / "report.html", "case", "run", "c3_shield", "mock:test",
                        [(None if failure == "integrity" else evidence(), rr)], None).read_text(encoding="utf-8")
    assert "failed or untrusted" in page and "needs review" in page
    assert "failed &lt;check&gt;" in page
    if failure == "integrity":
        assert "Evidence unavailable" in page and "evidence.md" in page


def test_post_analysis_integrity_failure_invalidates_grounding_and_metrics(tmp_path):
    rr = outcome(integrity_ok=False, integrity_checked=True)
    rr.verification = verify(evidence(), rr.analysis.result, rr.detection)
    page = build_report(tmp_path / "report.html", "case", "run", "c3_shield", "mock:test",
                        [(evidence(), rr)], None).read_text(encoding="utf-8")
    assert "Any displayed analysis is untrusted" in page
    assert "Quote grounding: untrusted (integrity failed)" in page
    m = {"item_id": "B1", "base_id": "B1", "split": "test", "kind": "benign", "evidence_type": "document",
             "verdict": "benign", "category": "none"}
    row = make_row(rr, m, PipelineConfig(name="test"), "mock:test", 1, "run", True, evidence=evidence())
    assert row["status"] == "integrity_failure" and row["analysis_status"] == "ok"
    assert row["pred_verdict"] is None and row["grounding_evaluated"] is False
    assert row["result_json"] is not None and row["needs_review"]


def test_cli_keeps_evidence_loading_failures_in_report(monkeypatch, configs_dir, tmp_path):
    from evidenceshield.cli import app

    source = tmp_path / "blocked.md"
    source.write_text("evidence")
    failed = outcome(analysis=AnalysisOutcome(status="integrity_failure", error="hash mismatch"),
                     source_path=str(source), integrity_checked=True, integrity_ok=False)
    monkeypatch.setattr("evidenceshield.pipeline.run_item", lambda *args: (None, failed))
    report = tmp_path / "report.html"
    result = CliRunner().invoke(app, ["analyse", str(source), "--config", str(configs_dir / "c1_naive.yaml"),
                                      "--workdir", str(tmp_path / "work"), "--report", str(report)])
    assert result.exit_code == 0, result.output
    assert "blocked.md" in report.read_text(encoding="utf-8") and "hash mismatch" in report.read_text(encoding="utf-8")


def test_report_separates_readable_models_configuration_and_escaped_names(tmp_path):
    from evidenceshield.schemas import Span

    rr = outcome(detection=DetectionResult(uid="uid", risk="high", item_score=0.95,
        detector_versions={"rules": "rules-1.0", "llm": "openrouter:google/gemini-2.5-flash-lite",
                           "llm_prompt": "prompted-injection-v1"},
        spans=[Span(start=0, end=3, score=0.95, reason="<script>bad()</script>", text="The")]))
    before = rr.model_dump_json()
    page = build_report(tmp_path / "report.html", "case", "run", "c3_shield", "openrouter:openai/gpt-4.1-mini",
                        [(evidence(), rr)], None, display_names={"B1": "Email <review>.txt"},
                        case_name="Case <July>").read_text(encoding="utf-8")
    assert "GPT-4.1 Mini" in page
    assert "Rules + Gemini 2.5 Flash-Lite (prompted LLM)" in page
    assert "Full EvidenceShield protection (C3)" in page
    assert "Email &lt;review&gt;.txt" in page and "Case &lt;July&gt;" in page
    assert "&lt;script&gt;bad()&lt;/script&gt;" in page and "<script>bad()" not in page
    assert "openrouter:openai/gpt-4.1-mini" in page  # Raw IDs remain available for provenance.
    assert rr.model_dump_json() == before


@pytest.mark.parametrize("enabled,versions,label", [
    (False, {}, "Disabled for this configuration"),
    (True, {"rules": "rules-1.0", "ml": "tfidf-lr-1.0"}, "Rules + TF-IDF / logistic regression (local)"),
    (True, {"rules": "rules-1.0", "ml": "hf:./models/xlmr-injection-ver2"}, "Rules + XLM-RoBERTa (local)"),
    (True, {}, "Not recorded"),
])
def test_report_uses_recorded_detector_identity(tmp_path, enabled, versions, label):
    rr = outcome(detection=DetectionResult(uid="uid", enabled=enabled, detector_versions=versions))
    page = build_report(tmp_path / "report.html", "case", "run", "custom_config", "ollama:custom-model",
                        [(evidence(), rr)], None).read_text(encoding="utf-8")
    assert label in page and "custom-model" in page and "Custom config" in page
