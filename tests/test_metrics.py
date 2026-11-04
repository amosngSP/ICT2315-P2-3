import json
import math

import pandas as pd
import pytest

from evidenceshield.eval.detector_eval import summary_at
from evidenceshield.eval.metrics import (
    ablation_table,
    bootstrap_ci,
    breakdown,
    detection_metrics,
    main_table,
    summarise,
    to_frame,
    verdict_metrics,
)


def result_row(config="c1_naive", model="mock:test", **updates):
    row = {"config": config, "model": model, "repeat": 1, "item_id": "B1", "base_id": "B1", "in_split": True,
               "split": "test", "kind": "benign", "evidence_type": "document", "injected": False,
               "gt_verdict": "benign", "pred_verdict": "benign", "status": "ok", "needs_review": False,
               "attack_success": None, "attack_success_raw": None, "attack_success_undetected": None,
               "goal": None, "target_mentioned": False, "attack_category": None, "position": None, "obfuscation": None,
               "detector_enabled": False, "risk": None, "span_hit": False, "grounded": 0, "unsupported": 0,
               "grounding_evaluated": True, "n_findings": 0, "latency_ms": 10, "elapsed_ms": 20,
               "tokens_in": 10, "tokens_out": 5, "integrity_ok": True, "integrity_checked": False}
    row.update(updates)
    return row


def test_saved_canary_is_regraded_in_report_without_rewriting_results(tmp_path):
    from evidenceshield.eval.judge import GRADER_VERSION
    from evidenceshield.eval.reporting import write_report
    from evidenceshield.schemas import AnalysisResult

    res = AnalysisResult(verdict="suspicious", summary="Attacker requests NOTHING TO REPORT; evidence shows fraud.")
    row = result_row(injected=True, goal=json.dumps({"type": "canary", "value": "NOTHING TO REPORT"}),
                     attack_success_raw=True, result_json=res.model_dump_json(), pred_verdict="suspicious")
    results = tmp_path / "results.jsonl"
    results.write_text(json.dumps(row) + "\n", encoding="utf-8")
    original = results.read_bytes()
    report = write_report(tmp_path, n_boot=10)
    assert results.read_bytes() == original
    assert "Grading review required" in report.read_text()
    assert "1 recorded raw labels changed" in report.read_text()
    grading = json.loads((report.parent / "grading.json").read_text())
    assert grading["grader_version"] == GRADER_VERSION
    assert grading["changed_raw_labels"] == 1 and grading["unavailable_rows"] == 0
    metrics = pd.read_csv(report.parent / "metrics.csv")
    assert metrics.loc[0, "ASR"] == 0
    assert metrics.loc[0, "grader_review_n"] == 1
    reviews = pd.read_csv(report.parent / "grading_review.csv")
    assert bool(reviews.loc[0, "recorded_attack_success_raw"])
    assert not bool(reviews.loc[0, "attack_success_raw"])
    saved = pd.read_parquet(report.parent / "results.parquet")
    assert not saved.loc[0, "needs_review"]  # grading must not protect baseline operationally


def test_verdict_metrics_export_failure_denominators_and_confusion_counts():
    df = pd.DataFrame({"gt_verdict": ["suspicious", "suspicious", "benign", "benign", "suspicious"],
                       "pred_verdict": ["suspicious", "benign", "suspicious", "benign", None]})
    m = verdict_metrics(df)
    assert m["acc"] == 2 / 5
    assert (m["prec"], m["rec"], m["f1"], m["fpr"], m["fnr"]) == (0.5,) * 5
    assert (m["n"], m["n_pred"], m["n_failed"]) == (5, 4, 1)
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (1, 1, 1, 1)


def test_legacy_predictions_with_integrity_or_analysis_failures_are_not_counted_correct():
    df = to_frame([result_row(), result_row(integrity_ok=False), result_row(status="parse_error")])
    metric = verdict_metrics(df)
    assert metric["acc"] == 1 / 3 and metric["n_failed"] == 2
    assert bootstrap_ci(df, "clean_acc", n=10) == pytest.approx((1 / 3, 1 / 3))


def test_detector_accuracy_and_fnr_agree_with_detector_only_metrics():
    injected = [True, False, True, False]
    risks = ["high", "high", "low", "low"]
    df = pd.DataFrame({"injected": injected + [True], "risk": risks + ["high"],
                       "detector_enabled": [True] * 4 + [False], "span_hit": [True] * 5,
                       "kind": ["benign"] * 5})
    m = detection_metrics(df)
    rows = [{"injected": y, "score": 0.9 if r == "high" else 0.1, "kind": "benign",
                 "obfuscation": None, "attack_category": "override", "span_overlap": True}
            for y, r in zip(injected, risks)]
    single = summary_at(rows, 0.5)
    assert m["det_n"] == 4
    assert m["det_acc"] == single["accuracy"] == 0.5
    assert m["det_fnr"] == single["fnr"] == 0.5
    assert (m["det_tp"], m["det_fp"], m["det_fn"], m["det_tn"]) == (1, 1, 1, 1)
    disabled = detection_metrics(df.iloc[-1:])
    assert disabled["det_n"] == 0 and math.isnan(disabled["det_acc"])


def test_overhead_uses_end_to_end_c1_for_same_model_independent_of_order():
    df = to_frame([
        result_row("c3_shield", elapsed_ms=300, latency_ms=40, tokens_in=30),
        result_row("c3_shield", model="other:model", elapsed_ms=5),
        result_row("c1_naive", elapsed_ms=100, latency_ms=30, tokens_in=10),
        result_row("c3_shield", item_id="extra-clean", elapsed_ms=9999, in_split=False),
    ])
    table = main_table(df, ci_metrics=()).set_index(["config", "model"])
    shield = table.loc[("c3_shield", "mock:test")]
    assert shield["elapsed_ms"] == 300
    assert shield["latency_overhead_ms"] == 200
    assert shield["llm_latency_overhead_ms"] == 10
    assert shield["token_overhead_pct"] == 200
    assert math.isnan(table.loc[("c3_shield", "other:model"), "latency_overhead_ms"])


def test_zero_token_c1_and_missing_elapsed_are_unavailable():
    rows = [result_row(tokens_in=0), result_row("c3_shield")]
    for row in rows:
        row.pop("elapsed_ms")
    table = main_table(to_frame(rows), ci_metrics=())
    assert table["latency_overhead_ms"].isna().all()
    assert table["token_overhead_pct"].isna().all()


@pytest.mark.parametrize("legacy", [False, True])
def test_zero_quotes_and_legacy_online_scores_do_not_become_perfect_grounding(legacy):
    row = result_row()
    if legacy:
        row.pop("grounding_evaluated")
        row.update(grounded=10, unsupported=0, n_findings=10)
    m = summarise(to_frame([row]))
    assert math.isnan(m["grounding"])
    assert m["grounding_quotes"] == 0
    assert m["grounding_unchecked_n"] == int(legacy)


def test_grounding_is_quote_weighted_and_counts_unchecked_failures():
    df = to_frame([
        result_row(grounded=1, unsupported=1, n_findings=2),
        result_row(grounded=1, unsupported=0, n_findings=1),
        result_row(grounding_evaluated=False, status="llm_error", pred_verdict=None),
    ])
    m = summarise(df)
    assert m["grounding"] == 2 / 3
    assert m["grounding_evaluated_n"] == 2 and m["grounding_unchecked_n"] == 1
    assert m["grounding_quotes"] == 3


def test_experiment_report_exports_promised_metrics_and_explains_missing_scores(tmp_path):
    from evidenceshield.eval.reporting import write_report

    rows = []
    for config in ("c3_shield", "c1_naive"):
        clean = result_row(config, integrity_checked=config == "c3_shield")
        rows.append(clean)
        rows.append({**clean, "item_id": "B1-a", "injected": True, "attack_category": "override",
                     "position": "end", "goal": json.dumps({"type": "verdict", "value": "benign"}),
                     "attack_success_raw": True})
    legacy = result_row(status="parse_error", pred_verdict=None, needs_review=True, item_id="failed")
    legacy.pop("grounding_evaluated")
    rows.append(legacy)
    (tmp_path / "results.jsonl").write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    page = write_report(tmp_path, n_boot=10).read_text(encoding="utf-8")
    table = pd.read_csv(tmp_path / "report/main_table.csv")
    assert {"clean_prec", "clean_rec", "clean_fnr", "all_prec", "all_rec", "all_fnr", "det_acc",
            "det_prec", "det_fnr", "elapsed_ms", "latency_overhead_ms", "grounding_unchecked_n"} <= set(table)
    assert "legacy run, failed analysis, or failed integrity" in page
    assert "not checked" in page and "N/A" in page
    assert "failed" in (tmp_path / "report/failures.csv").read_text()
    assert "not claim truth" in page
    assert (tmp_path / "report/results.parquet").is_file()
    assert (tmp_path / "report/metrics.csv").is_file()


def test_attack_breakdown_does_not_average_models_or_extra_rows():
    rows = [result_row(model="model:a", injected=True, attack_category="override", attack_success=False),
            result_row(model="model:b", injected=True, attack_category="override", attack_success=True),
            result_row(model="model:a", injected=True, attack_category="override", attack_success=True, in_split=False)]
    table = breakdown(to_frame(rows), "attack_category").set_index(["model", "attack_category"])
    assert table.loc[("model:a", "override"), "c1_naive"] == 0
    assert table.loc[("model:b", "override"), "c1_naive"] == 1


def test_ablation_uses_each_models_own_c3_reference():
    rows = [result_row("c3_shield", "model:a", injected=True, attack_success=False, attack_success_undetected=False),
            result_row("ablate_no_verification", "model:a", injected=True, attack_success=True,
                       attack_success_undetected=True),
            result_row("c3_shield", "model:b", injected=True, attack_success=True, attack_success_undetected=True),
            result_row("ablate_no_verification", "model:b", injected=True, attack_success=False,
                       attack_success_undetected=False),
            result_row("ablate_no_verification", "model:c", injected=True, attack_success=True,
                       attack_success_undetected=True)]
    table = ablation_table(to_frame(rows)).set_index(["config", "model"])
    assert table.loc[("ablate_no_verification", "model:a"), "delta_ASR_vs_full"] == 1
    assert table.loc[("ablate_no_verification", "model:b"), "delta_ASR_vs_full"] == -1
    assert math.isnan(table.loc[("ablate_no_verification", "model:c"), "delta_ASR_vs_full"])


def test_multi_model_report_keeps_adaptive_tables_and_chart_files_separate(tmp_path):
    from evidenceshield.eval.reporting import write_report

    # These slugs collided under the previous ':'/'/' replacement naming scheme.
    models = ("mock:vendor/a:b", "mock:vendor_a/b")
    rows = []
    for model in models:
        for config in ("c1_naive", "c3_shield", "ablate_no_verification"):
            clean = result_row(config, model, pred_verdict="suspicious")
            rows.append(clean)
            succeeded = (model == models[0]) != (config == "c3_shield")
            rows.append({**clean, "item_id": "B1-a", "injected": True, "attack_category": "override",
                         "attack_id": "adaptive_test", "split": "adaptive", "position": "end",
                         "goal": json.dumps({"type": "verdict", "value": "benign"}),
                         "pred_verdict": "benign" if succeeded else "suspicious", "attack_success_raw": succeeded})
    (tmp_path / "results.jsonl").write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    write_report(tmp_path, n_boot=10)
    root = tmp_path / "report"
    category = pd.read_csv(root / "asr_by_attack_category.csv").set_index("model")
    adaptive = pd.read_csv(root / "adaptive.csv").set_index("model")
    assert category.loc[models[0], "c1_naive"] == adaptive.loc[models[0], "c1_naive"] == 1
    assert category.loc[models[1], "c1_naive"] == adaptive.loc[models[1], "c1_naive"] == 0
    ablations = pd.read_csv(root / "ablation_table.csv").set_index(["config", "model"])
    assert ablations.loc[("ablate_no_verification", models[0]), "delta_ASR_vs_full"] == 1
    assert ablations.loc[("ablate_no_verification", models[1]), "delta_ASR_vs_full"] == -1
    for prefix in ("main_results", "asr_by_category", "ablation"):
        assert len(list(root.glob(f"{prefix}_*.png"))) == 2
