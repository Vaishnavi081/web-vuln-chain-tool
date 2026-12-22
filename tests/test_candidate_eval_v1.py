"""Controlled labels expose the candidate generator's useful and noisy cases."""

from pathlib import Path
import json
import socket

import pytest

from benchmarking.candidate_eval import DEFAULT_DATASET, evaluate_dataset, evaluate_file


DATA_DIR = DEFAULT_DATASET.parent


def test_controlled_dataset_reports_false_positives_and_missing_evidence(monkeypatch):
    def reject_socket(*args, **kwargs):
        raise AssertionError("candidate evaluation must remain offline")

    monkeypatch.setattr(socket, "socket", reject_socket)
    report = evaluate_file(DEFAULT_DATASET)
    metrics = report["metrics"]
    assert report["case_count"] == 8
    assert metrics["true_positive"] == 3
    assert metrics["false_positive"] == 2
    assert metrics["false_negative"] == 1
    assert metrics["precision"] == 0.6
    assert metrics["recall_all_labelled"] == 0.75
    assert metrics["negative_case_false_positive_rate"] == pytest.approx(2 / 3)
    assert metrics["all_proposals_traceable"] is True
    assert metrics["profile_independent"] is True
    assert metrics["input_order_independent"] is True

    rows = {item["case_id"]: item for item in report["cases"]}
    assert rows["negative_account_field_coincidence"]["proposal_judgements"][0][
        "judgement"] == "false_positive"
    assert rows["incomplete_missing_login"]["missed_relations"][0][
        "family"] == "mass_assignment_to_admin"
    assert "CONFLICTING_ROUTE_METADATA" in rows["conflicting_route_metadata"][
        "diagnostic_reason_codes"]


def test_dataset_report_is_reproducible_and_label_validation_is_strict():
    report = evaluate_file(DEFAULT_DATASET)
    assert report == evaluate_file(Path(DEFAULT_DATASET))
    saved = DEFAULT_DATASET.with_name("report.json")
    assert report == json.loads(saved.read_text(encoding="utf-8"))
    with pytest.raises(ValueError, match="nonempty cases"):
        evaluate_dataset({"schema_version": 1, "dataset_id": "empty", "cases": []})


@pytest.mark.parametrize("name, expected", [
    ("development_v11", (2, 0, 0)),
    ("holdout_v11", (2, 2, 0)),
])
def test_evidence_discrimination_benchmarks_are_reproducible_and_offline(
        name, expected, monkeypatch):
    def reject_socket(*args, **kwargs):
        raise AssertionError("candidate evaluation must remain offline")

    monkeypatch.setattr(socket, "socket", reject_socket)
    report = evaluate_file(DATA_DIR / f"{name}.json")
    assert report == json.loads((DATA_DIR / f"{name}_report.json").read_text())
    metrics = report["metrics"]
    assert (metrics["true_positive"], metrics["false_positive"],
            metrics["false_negative"]) == expected
    assert metrics["all_proposals_traceable"] is True
    assert metrics["profile_independent"] is True
    assert metrics["input_order_independent"] is True
    assert all(not item["validation_eligible"] for case in report["cases"]
               for item in case["proposal_judgements"])


def test_report_explains_field_coincidence_and_missing_operation():
    report = evaluate_file(DEFAULT_DATASET)
    rows = {item["case_id"]: item for item in report["cases"]}
    coincidence = rows["negative_account_field_coincidence"]["proposal_judgements"][0]
    assert coincidence["uncertainty"] == "structural_only"
    assert coincidence["error_cause"] == "structural fields do not establish shared workflow"
    assert coincidence["trigger_signals"]
    assert coincidence["missing_semantic_evidence"]
    missing = rows["incomplete_missing_login"]["missed_relation_diagnostics"][0]
    assert missing["reason"] == "LABELLED_OPERATION_NOT_OBSERVED"
    conflict = rows["conflicting_route_metadata"]["rejected_relationships"]
    assert any("CONFLICTING_ROUTE_METADATA" in item["reason_codes"] for item in conflict)
