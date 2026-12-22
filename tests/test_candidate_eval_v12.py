"""Error analysis keeps generator quality separate from lifecycle readiness."""

from dataclasses import replace
import json
from pathlib import Path
import socket

import pytest

from benchmarking.candidate_eval import evaluate_file
from evidence.candidates import analyze_offline_candidates
from evidence.diagnostics import assess_contract_readiness
from evidence.handoff import build_handoff_manifest, feedback_from_run_record
from evidence.records import build_operation_inventory, observation_from_finding


DATA = Path(__file__).resolve().parents[1] / "data/candidate_eval_v12"


@pytest.mark.parametrize("name", ["development", "holdout"])
def test_error_analysis_reports_are_reproducible_and_explain_each_case(name, monkeypatch):
    def reject_socket(*args, **kwargs):
        raise AssertionError("evaluation must remain offline")

    monkeypatch.setattr(socket, "socket", reject_socket)
    report = evaluate_file(DATA / f"{name}.json")
    assert report == json.loads((DATA / f"{name}_report.json").read_text())
    assert report["case_count"] == 6
    metrics = report["metrics"]
    assert (metrics["true_positive"], metrics["false_positive"],
            metrics["false_negative"]) == (2, 2, 1)
    assert metrics["precision"] == 0.5
    assert metrics["recall_all_labelled"] == pytest.approx(2 / 3)
    assert metrics["negative_case_false_positive_rate"] == pytest.approx(2 / 3)
    assert metrics["input_order_independent"] is True
    assert metrics["source_duplication_preserves_assessment"] is True
    assert metrics["all_proposals_traceable"] is True
    for row in report["cases"]:
        assert all(row["case_analysis"].values())
        assert row["source_duplication_preserves_assessment"] is True
        for proposal in row["proposal_judgements"]:
            lifecycle = proposal["lifecycle"]
            assert lifecycle == {
                "structural_assessment": "matched",
                "semantic_assessment": ("suggested" if proposal["uncertainty"] == "semantic_suggested"
                                        else "unknown"),
                "evidence_completeness": "incomplete",
                "validation_eligibility": "ineligible",
                "validation_outcome": "not_attempted",
            }
            assert proposal["validation_eligible"] is False


def test_duplicate_source_cannot_raise_assessment_or_handoff_eligibility():
    first = {"finding_id": "F-001", "type": "endpoint", "source": "openapi",
             "value": "https://app.example/users", "detail": {
                 "method": "POST", "body_fields": ["email", "password", "role"]}}
    second = {"finding_id": "F-002", "type": "endpoint", "source": "openapi",
              "value": "https://app.example/sessions", "detail": {
                  "method": "POST", "body_fields": ["email", "password"]}}
    duplicate = {**first, "finding_id": "F-003", "source": "har"}

    def analyze(findings):
        inventory = build_operation_inventory([observation_from_finding(item) for item in findings])
        result = analyze_offline_candidates(inventory, assess_contract_readiness(inventory))
        return inventory, result

    original_inventory, original = analyze([first, second])
    repeated_inventory, repeated = analyze([duplicate, second, first])
    assert len(original.proposals) == len(repeated.proposals) == 1
    a, b = original.proposals[0], repeated.proposals[0]
    assert a.candidate_id == b.candidate_id
    assert a.lifecycle == b.lifecycle
    assert a.uncertainty == b.uncertainty == "structural_only"
    assert len(b.observation_ids) > len(a.observation_ids)
    original_manifest = build_handoff_manifest(a, original_inventory)
    repeated_manifest = build_handoff_manifest(b, repeated_inventory)
    assert original_manifest.ready_for_handoff is False
    assert repeated_manifest.ready_for_handoff is False
    assert original_manifest.blocker_codes == repeated_manifest.blocker_codes
    assert "BOUND_RECIPE_REQUIRED" in repeated_manifest.blocker_codes
    assert "SECURITY_RELATIONSHIP_UNVERIFIED" in repeated_manifest.blocker_codes
    with pytest.raises(ValueError, match="lineage"):
        build_handoff_manifest(replace(b, observation_ids=("EO-missing",)), repeated_inventory)


def test_feedback_projection_keeps_inconclusive_and_confirmed_distinct():
    findings = [
        {"finding_id": "F-201", "type": "endpoint", "source": "openapi",
         "value": "https://app.example/users", "detail": {
             "method": "POST", "body_fields": ["email", "password", "role"]}},
        {"finding_id": "F-202", "type": "endpoint", "source": "openapi",
         "value": "https://app.example/sessions", "detail": {
             "method": "POST", "body_fields": ["email", "password"]}},
    ]
    inventory = build_operation_inventory([observation_from_finding(item) for item in findings])
    candidate, = analyze_offline_candidates(
        inventory, assess_contract_readiness(inventory)).proposals
    manifest = build_handoff_manifest(candidate, inventory)
    record = {"schema_version": 1, "candidate_id": candidate.candidate_id,
              "created_at": "2026-01-01T00:00:00Z", "request_made": True,
              "chain_outcome": "failed",
              "observations": [{"request_completed": True, "status_code": 403}]}
    feedback = feedback_from_run_record(record, manifest)
    assert feedback.validation_outcome == "inconclusive"
    assert feedback.validator_outcome == "failed"
    assert feedback.supporting_observation_ids == candidate.observation_ids
    assert feedback.source == "adaptive_validator"
    assert feedback.run_id.startswith("VR-")
    assert feedback.prerequisite_checks
    record["chain_outcome"] = "confirmed"
    assert feedback_from_run_record(record, manifest).validation_outcome == "inconclusive"
    record["linked_evidence_status"] = "projected"
    record["linked_evidence"] = {"records": [{"evidence_spans": {}}]}
    assert feedback_from_run_record(record, manifest).validation_outcome == "inconclusive"
    record["evidence_grade"] = "E2"
    confirmed = feedback_from_run_record(record, manifest)
    assert confirmed.validation_outcome == "confirmed"
    assert confirmed.feedback_id != feedback.feedback_id
    record["candidate_id"] = "wrong"
    with pytest.raises(ValueError, match="candidate"):
        feedback_from_run_record(record, manifest)
