import json
from pathlib import Path

import pytest

from benchmarking.privilege_semantic_directional_v3 import (
    load_ground_truth,
    score_directional_batch,
    score_directional_predictions,
)


def test_contradicted_direction_and_supported_reverse_are_adjudicated_separately():
    case = load_ground_truth()["synthetic_workflow_evidence_contradicts_direction"]
    directions = case["_directions"]
    forward = directions[("/members/enroll", "/identity/sessions")]
    reverse = directions[("/identity/sessions", "/members/enroll")]

    assert forward["label"] == "contradicted"
    assert reverse["label"] == "supported"
    assert forward["evidence_refs"] == ["DC-EVAL-002"]
    assert reverse["evidence_refs"] == ["DC-EVAL-002"]


def test_supported_direction_does_not_automatically_contradict_its_reverse():
    case = load_ground_truth()["synthetic_workflow_evidence_supported"]
    directions = case["_directions"]
    assert directions[("/accounts/enroll", "/identity/sessions")]["label"] == "supported"
    assert directions[("/identity/sessions", "/accounts/enroll")]["label"] == "unknown"


def test_unknown_direction_scores_as_explicit_abstention():
    prediction = {"from_route": "/workspaces/records",
                  "to_route": "/vault/records/sample", "label": "unknown"}
    result = score_directional_predictions("live_tenant_membership_idor_01", [prediction])

    assert result["correct_abstentions"] == 1
    assert result["false_supported_claims"] == 0
    assert result["unadjudicated_prediction_count"] == 0


def test_unadjudicated_reverse_is_reported_without_automatic_credit_or_penalty():
    prediction = {"from_route": "/api/session", "to_route": "/members/enroll",
                  "label": "supported"}
    result = score_directional_predictions(
        "synthetic_workflow_evidence_supported", [prediction])

    assert result["unadjudicated_prediction_count"] == 1
    assert result["false_supported_claims"] == 0
    assert result["exact_label_matches"] == 0


def test_v3_rejects_v2_status_vocabulary():
    prediction = {"from_route": "/members/enroll",
                  "to_route": "/identity/sessions", "label": "insufficient"}
    with pytest.raises(ValueError, match="v3 label"):
        score_directional_predictions("live_membership_access_03", [prediction])


def test_batch_reports_pooled_directions_and_case_completeness_separately():
    truth = load_ground_truth()
    first_id = "synthetic_workflow_evidence_supported"
    second_id = "live_tenant_membership_idor_01"
    predictions = {
        first_id: [
            {"from_route": "/accounts/enroll", "to_route": "/identity/sessions",
             "label": "supported"},
            {"from_route": "/identity/sessions", "to_route": "/accounts/enroll",
             "label": "unknown"},
        ],
        second_id: [
            {"from_route": "/workspaces/records",
             "to_route": "/vault/records/sample", "label": "supported"},
        ],
    }

    result = score_directional_batch(predictions, {
        first_id: truth[first_id],
        second_id: truth[second_id],
    })

    assert result["direction_level"]["adjudicated_direction_count"] == 4
    assert result["direction_level"]["exact_label_matches"] == 2
    assert result["direction_level"]["accuracy"] == 0.5
    assert result["direction_level"]["false_supported_claims"] == 1
    assert result["direction_level"]["supported_precision"] == 0.5
    assert result["case_level"]["fully_correct_case_count"] == 1
    assert result["case_level"]["full_case_match_rate"] == 0.5
    assert result["case_level"]["mean_case_accuracy"] == 0.5
    assert result["case_level"]["cases_are_not_assumed_independent"] is True
    assert result["cases"][second_id]["omitted_direction_count"] == 1


def test_batch_scores_unprovided_cases_as_abstaining_or_omitted_outputs():
    truth = load_ground_truth()
    case_id = "synthetic_workflow_evidence_supported"

    result = score_directional_batch({}, {case_id: truth[case_id]})

    assert result["case_level"]["fully_correct_case_count"] == 0
    assert result["direction_level"]["missed_supported_directions"] == 1
    assert result["direction_level"]["omitted_direction_count"] == 2


def test_batch_rejects_predictions_for_unknown_cases():
    with pytest.raises(ValueError, match="unknown case IDs"):
        score_directional_batch({"not-in-ground-truth": []}, {})


def test_v3_decisive_references_and_live_routes_exist_in_source_evidence():
    root = Path(__file__).resolve().parents[1]
    v3 = json.loads((root / "data/privilege_semantics_v3/directional_ground_truth.json")
                    .read_text(encoding="utf-8"))
    v2 = json.loads((root / "data/privilege_semantics_v2/cases.json")
                    .read_text(encoding="utf-8"))
    dependency_ids = {
        case["dependency"]["dependency_id"]
        for case in v2["cases"] if case.get("dependency")
    }
    for case in v3["cases"]:
        for direction in case["directions"]:
            assert set(direction["evidence_refs"]) <= dependency_ids

    live_case = next(case for case in v3["cases"]
                     if case["case_id"] == "live_tenant_membership_idor_01")
    frozen_path = (root / "data/live_candidate_discovery_v2/runs/tenant-membership-live-01"
                   / "discovery-frozen.json")
    frozen = json.loads(frozen_path.read_text(encoding="utf-8"))
    observed_routes = {item["route_template"] for item in frozen["inventory"]["operations"]}
    labeled_routes = {direction[field] for direction in live_case["directions"]
                      for field in ("from_route", "to_route")}
    assert labeled_routes <= observed_routes
