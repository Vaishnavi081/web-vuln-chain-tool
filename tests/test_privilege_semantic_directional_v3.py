import pytest

from benchmarking.privilege_semantic_directional_v3 import (
    load_ground_truth,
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
                  "to_route": "/vault/records/{record_key}", "label": "unknown"}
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
