from benchmarking.authorization_boundary_eval_v1 import run_evaluation


def test_resource_share_acl_matrix_captures_outcomes_but_keeps_policy_unresolved():
    result = run_evaluation()

    assert result["profile_used"] is False
    assert result["ground_truth_supplied_to_analyzer"] is False
    assert result["metrics"] == {
        "all_policy_assessments_unresolved_or_unassessed": True,
        "cases": 4,
        "explicit_authorization_policy_conclusions": 0,
        "observed_status_matches": 4,
        "cases_with_resource_identity_inference": 2,
    }
    assert result["request_ledger"] == {
        "request_limit": 11,
        "requests_dispatched": 11,
        "ledger_status": "complete",
    }

    scenarios = {item["case_id"]: item for item in result["scenarios"]}
    assert {
        case_id: item["observed_status"]
        for case_id, item in scenarios.items()
    } == {
        "creator_read": 200,
        "shared_member_read": 200,
        "unshared_account_read": 403,
        "anonymous_read": 401,
    }
    assert scenarios["creator_read"]["principal_context_relation"] == "same_reference"
    assert scenarios["shared_member_read"]["principal_context_relation"] == "distinct_references"
    assert scenarios["unshared_account_read"]["principal_context_relation"] == "distinct_references"
    assert scenarios["anonymous_read"]["principal_context_relation"] == "unknown"
    assert scenarios["shared_member_read"]["resource_identity_inference_status"] == "inferred"
    assert scenarios["unshared_account_read"]["resource_identity_inference_status"] == "unknown"
    assert scenarios["anonymous_read"]["resource_identity_inference_status"] == "unknown"
    assert scenarios["shared_member_read"]["authorization_policy_assessment"] == "unresolved"
    assert scenarios["unshared_account_read"]["authorization_policy_assessment"] == "unresolved"
    assert all(
        candidate["validation_eligible"] is False
        for scenario in result["scenarios"]
        for candidate in scenario["candidates"]
    )

    serialized = str(result)
    assert "127.0.0.1" not in serialized
    assert "Bearer " not in serialized
    assert "access_token" not in serialized
