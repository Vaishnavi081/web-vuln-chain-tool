from benchmarking.authorization_grant_evidence_eval_v1 import run_evaluation


def test_explicit_share_grant_links_principals_and_flags_only_unscoped_success():
    enforced = run_evaluation(mode="enforced")
    vulnerable = run_evaluation(mode="unscoped_vulnerable")

    assert enforced["profile_used"] is False
    assert enforced["ground_truth_supplied_to_analyzer"] is False
    assert enforced["metrics"] == {
        "cases": 4,
        "observed_status_matches": 4,
        "share_operations_visible_in_report": 4,
        "grant_relationships_correlated_by_product": 4,
        "grant_target_matches_reader": 1,
        "explicit_authorization_policy_conclusions": 0,
        "policy_denied_reads_returned_success": 0,
        "candidate_proposals": 0,
    }
    assert vulnerable["metrics"] == {
        "cases": 4,
        "observed_status_matches": 4,
        "share_operations_visible_in_report": 4,
        "grant_relationships_correlated_by_product": 4,
        "grant_target_matches_reader": 1,
        "explicit_authorization_policy_conclusions": 0,
        "policy_denied_reads_returned_success": 1,
        "candidate_proposals": 1,
    }
    assert enforced["request_ledger"] == {
        "request_limit": 12,
        "requests_dispatched": 12,
        "ledger_status": "complete",
    }
    assert vulnerable["request_ledger"] == enforced["request_ledger"]

    enforced_cases = {item["case_id"]: item for item in enforced["scenarios"]}
    vulnerable_cases = {item["case_id"]: item for item in vulnerable["scenarios"]}
    assert enforced_cases["shared_member_read"]["grant_evidence"][
        "reader_relation_to_grant"
    ] == "grantee"
    assert enforced_cases["unshared_account_read"]["grant_evidence"][
        "reader_relation_to_grant"
    ] == "other_authenticated_principal"
    assert enforced_cases["anonymous_read"]["grant_evidence"][
        "reader_relation_to_grant"
    ] == "unknown"
    assert all(
        item["normalizer_diagnostics"]["authorization_grant_inference_count"] == 1
        for item in enforced_cases.values()
    )
    assert all(
        item["normalizer_diagnostics"]["resource_identity_inference_count"] == 0
        and item["normalizer_diagnostics"]["interaction_link_count"] == 0
        for item in enforced_cases.values()
    )

    vulnerable_reader = vulnerable_cases["unshared_account_read"]
    assert vulnerable_reader["observed_status"] == 200
    assert vulnerable_reader["policy_expected_status"] == 403
    assert vulnerable_reader["authorization_policy_assessment"] == "unresolved"
    candidate, = vulnerable_reader["candidates"]
    assert candidate["reason_codes"][0] == "INFERRED_READ_OUTSIDE_CAPTURED_GRANT"
    assert candidate["semantic_assessment"] == "unknown"
    assert candidate["reader_relation_to_grant"] == "other_authenticated_principal"
    assert candidate["authorization_grant_inference_ids"] == [
        vulnerable_reader["grant_evidence"]["grant_hypothesis_id"]
    ]
    assert vulnerable_reader["grant_evidence"]["grant_observation_id"] in candidate[
        "observation_ids"
    ]
    assert candidate["validation_eligible"] is False
    assert "authorization.grant_capture_completeness" in candidate[
        "missing_prerequisites"
    ]
    assert "authorization.alternate_access_paths" in candidate["missing_prerequisites"]
    assert "authorization.documented_entitlement" in candidate["missing_prerequisites"]
