from benchmarking.discovery_engine_v2_1_eval import evaluate


def test_v2_1_evaluation_scores_frozen_splits_and_discloses_scope():
    report = evaluate()

    assert report["holdout_protocol"] == "cases_and_labels_frozen_before_v2_1_implementation"
    assert report["matched_reference_values_retained"] is False
    development = report["splits"]["development"]
    assert development["case_count"] == 2
    assert development["correct_dependency_candidate_count"] == 2
    assert development["false_positive_dependency_candidate_count"] == 0
    assert development["missed_dependency_candidate_count"] == 0
    holdout = report["splits"]["holdout"]
    assert holdout["case_count"] == 9
    assert holdout["correct_dependency_candidate_count"] == 3
    assert holdout["false_positive_dependency_candidate_count"] == 0
    assert holdout["missed_dependency_candidate_count"] == 0
    assert holdout["negative_cases_with_proposals"] == 0
    assert holdout["correlation_status_match_count"] == 9
    assert holdout["matched_raw_values_absent_from_output"] is True
    assert holdout["all_resource_identity_claims_absent"] is True


def test_v2_1_evaluation_is_deterministic():
    assert evaluate() == evaluate()
