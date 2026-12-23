from benchmarking.discovery_engine_v2_2_eval import evaluate


def test_v2_2_reports_synthetic_workflow_and_coverage_results():
    report = evaluate()

    assert report["dataset_scope"] == "synthetic_only"
    assert report["independently_collected_authorized_traces"] == 0
    development = report["splits"]["development"]
    assert development["case_count"] == 4
    assert development["correct_dependency_candidate_count"] == 3
    assert development["false_positive_dependency_candidate_count"] == 0
    assert development["missed_dependency_candidate_count"] == 0
    holdout = report["splits"]["holdout"]
    assert holdout["case_count"] == 15
    assert holdout["expected_dependency_candidate_count"] == 9
    assert holdout["predicted_dependency_candidate_count"] == 8
    assert holdout["correct_dependency_candidate_count"] == 8
    assert holdout["false_positive_dependency_candidate_count"] == 0
    assert holdout["missed_dependency_candidate_count"] == 1
    assert holdout["matched_values_absent_from_output"] is True
    assert holdout["all_resource_identity_claims_absent"] is True

    coverage = report["identifier_format_coverage"]
    assert coverage["probe_count"] == 13
    assert coverage["probe_match_count"] == 12
    assert coverage["probe_mismatches"] == [{
        "actual_syntax": "excluded",
        "expected_syntax": "supported",
        "format": "numeric_string_five_digits",
    }]
    assert "mixed_alphanumeric" in coverage["ambiguous_trace_formats"]
    for location in ("query_parameter", "urlencoded_form", "xml_response",
                     "plain_text_response_to_path"):
        assert coverage["input_location_outcomes"][location][
            "actual_correlation_status_counts"
        ] == {"no_correlation": 1}


def test_v2_2_evaluation_is_deterministic():
    assert evaluate() == evaluate()
