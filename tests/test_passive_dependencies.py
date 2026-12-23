from dataclasses import asdict
import json
from pathlib import Path

from evidence.passive_dependencies import (
    infer_passive_dependencies_from_har,
    longest_workflow_paths,
)
from normalize.imported_specs import import_har


_ROOT = Path(__file__).resolve().parents[1]
_V21 = _ROOT / "data/discovery_engine_v2_1"
_TARGET = "https://app.example.test"


def _run(case_path):
    return infer_passive_dependencies_from_har(case_path, _TARGET)


def test_unique_response_to_path_is_a_candidate_without_resource_identity_claim():
    result = _run(_V21 / "development/unique_response_to_path.har")

    assert len(result.correlations) == 1
    correlation = result.correlations[0]
    assert correlation.value_correlation_id.startswith("VC-")
    assert correlation.status == "unique_temporal_recurrence"
    assert {item.role for item in correlation.participants} == {
        "producer_response", "consumer_request",
    }
    assert len(result.dependency_candidates) == 1
    edge = result.dependency_candidates[0]
    assert (edge.producer_finding_id, edge.consumer_finding_id) == (
        "HAR-0000", "HAR-0001"
    )
    assert edge.correlation_kind == "response_to_path"
    assert edge.interpretation == "resource_reference_candidate"
    assert edge.resource_identity_status == "not_established"
    assert edge.capture_order_relation == "producer_before_consumer"
    assert edge.timing_source == "har_startedDateTime_plus_time"
    assert result.resource_claims == ()
    assert result.inventory.operations[1].route_template == "/v2/inspect/{opaque}"
    assert result.diagnostics["matched_reference_values_retained"] is False
    assert "obj-K7P4" not in json.dumps(asdict(result), sort_keys=True)


def test_unique_response_to_json_body_is_a_generic_dependency_candidate():
    result = _run(_V21 / "development/unique_response_to_body.har")

    assert len(result.dependency_candidates) == 1
    edge = result.dependency_candidates[0]
    assert edge.correlation_kind == "response_to_json_body"
    assert edge.interpretation == "producer_consumer_dependency_candidate"
    assert edge.resource_identity_status == "not_established"
    assert result.resource_claims == ()
    assert "job-B4C8" not in json.dumps(asdict(result), sort_keys=True)


def test_same_value_across_workflows_or_sessions_preserves_ambiguity():
    for case in ("same_value_unrelated_workflows", "same_value_different_sessions"):
        result = _run(_V21 / f"holdout/{case}.har")

        assert len(result.correlations) == 1
        assert result.correlations[0].status == "ambiguous_multiple_producers_and_consumers"
        assert result.dependency_candidates == ()
        assert max(path["node_count"] for path in longest_workflow_paths(result)) == 1


def test_retry_duplicate_producer_does_not_create_multiple_edges():
    result = _run(_V21 / "holdout/retry_duplicate_producer.har")

    assert result.correlations[0].status == "ambiguous_multiple_producers"
    assert result.dependency_candidates == ()


def test_overlap_capture_order_conflict_and_reordered_timestamps_are_distinct():
    overlapping = _run(_V21 / "holdout/overlapping_requests.har")
    no_timestamps = _run(
        _V21 / "holdout/array_order_conflict_without_timestamps.har"
    )
    reordered = _run(
        _V21 / "holdout/timestamp_supported_reordered_entries.har"
    )

    assert overlapping.correlations[0].status == "temporal_overlap"
    assert overlapping.dependency_candidates == ()
    assert no_timestamps.correlations[0].status == "entry_order_conflict"
    assert no_timestamps.dependency_candidates == ()
    assert reordered.correlations[0].status == "timestamp_supported_array_order_conflict"
    assert len(reordered.dependency_candidates) == 1
    assert reordered.dependency_candidates[0].capture_order_relation == "consumer_before_producer"


def test_timestamp_support_is_required_when_capture_order_looks_forward(tmp_path):
    value = "item-A62P"
    har = tmp_path / "capture-order-only.har"
    har.write_text(json.dumps({"log": {"entries": [
        {
            "request": {"method": "POST", "url": f"{_TARGET}/items/create"},
            "response": {"content": {"mimeType": "application/json",
                                      "text": json.dumps({"item": value})}},
        },
        {
            "request": {"method": "GET", "url": f"{_TARGET}/items/{value}"},
            "response": {"status": 200},
        },
    ]}}))
    result = _run(har)

    assert result.correlations[0].status == "capture_order_only"
    assert result.dependency_candidates == ()
    assert result.resource_claims == ()


def test_default_port_and_trailing_dot_origins_match_but_observed_origin_is_kept():
    result = _run(_V21 / "holdout/default_port_and_trailing_dot.har")

    assert len(result.dependency_candidates) == 1
    origins = {item.origin for item in result.inventory.observations}
    assert origins == {"https://app.example.test"}
    findings, _stats = import_har(
        _V21 / "holdout/default_port_and_trailing_dot.har", _TARGET
    )
    assert findings[0]["observed_origin"] == "https://app.example.test:443"
    assert findings[1]["observed_origin"] == "https://APP.EXAMPLE.TEST.:443"


def test_innocuous_field_names_can_correlate_without_leaking_sensitive_looking_value():
    result = _run(_V21 / "holdout/innocuous_sensitive_value.har")
    serialized = json.dumps(asdict(result), sort_keys=True)

    assert len(result.dependency_candidates) == 1
    assert result.dependency_candidates[0].correlation_kind == "response_to_json_body"
    assert "opaque-secret-A8M2" not in serialized


def test_nonmatching_values_remain_unknown_and_do_not_create_edges():
    result = _run(_V21 / "holdout/nonmatching_values.har")

    assert result.correlations == ()
    assert result.dependency_candidates == ()
    assert result.diagnostics["matched_value_correlation_count"] == 0


def test_only_correlated_path_segments_are_templated(tmp_path):
    matched = "item-A23B"
    unmatched = "other-C47D"
    har = tmp_path / "selective-template.har"
    har.write_text(json.dumps({"log": {"entries": [
        {
            "startedDateTime": "2026-02-01T00:00:00Z", "time": 1,
            "request": {"method": "POST", "url": f"{_TARGET}/items/create"},
            "response": {"content": {"mimeType": "application/json",
                                      "text": json.dumps({"value": matched})}},
        },
        {
            "startedDateTime": "2026-02-01T00:00:01Z", "time": 1,
            "request": {"method": "GET", "url": f"{_TARGET}/items/{matched}"},
            "response": {"status": 200},
        },
        {
            "startedDateTime": "2026-02-01T00:00:02Z", "time": 1,
            "request": {"method": "GET", "url": f"{_TARGET}/archive/{unmatched}"},
            "response": {"status": 200},
        },
    ]}}))

    result = _run(har)

    routes = {item.route_template for item in result.inventory.operations}
    assert "/items/{opaque}" in routes
    assert "/archive/other-C47D" in routes


def test_sensitive_json_fields_are_not_used_for_correlations(tmp_path):
    token = "privateToken-A19Q"
    har = tmp_path / "sensitive.har"
    har.write_text(json.dumps({"log": {"entries": [
        {
            "startedDateTime": "2026-02-01T00:00:00Z", "time": 1,
            "request": {"method": "POST", "url": f"{_TARGET}/auth/start"},
            "response": {"content": {"mimeType": "application/json",
                                      "text": json.dumps({"access_token": token})}},
        },
        {
            "startedDateTime": "2026-02-01T00:00:01Z", "time": 1,
            "request": {"method": "POST", "url": f"{_TARGET}/auth/continue",
                        "postData": {"mimeType": "application/json",
                                     "text": json.dumps({"token": token})}},
            "response": {"content": {"mimeType": "application/json", "text": "{}"}},
        },
    ]}}))

    result = _run(har)

    assert result.dependency_candidates == ()
    assert result.correlations == ()
    assert token not in json.dumps(asdict(result), sort_keys=True)


def test_repeated_run_is_deterministic():
    case = _V21 / "holdout/timestamp_supported_reordered_entries.har"

    assert _run(case) == _run(case)


def test_correlation_and_dependency_ids_survive_an_unrelated_earlier_correlation(tmp_path):
    existing = "main-A71D"
    additional = "other-B82E"

    def write_case(path, include_additional):
        response = {"zeta": existing}
        request = {"zeta": existing}
        if include_additional:
            response["alpha"] = additional
            request["alpha"] = additional
        path.write_text(json.dumps({"log": {"entries": [
            {
                "startedDateTime": "2026-02-01T00:00:00Z", "time": 1,
                "request": {"method": "POST", "url": f"{_TARGET}/work/start"},
                "response": {"content": {"mimeType": "application/json",
                                          "text": json.dumps(response)}},
            },
            {
                "startedDateTime": "2026-02-01T00:00:01Z", "time": 1,
                "request": {"method": "POST", "url": f"{_TARGET}/work/continue",
                            "postData": {"mimeType": "application/json",
                                         "text": json.dumps(request)}},
                "response": {"status": 200},
            },
        ]}}))

    base_path = tmp_path / "base.har"
    expanded_path = tmp_path / "expanded.har"
    write_case(base_path, False)
    write_case(expanded_path, True)
    base = _run(base_path)
    expanded = _run(expanded_path)

    base_correlation = base.correlations[0]
    existing_correlation = next(
        item for item in expanded.correlations
        if any(part.location.endswith("/zeta") for part in item.participants)
    )
    base_candidate = base.dependency_candidates[0]
    existing_candidate = next(
        item for item in expanded.dependency_candidates
        if item.consumer_location.endswith("/zeta")
    )
    assert base_correlation.value_correlation_id == existing_correlation.value_correlation_id
    assert base_candidate.dependency_id == existing_candidate.dependency_id
