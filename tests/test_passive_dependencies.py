from dataclasses import asdict
import json
from pathlib import Path

from evidence.passive_dependencies import (
    infer_passive_dependencies_from_har,
    longest_workflow_paths,
)


_DATA = Path(__file__).resolve().parents[1] / "data/discovery_engine_v2"
_TARGET = "https://app.example.test"


def test_response_to_path_infers_opaque_resource_reference_and_redacts_value():
    result = infer_passive_dependencies_from_har(
        _DATA / "development/response_to_path.har", _TARGET
    )

    assert len(result.dependencies) == 1
    edge = result.dependencies[0]
    assert (edge.producer_finding_id, edge.consumer_finding_id) == (
        "HAR-0000", "HAR-0001"
    )
    assert edge.correlation_kind == "response_to_path"
    assert edge.interpretation == "resource_reference_candidate"
    assert edge.opaque_reference.startswith("R-auto-")
    assert result.diagnostics["matched_reference_values_retained"] is False
    assert result.inventory.operations[1].route_template == "/v1/inspect/{opaque}"
    relation = result.resource_relationships.assess(
        edge.producer_operation_id, edge.consumer_operation_id
    )
    assert relation.status == "inferred"
    serialized = json.dumps(asdict(result), sort_keys=True)
    assert "obj-KQ47" not in serialized


def test_response_to_json_body_is_a_dependency_without_resource_claim():
    result = infer_passive_dependencies_from_har(
        _DATA / "development/response_to_json_body.har", _TARGET
    )

    assert len(result.dependencies) == 1
    edge = result.dependencies[0]
    assert edge.correlation_kind == "response_to_json_body"
    assert edge.interpretation == "producer_consumer_dependency"
    assert result.resource_claims == ()
    assert "job-B9C2" not in json.dumps(asdict(result), sort_keys=True)


def test_three_operation_workflow_composes_two_producer_consumer_edges():
    result = infer_passive_dependencies_from_har(
        _DATA / "holdout/three_operation_workflow.har", _TARGET
    )

    assert {(edge.producer_finding_id, edge.consumer_finding_id, edge.correlation_kind)
            for edge in result.dependencies} == {
        ("HAR-0000", "HAR-0001", "response_to_json_body"),
        ("HAR-0001", "HAR-0002", "response_to_path"),
    }
    paths = longest_workflow_paths(result)
    assert len(paths) == 1
    assert paths[0]["node_count"] == 3
    assert paths[0]["routes"] == [
        "/process/initialize", "/process/authorize", "/library/fetch/{opaque}"
    ]
    assert "chain-M5V2" not in json.dumps(asdict(result), sort_keys=True)
    assert "item-R9C4" not in json.dumps(asdict(result), sort_keys=True)


def test_partial_workflow_keeps_observed_prefix():
    result = infer_passive_dependencies_from_har(
        _DATA / "holdout/partial_workflow.har", _TARGET
    )

    assert len(result.dependencies) == 1
    assert longest_workflow_paths(result)[0]["node_count"] == 2


def test_coincidental_fields_and_nonmatching_references_do_not_create_links():
    coincidental = infer_passive_dependencies_from_har(
        _DATA / "holdout/coincidental_field_name.har", _TARGET
    )
    nonmatching = infer_passive_dependencies_from_har(
        _DATA / "holdout/nonmatching_resource_reference.har", _TARGET
    )

    assert coincidental.dependencies == ()
    assert coincidental.resource_claims == ()
    assert nonmatching.dependencies == ()
    assert nonmatching.resource_claims == ()
    assert "asset-B27L" not in json.dumps(asdict(nonmatching), sort_keys=True)
    assert "code-A47P" not in json.dumps(asdict(coincidental), sort_keys=True)
    assert "code-B82Q" not in json.dumps(asdict(coincidental), sort_keys=True)
    assert all(
        path["node_count"] == 1
        for path in longest_workflow_paths(nonmatching)
    )


def test_sensitive_json_fields_are_not_used_for_correlations(tmp_path):
    token = "privateToken-A19Q"
    har = tmp_path / "sensitive.har"
    har.write_text(json.dumps({"log": {"entries": [
        {
            "request": {"method": "POST", "url": f"{_TARGET}/auth/start"},
            "response": {"content": {"mimeType": "application/json",
                                      "text": json.dumps({"access_token": token})}},
        },
        {
            "request": {"method": "POST", "url": f"{_TARGET}/auth/continue",
                        "postData": {"mimeType": "application/json",
                                     "text": json.dumps({"token": token})}},
            "response": {"content": {"mimeType": "application/json", "text": "{}"}},
        },
    ]}}))

    result = infer_passive_dependencies_from_har(har, _TARGET)

    assert result.dependencies == ()
    assert result.resource_claims == ()
    assert token not in json.dumps(asdict(result), sort_keys=True)
