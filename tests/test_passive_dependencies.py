from dataclasses import asdict
from datetime import datetime, timezone
import http.client
import json
from pathlib import Path
import secrets
from threading import Thread
from time import perf_counter, sleep
from urllib.request import Request, urlopen

from evidence.passive_dependencies import (
    infer_passive_dependencies_from_har,
    longest_workflow_paths,
)
from evidence.candidates import analyze_passive_candidates
from fixtures.phase12.export_ticket_handoff import ExportTicketServer
from fixtures.phase12.tenant_membership_idor import TenantMembershipIdorServer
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
    assert edge.interpretation == "response_value_to_path_value_flow"
    assert edge.resource_identity_status == "not_established"
    assert edge.capture_order_relation == "producer_before_consumer"
    assert edge.timing_source == "har_startedDateTime_plus_time"
    assert result.resource_claims == ()
    assert len(result.interaction_links) == 1
    assert result.interaction_links[0].evidence_kind == "observed_value_flow"
    assert result.interaction_links[0].resource_identity_status == "not_established"
    assert result.inventory.operations[1].route_template == "/v2/inspect/{opaque}"
    assert result.diagnostics["matched_reference_values_retained"] is False
    assert "obj-K7P4" not in json.dumps(asdict(result), sort_keys=True)


def test_unique_response_to_query_value_becomes_incomplete_profile_free_candidate(tmp_path):
    value = "DSP-E896FC9E"
    har = tmp_path / "query-value-flow.har"
    har.write_text(json.dumps({"log": {"version": "1.2", "entries": [
        {
            "startedDateTime": "2026-12-23T12:00:00.000000Z",
            "time": 1,
            "request": {
                "method": "POST",
                "url": f"{_TARGET}/v4/parcel-registry",
            },
            "response": {"status": 201, "content": {
                "mimeType": "application/json",
                "text": json.dumps({"manifest": {"ref": value}}),
            }},
        },
        {
            "startedDateTime": "2026-12-23T12:00:00.005000Z",
            "time": 1,
            "request": {
                "method": "GET",
                "url": f"{_TARGET}/v4/parcel-inspector?manifestRef={value}",
                "queryString": [{"name": "manifestRef", "value": value}],
            },
            "response": {"status": 200, "content": {
                "mimeType": "application/json",
                "text": json.dumps({"manifest": {"ref": value}}),
            }},
        },
    ]}}), encoding="utf-8")

    passive = _run(har)
    analysis = analyze_passive_candidates(passive)

    assert passive.diagnostics["request_query_reference_count"] == 1
    assert passive.diagnostics["consumer_response_echo_count"] == 1
    assert len(passive.dependency_candidates) == 1
    assert passive.dependency_candidates[0].correlation_kind == "response_to_query"
    link, = passive.interaction_links
    assert link.consumer_location == "request_query_parameter[0]"
    candidate, = analysis.proposals
    assert candidate.family == "multi_session_idor_read"
    assert candidate.reason_codes[0] == "OBSERVED_VALUE_FLOW_CONTEXT_UNRESOLVED"
    assert candidate.lifecycle.semantic_assessment == "unknown"
    assert candidate.resource_relationship.status == "unknown"
    assert candidate.validation_eligible is False
    assert value not in json.dumps(asdict(passive), sort_keys=True)


def test_sensitive_query_parameter_values_are_excluded_from_value_flow(tmp_path):
    value = "Credential-9842"
    har = tmp_path / "sensitive-query-value.har"
    har.write_text(json.dumps({"log": {"version": "1.2", "entries": [
        {
            "startedDateTime": "2026-12-23T12:00:00.000000Z", "time": 1,
            "request": {"method": "POST", "url": f"{_TARGET}/v4/issue"},
            "response": {"status": 201, "content": {
                "mimeType": "application/json", "text": json.dumps({"item": {"id": value}}),
            }},
        },
        {
            "startedDateTime": "2026-12-23T12:00:00.005000Z", "time": 1,
            "request": {
                "method": "GET",
                "url": f"{_TARGET}/v4/inspect?accessToken={value}",
                "queryString": [{"name": "accessToken", "value": value}],
            },
            "response": {"status": 200, "content": {
                "mimeType": "application/json", "text": "{}",
            }},
        },
    ]}}), encoding="utf-8")

    passive = _run(har)

    assert passive.diagnostics["request_query_reference_count"] == 0
    assert passive.interaction_links == ()
    assert value not in json.dumps(asdict(passive), sort_keys=True)


def test_query_value_can_be_read_from_har_url_when_query_string_is_missing(tmp_path):
    value = "DSP-71BC43A2"
    har = tmp_path / "query-url-fallback.har"
    har.write_text(json.dumps({"log": {"version": "1.2", "entries": [
        {
            "startedDateTime": "2026-12-23T12:00:00.000000Z", "time": 1,
            "request": {"method": "POST", "url": f"{_TARGET}/v4/parcel-registry"},
            "response": {"status": 201, "content": {
                "mimeType": "application/json",
                "text": json.dumps({"manifest": {"ref": value}}),
            }},
        },
        {
            "startedDateTime": "2026-12-23T12:00:00.005000Z", "time": 1,
            "request": {
                "method": "GET",
                "url": f"{_TARGET}/v4/parcel-inspector?manifestRef={value}",
            },
            "response": {"status": 200, "content": {
                "mimeType": "application/json", "text": "{}",
            }},
        },
    ]}}), encoding="utf-8")

    passive = _run(har)

    assert passive.diagnostics["request_query_reference_count"] == 1
    assert len(passive.interaction_links) == 1
    assert passive.interaction_links[0].consumer_location == "request_query_parameter[0]"
    assert value not in json.dumps(asdict(passive), sort_keys=True)


def test_export_ticket_value_flow_does_not_infer_authenticated_principals(tmp_path):
    server = ExportTicketServer(("127.0.0.1", 0))
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    entries = []
    try:
        origin = f"http://127.0.0.1:{server.server_port}"
        for method, route in (("POST", "/exports/prepare"),):
            started = datetime.now(timezone.utc)
            with urlopen(Request(origin + route, method=method), timeout=2) as response:
                status = response.status
                body = response.read().decode()
            completed = datetime.now(timezone.utc)
            entries.append((method, origin + route, status, body, started, completed))
        ticket = json.loads(entries[0][3])["handoff"]["ticket"]
        sleep(0.01)
        route = f"/exports/download/{ticket}"
        started = datetime.now(timezone.utc)
        with urlopen(Request(origin + route, method="GET"), timeout=2) as response:
            status = response.status
            body = response.read().decode()
        completed = datetime.now(timezone.utc)
        entries.append(("GET", origin + route, status, body, started, completed))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    path = tmp_path / "export-ticket-workflow.har"
    path.write_text(json.dumps({"log": {"version": "1.2", "entries": [
        {
            "startedDateTime": start.isoformat().replace("+00:00", "Z"),
            "time": (completed - start).total_seconds() * 1000,
            "request": {"method": method, "url": url},
            "response": {"status": status, "content": {
                "mimeType": "application/json", "text": body,
            }},
        }
        for method, url, status, body, start, completed in entries
    ]}}))

    passive = infer_passive_dependencies_from_har(path, origin)
    analysis = analyze_passive_candidates(passive)

    candidate, = analysis.proposals
    assert candidate.family == "multi_session_idor_read"
    assert candidate.reason_codes[0] == "OBSERVED_VALUE_FLOW_CONTEXT_UNRESOLVED"
    assert candidate.lifecycle.semantic_assessment == "unknown"
    assert candidate.resource_relationship.status == "unknown"
    assert candidate.validation_eligible is False
    assert "relationship.resource_identity" in candidate.missing_prerequisites
    assert "relationship.distinct_principals" in candidate.missing_prerequisites
    assert "the shared value identifies a protected application resource" in candidate.missing_semantic_evidence
    assert passive.resource_identity_inferences == ()
    assert ticket not in json.dumps(asdict(passive), sort_keys=True)


def test_millisecond_timestamp_boundary_is_indeterminate(tmp_path):
    value = "item-A62P"
    har = tmp_path / "rounded-boundary.har"
    har.write_text(json.dumps({"log": {"entries": [
        {
            "startedDateTime": "2026-02-01T00:00:00.000Z", "time": 1,
            "request": {"method": "POST", "url": f"{_TARGET}/items/create"},
            "response": {"content": {"mimeType": "application/json",
                                      "text": json.dumps({"item": value})}},
        },
        {
            "startedDateTime": "2026-02-01T00:00:00.001Z", "time": 1,
            "request": {"method": "GET", "url": f"{_TARGET}/items/{value}"},
            "response": {"status": 200},
        },
    ]}}))

    result = _run(har)

    assert result.correlations[0].status == "temporal_order_indeterminate"
    assert result.dependency_candidates == ()


def test_whole_second_timestamp_precision_does_not_prove_one_second_gap(tmp_path):
    value = "item-A62P"
    har = tmp_path / "whole-second-boundary.har"
    har.write_text(json.dumps({"log": {"entries": [
        {
            "startedDateTime": "2026-02-01T00:00:00Z", "time": 1,
            "request": {"method": "POST", "url": f"{_TARGET}/items/create"},
            "response": {"content": {"mimeType": "application/json",
                                      "text": json.dumps({"item": value})}},
        },
        {
            "startedDateTime": "2026-02-01T00:00:01Z", "time": 1,
            "request": {"method": "GET", "url": f"{_TARGET}/items/{value}"},
            "response": {"status": 200},
        },
    ]}}))

    result = _run(har)

    assert result.correlations[0].status == "temporal_order_indeterminate"
    assert result.dependency_candidates == ()


def _capture_authenticated_membership_workflow(
    enforce_workspace_membership, tmp_path, *, omit_read_response_body=True,
):
    server = TenantMembershipIdorServer(
        ("127.0.0.1", 0),
        enforce_workspace_membership=enforce_workspace_membership,
    )
    server.next_record = 100000
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_port}"
    entries = []

    def request(method, route, payload=None, token=None):
        headers = {"Accept": "application/json"}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        if token is not None:
            headers["Authorization"] = f"Session {token}"
        started = datetime.now(timezone.utc)
        timer_started = perf_counter()
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        try:
            connection.request(method, route, body=body, headers=headers)
            response = connection.getresponse()
            response_body = response.read().decode("utf-8")
            status = response.status
            mime_type = response.getheader("Content-Type", "application/json")
        finally:
            connection.close()
        duration_ms = max(0.001, (perf_counter() - timer_started) * 1000)
        entry = {
            "startedDateTime": started.isoformat().replace("+00:00", "Z"),
            "time": duration_ms,
            "request": {"method": method, "url": origin + route,
                        "headers": [{"name": name, "value": value}
                                    for name, value in headers.items()]},
            "response": {"status": status, "content": {
                "mimeType": mime_type, "text": response_body,
            }},
        }
        if payload is not None:
            entry["request"]["postData"] = {
                "mimeType": "application/json",
                "text": json.dumps(payload, separators=(",", ":")),
            }
        entries.append(entry)
        return status, json.loads(response_body)

    try:
        principals = {}
        for role in ("owner", "actor"):
            handle = f"{role}-{secrets.token_hex(6)}"
            passphrase = secrets.token_urlsafe(18)
            status, response = request("POST", "/members", {
                "handle": handle, "passphrase": passphrase,
            })
            assert status == 201
            registered_subject = response["member"]["key"]
            principals[role] = {
                "handle": handle,
                "passphrase": passphrase,
                "registration_subject": registered_subject,
            }

        for role in ("owner", "actor"):
            principal = principals[role]
            status, response = request("POST", "/auth/tokens", {
                "handle": principal["handle"],
                "passphrase": principal["passphrase"],
            })
            assert status == 200
            token = response["session"]["credentials"]["token"]
            authenticated_subject = response["session"]["subject"]["key"]
            assert authenticated_subject == principal["registration_subject"]
            principal["session_token"] = token

        owner = principals["owner"]
        actor = principals["actor"]
        status, created = request(
            "POST", "/workspaces/records", {"caption": "local-test"},
            token=owner["session_token"],
        )
        assert status == 201
        record_key = created["record"]["key"]
        owner_create_finding_id = f"HAR-{len(entries) - 1:04d}"
        sleep(0.02)
        read_status, read_response = request(
            "GET", f"/vault/records/{record_key}", token=actor["session_token"],
        )
        if not enforce_workspace_membership:
            assert read_status == 200
            assert read_response["record"]["key"] == record_key
        else:
            assert read_status == 403
        actor_read_finding_id = f"HAR-{len(entries) - 1:04d}"

        # The in-memory fixture assertions retain the effect result. The HAR
        # omits the final response body so it cannot create a second producer.
        if omit_read_response_body:
            entries[-1]["response"]["content"].pop("text", None)
        path = tmp_path / (
            "membership-secure-control.har" if enforce_workspace_membership
            else "membership-vulnerable-workflow.har"
        )
        path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}))
        passive = infer_passive_dependencies_from_har(path, origin)
        analysis = analyze_passive_candidates(passive)
        serialized = json.dumps(asdict(passive), sort_keys=True)
        private_values = [
            value
            for principal in principals.values()
            for value in (principal["handle"], principal["passphrase"],
                          principal["registration_subject"], principal["session_token"])
        ]
        assert all(json.dumps(value) not in serialized for value in private_values)
        return {
            "read_status": read_status,
            "same_record_read": (
                read_status == 200 and read_response["record"]["key"] == record_key
            ),
            "owner_create_finding_id": owner_create_finding_id,
            "actor_read_finding_id": actor_read_finding_id,
            "passive": passive,
            "analysis": analysis,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_authenticated_cross_principal_context_uses_login_subject_evidence(tmp_path):
    vulnerable = _capture_authenticated_membership_workflow(False, tmp_path)
    secure_control = _capture_authenticated_membership_workflow(True, tmp_path)

    positive_candidate, = vulnerable["analysis"].proposals
    control_candidate, = secure_control["analysis"].proposals
    principal_evidence = vulnerable["passive"].principal_context_evidence
    positive_contexts = {item.principal_ref for item in principal_evidence}

    assert len(positive_contexts) == 2
    assert {item.subject_locations for item in principal_evidence} == {
        ("/session/subject/key",),
    }
    assert {item.authentication_response_finding_ids for item in principal_evidence} == {
        ("HAR-0002",), ("HAR-0003",),
    }
    assert {item.authentication_response_statuses for item in principal_evidence} == {
        (("HAR-0002", 200),), (("HAR-0003", 200),),
    }
    assert {item.authenticated_request_finding_ids for item in principal_evidence} == {
        ("HAR-0004",), ("HAR-0005",),
    }
    assert vulnerable["read_status"] == 200
    assert vulnerable["same_record_read"] is True
    assert positive_candidate.reason_codes[0] == "OBSERVED_CROSS_PRINCIPAL_VALUE_FLOW"
    assert positive_candidate.validation_eligible is False
    assert positive_candidate.resource_relationship.status == "unknown"
    assert vulnerable["passive"].resource_identity_inferences == ()
    positive_context_by_finding_id = {
        item.source_reference: item.principal_ref
        for item in vulnerable["passive"].inventory.observations
    }
    assert (
        positive_context_by_finding_id[vulnerable["owner_create_finding_id"]]
        != positive_context_by_finding_id[vulnerable["actor_read_finding_id"]]
    )
    assert secure_control["read_status"] == 403
    assert secure_control["same_record_read"] is False
    assert control_candidate.reason_codes[0] == "OBSERVED_CROSS_PRINCIPAL_VALUE_FLOW"
    assert control_candidate.validation_eligible is False
    assert secure_control["passive"].resource_identity_inferences == ()
    assert vulnerable["owner_create_finding_id"] != vulnerable["actor_read_finding_id"]


def test_resource_identity_is_inferred_from_structural_and_workflow_signals(tmp_path):
    result = _capture_authenticated_membership_workflow(
        False, tmp_path, omit_read_response_body=False,
    )
    passive = result["passive"]
    candidate, = result["analysis"].proposals
    (inference,) = passive.resource_identity_inferences

    assert result["same_record_read"] is True
    assert passive.correlations[0].status == "ambiguous_multiple_producers"
    assert passive.dependency_candidates == ()
    assert inference.status == "inferred"
    assert inference.create_response_location == "response_json:/record/key"
    assert inference.read_response_location == "response_json:/record/key"
    assert inference.resource_collection_segment == "records"
    assert "same_value_in_create_response" in inference.supporting_signals
    assert "same_value_in_read_request_path" in inference.supporting_signals
    assert "same_value_in_read_response" in inference.supporting_signals
    assert "matching_response_json_pointer" in inference.supporting_signals
    assert "post_to_get_same_named_resource_collection" in inference.supporting_signals
    assert candidate.reason_codes[0] == "INFERRED_CROSS_PRINCIPAL_RESOURCE_RELATIONSHIP"
    assert candidate.resource_relationship.status == "inferred"
    assert candidate.lifecycle.semantic_assessment == "unknown"
    assert "relationship.resource_identity_confirmation" in candidate.missing_prerequisites
    assert "relationship.authorization_boundary" in candidate.missing_prerequisites
    assert candidate.validation_eligible is False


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
            "startedDateTime": "2026-02-01T00:00:00.000000Z", "time": 1,
            "request": {"method": "POST", "url": f"{_TARGET}/items/create"},
            "response": {"content": {"mimeType": "application/json",
                                      "text": json.dumps({"value": matched})}},
        },
        {
            "startedDateTime": "2026-02-01T00:00:01.000000Z", "time": 1,
            "request": {"method": "GET", "url": f"{_TARGET}/items/{matched}"},
            "response": {"status": 200},
        },
        {
            "startedDateTime": "2026-02-01T00:00:02.000000Z", "time": 1,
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
            "startedDateTime": "2026-02-01T00:00:00.000000Z", "time": 1,
            "request": {"method": "POST", "url": f"{_TARGET}/auth/start"},
            "response": {"content": {"mimeType": "application/json",
                                      "text": json.dumps({"access_token": token})}},
        },
        {
            "startedDateTime": "2026-02-01T00:00:01.000000Z", "time": 1,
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
                "startedDateTime": "2026-02-01T00:00:00.000000Z", "time": 1,
                "request": {"method": "POST", "url": f"{_TARGET}/work/start"},
                "response": {"content": {"mimeType": "application/json",
                                          "text": json.dumps(response)}},
            },
            {
                "startedDateTime": "2026-02-01T00:00:01.000000Z", "time": 1,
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
