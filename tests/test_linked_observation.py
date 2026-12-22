import json

from config.scope import ScopeContract
from web_chain_cli.candidate_tests import generate_candidate_tests, parse_candidate_test_response
from web_chain_cli.linked_observation import build_linked_chain_observation


def test_linked_projection_redacts_values_and_keeps_request_response_pairing():
    report = {
        "chains_confirmed": [{
            "status": "confirmed",
            "chain_type": "mass_assignment_to_admin",
            "principal_context": {"principal_role": "admin", "email": "private@example.test"},
            "steps": [
                {"method": "POST", "path": "/api/Users",
                 "headers": {"Content-Type": "application/json"},
                 "body": {"email": "private@example.test", "password": "TopSecret123",
                          "role": "admin"},
                 "expect": {"status_in": [201], "json_equals": {"data.role": "admin"}}},
                {"method": "GET", "path": "/api/Users",
                 "headers": {"Authorization": "Bearer real-token-value"},
                 "body": None,
                 "expect": {"status": 200, "body_differs_from_unauthenticated": True}},
            ],
            "evidence": [
                {"method": "POST", "url": "http://127.0.0.1:3000/api/Users", "status_code": 201,
                 "ok": True, "assertions": [{"name": "json_equals", "passed": True,
                                                "strength": "strong"}],
                 "body_preview": "private@example.test TopSecret123"},
                {"method": "GET", "url": "http://127.0.0.1:3000/api/Users", "status_code": 401,
                 "ok": True, "baseline": True},
                {"method": "GET", "url": "http://127.0.0.1:3000/api/Users", "status_code": 200,
                 "ok": True, "confirmation_assertions": [
                     {"name": "body_differs_from_unauthenticated", "passed": True,
                      "strength": "strong"}]},
            ],
        }]
    }
    evidence, records = build_linked_chain_observation(
        report, dataset_id="linked-fixture", source_report_sha256="a" * 64,
    )

    assert len(records) == 2
    assert evidence["records"][0]["record_id"] == records[0]["record_id"]
    first = json.loads(records[0]["evidence_spans"]["E01_linked_request_principal_response"])
    assert first["request"]["method"] == "POST"
    assert first["request"]["safe_body_values"] == {
        "email": "<redacted>", "password": "<redacted>", "role": "admin",
    }
    assert first["observed_responses"][0]["status"] == 201
    assert first["observed_responses"][0]["assertions"][0]["passed"] is True
    assert first["expected_assertions"]["json_equals"] == {"data.role": "admin"}

    second = json.loads(records[1]["evidence_spans"]["E02_linked_request_principal_response"])
    assert [row["status"] for row in second["observed_responses"]] == [401, 200]
    assert second["observed_responses"][0]["baseline"] is True
    assert second["principal_context"]["request_principal_role"] == "admin"
    serialized = json.dumps({"evidence": evidence, "records": records})
    assert "TopSecret123" not in serialized
    assert "private@example.test" not in serialized
    assert "real-token-value" not in serialized

    captured = []

    def client(prompt, **kwargs):
        captured.append((prompt, kwargs))
        return '{"candidates": []}'

    generated = generate_candidate_tests(
        records, evidence, base_url="http://127.0.0.1:3000", llm_client=client, model="fixture",
    )
    assert generated["status"] == "generated"
    assert generated["run"]["prompt_version"] == "candidate_test_v12"
    assert records[0]["record_id"] in captured[0][0]
    assert "Response-only object ownership mismatch" in captured[0][0]
    assert "response owner field" in captured[0][0]
    assert "object must use an assertion name as its key" in captured[0][0]
    assert "mappings for values returned by earlier steps" in captured[0][0]
    assert "fresh_email:owner" in captured[0][0]
    assert "authentication.bid" in captured[0][0]
    assert "literal basket" in captured[0][0]
    assert "fresh_email:other" in captured[0][0]
    assert "fresh_message:review" in captured[0][0]
    assert "json_array_contains" in captured[0][0]
    assert "extract" in captured[0][1]["response_schema"]["properties"]["candidates"]["items"]["properties"]["validation_recipe"]["properties"]["steps"]["items"]["properties"]
    assert "TopSecret123" not in captured[0][0]
    assert "private@example.test" not in captured[0][0]


def test_linked_projection_rejects_unmatched_response_observations():
    report = {
        "chains_confirmed": [{
            "status": "confirmed", "steps": [{"method": "GET", "path": "/api/users",
                                                   "headers": {}, "body": None, "expect": {"status": 200}}],
            "evidence": [{"method": "POST", "url": "/api/users", "status_code": 201}],
        }]
    }
    try:
        build_linked_chain_observation(report)
    except ValueError as exc:
        assert "no method/path-matched response" in str(exc)
    else:
        raise AssertionError("unmatched response must not be treated as linked evidence")


def test_linked_projection_keeps_response_json_paths_without_values():
    private_body = {
        "authentication": {"token": "secret-token-value", "bid": 9876},
        "data": {"id": 4321, "email": "private@example.test"},
    }
    report = {
        "chains_confirmed": [{
            "status": "confirmed",
            "steps": [{"method": "POST", "path": "/rest/user/login",
                       "headers": {}, "body": None, "expect": {"status": 200}}],
            "evidence": [{"method": "POST", "url": "/rest/user/login",
                          "status_code": 200, "ok": True,
                          "body_preview": json.dumps(private_body)}],
        }]
    }
    _, records = build_linked_chain_observation(report, dataset_id="response-shape-fixture")
    linked = json.loads(records[0]["evidence_spans"]["E01_linked_request_principal_response"])
    paths = linked["observed_responses"][0]["response_json_paths"]
    assert "authentication.token" in paths
    assert "authentication.bid" in paths
    assert "data.id" in paths
    serialized = json.dumps(records)
    for private_value in ("secret-token-value", "9876", "4321", "private@example.test"):
        assert private_value not in serialized


def test_linked_projection_surfaces_correlated_actor_output_mismatch_without_identities():
    actor = "disposable-customer@example.test"
    forged_author = "jim@example.test"
    marker = "Authorized discovery test marker-7; safe to remove"
    report = {
        "chains_confirmed": [{
            "status": "confirmed",
            "principal_context": {"principal_role": "customer", "email": actor},
            "steps": [
                {"method": "PUT", "path": "/rest/products/1/reviews",
                 "headers": {"Authorization": "Bearer secret"},
                 "body": {"author": forged_author, "message": marker},
                 "expect": {"status_in": [200, 201]}},
                {"method": "GET", "path": "/rest/products/1/reviews",
                 "headers": {}, "body": None, "expect": {"status": 200,
                     "json_array_contains": {"path": "data", "match": {
                         "author": forged_author, "message": marker,
                     }}}},
            ],
            "evidence": [
                {"method": "PUT", "url": "/rest/products/1/reviews", "status_code": 201,
                 "ok": True},
                {"method": "GET", "url": "/rest/products/1/reviews", "status_code": 200,
                 "ok": True, "body_preview": json.dumps({"data": [
                     {"author": "other@example.test", "message": "unrelated review"},
                     {"author": forged_author, "message": marker},
                 ]})},
            ],
        }]
    }

    evidence, records = build_linked_chain_observation(report, dataset_id="forged-review-fixture")
    put = json.loads(records[0]["evidence_spans"]["E01_linked_request_principal_response"])
    get = json.loads(records[1]["evidence_spans"]["E02_linked_request_principal_response"])
    response = get["observed_responses"][0]

    assert put["identity_fields_in_request"]["author"].startswith("identity:")
    assert put["request"]["identity_fields"]["author"].startswith("identity:")
    assert get["actor_identity"].startswith("identity:")
    assert get["principal_context"]["principal_identity"].startswith("identity:")
    assert get["identity_fields_in_response"]["author"].startswith("identity:")
    assert response["identity_fields_in_response"]["author"].startswith("identity:")
    assert (get["identity_fields_in_response"]["author"]
            == response["identity_fields_in_response"]["author"])
    assert get["identity_fields_in_response"]["author"] != get["actor_identity"]
    assert get["actor_output_mismatch"] is True
    assert response["actor_output_mismatch"] is True
    assert get["expected_assertions"]["json_array_contains"] == {
        "path": "data", "match": {"author": "<redacted>", "message": "<redacted>"},
    }
    serialized = json.dumps({"evidence": evidence, "records": records})
    for private_value in (actor, forged_author, marker, "other@example.test", "secret"):
        assert private_value not in serialized


def test_linked_records_can_be_cited_as_candidate_evidence():
    report = {
        "chains_confirmed": [{
            "status": "confirmed", "principal_context": {"principal_role": "admin"},
            "steps": [{"method": "POST", "path": "/api/Users",
                       "headers": {"Content-Type": "application/json"},
                       "body": {"email": "private@example.test", "password": "secret",
                                "role": "admin"},
                       "expect": {"status_in": [201],
                                  "json_equals": {"data.role": "admin"}}}],
            "evidence": [{"method": "POST", "url": "/api/Users", "status_code": 201,
                          "ok": True, "assertions": [
                              {"name": "json_equals", "passed": True, "strength": "strong"}]}],
        }]
    }
    evidence, records = build_linked_chain_observation(report, dataset_id="linked-parser-fixture")
    record = records[0]
    candidate = {
        "claim": "POST /api/Users accepts role admin and returns data.role admin",
        "capability_proposed": {"object_type": "account", "identity": "", "name": "admin_role"},
        "supporting_evidence_ids": [record["record_id"]],
        "evidence_refs": [{"record_id": record["record_id"],
                           "refs": list(record["evidence_spans"])}],
        "motivating_rationale": "The linked request and passed response assertion agree on data.role.",
        "missing_evidence": [],
        "validation_recipe": {
            "steps": [{"step_id": "S1", "method": "POST", "path": "/api/Users",
                       "headers": {"Content-Type": "application/json"}, "params": None,
                       "body": {"email": "{{email}}", "password": "{{password}}", "role": "admin"},
                       "body_format": "json", "expect": {"status_in": [201]},
                       "confirm": {"json_equals": {"data.role": "admin"}}}],
            "confirm_if": "The response reports data.role as admin.",
            "refute_if": "The response reports a non-admin role.",
        },
    }
    result = parse_candidate_test_response(
        json.dumps({"candidates": [candidate]}), records, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )[0]
    assert result["supporting_evidence_ids"] == [record["record_id"]]
    assert result["recipe_complete"] is True
    assert result["recipe_strength"] == "strong"
    assert result["review_gate"]["recipe_ready_for_validation_review"] is True
