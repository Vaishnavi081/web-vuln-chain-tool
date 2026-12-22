import json

import pytest

from config.scope import ScopeContract
from web_chain_cli.annotation_eval import digest
from web_chain_cli.annotation_generator import build_annotation_evidence_bundle
from web_chain_cli.candidate_tests import (
    REVIEW_TIER_POLICY_VERSION, evaluate_candidate_test_structure, generate_candidate_tests,
    parse_candidate_test_response,
)
from web_chain_cli.candidate_execution import candidate_to_hypothesis, prepare_tier_a_auto_approval
from web_chain_cli.candidate_replay import replay_saved_candidate_response


def bundle():
    findings = [{
        "finding_id": "F-022", "type": "discovered_endpoint", "primary_class": "configuration",
        "value": "http://127.0.0.1:3000/rest/user/login",
        "detail": {"method": "POST", "reference_kind": "script_request",
                   "discovered_from": "http://127.0.0.1:3000/main.js",
                   "body_preview": "private response text"},
    }]
    evidence, prepared = build_annotation_evidence_bundle(findings, "candidate-test-fixture")
    return evidence, prepared


def candidate(*, path="/rest/user/login", citations=None):
    citations = citations or [{"record_id": "F-022", "refs": ["E01_route", "E02_declared_method"]}]
    return {
        "class": "mass_assignment_privilege",
        "claim": "A registration request can set an administrative role",
        "capability_proposed": {"object_type": "account", "identity": "", "name": "admin_role"},
        "supporting_evidence_ids": ["F-022"], "evidence_refs": citations,
        "motivating_rationale": "The route is declared as a POST request by the saved client code.",
        "missing_evidence": ["Whether the server accepts a role field", "The resulting account role"],
        "validation_recipe": {
            "steps": [{"step_id": "S1", "method": "POST", "path": path,
                       "headers": {"Content-Type": "application/json"}, "params": None,
                       "body": {"email": "{{email}}", "password": "{{password}}", "role": "admin"},
                       "body_format": "json", "expect": {"status_in": [200, 201]},
                       "confirm": {"json_equals": {"data.role": "admin"}}}],
            "confirm_if": "The response reports that the created account role is admin.",
            "refute_if": "The server explicitly rejects the role field or returns a non-admin role.",
        },
    }


def basket_candidate(*, basket_path="/rest/basket/{{owner_basket_id}}"):
    item = candidate()
    item["class"] = "basket_idor"
    item["claim"] = "The authenticated actor can read the owner's basket."
    item["missing_evidence"] = []
    item["validation_recipe"] = {
        "steps": [
            {"step_id": "S1", "method": "POST", "path": "/api/Users",
             "headers": None, "params": None,
             "body": {"email": "{{fresh_email:owner}}",
                      "password": "{{fresh_password:owner}}",
                      "repeatPassword": "{{fresh_password:owner}}"},
             "body_format": "json", "expect": {"status": 201}, "confirm": None,
             "extract": {"owner_user_id": "data.id"}},
            {"step_id": "S2", "method": "POST", "path": "/rest/user/login",
             "headers": None, "params": None,
             "body": {"email": "{{fresh_email:owner}}",
                      "password": "{{fresh_password:owner}}"},
             "body_format": "json", "expect": {"status": 200}, "confirm": None,
             "extract": {"owner_basket_id": "authentication.bid"}},
            {"step_id": "S3", "method": "POST", "path": "/api/Users",
             "headers": None, "params": None,
             "body": {"email": "{{fresh_email:actor}}",
                      "password": "{{fresh_password:actor}}",
                      "repeatPassword": "{{fresh_password:actor}}"},
             "body_format": "json", "expect": {"status": 201}, "confirm": None,
             "extract": {"actor_user_id": "data.id"}},
            {"step_id": "S4", "method": "POST", "path": "/rest/user/login",
             "headers": None, "params": None,
             "body": {"email": "{{fresh_email:actor}}",
                      "password": "{{fresh_password:actor}}"},
             "body_format": "json", "expect": {"status": 200}, "confirm": None,
             "extract": {"actor_token": "authentication.token"}},
            {"step_id": "S5", "method": "GET", "path": basket_path,
             "headers": {"Authorization": "Bearer {{actor_token}}"},
             "params": None, "body": None, "body_format": None,
             "expect": {"status": 200},
             "confirm": {"json_equals": {"data.UserId": "{{owner_user_id}}"},
                         "json_not_equals": {"data.UserId": "{{actor_user_id}}"}}},
        ],
        "confirm_if": "The basket owner matches the owner account and differs from the actor.",
        "refute_if": "The basket owner does not match the owner account.",
    }
    return item


def forged_review_candidate():
    item = candidate()
    item["class"] = "cross_account_identity_write"
    item["claim"] = "The authenticated customer can create a review with another user's author identity."
    item["missing_evidence"] = []
    item["validation_recipe"] = {
        "steps": [
            {"step_id": "S1", "method": "POST", "path": "/api/Users",
             "headers": None, "params": None,
             "body": {"email": "{{fresh_email:actor}}",
                      "password": "{{fresh_password:actor}}",
                      "repeatPassword": "{{fresh_password:actor}}"},
             "body_format": "json", "expect": {"status": 201}, "confirm": None},
            {"step_id": "S2", "method": "POST", "path": "/rest/user/login",
             "headers": None, "params": None,
             "body": {"email": "{{fresh_email:actor}}",
                      "password": "{{fresh_password:actor}}"},
             "body_format": "json", "expect": {"status": 200}, "confirm": None,
             "extract": {"actor_token": "authentication.token"}},
            {"step_id": "S3", "method": "POST", "path": "/api/Users",
             "headers": None, "params": None,
             "body": {"email": "{{fresh_email:other}}",
                      "password": "{{fresh_password:other}}",
                      "repeatPassword": "{{fresh_password:other}}"},
             "body_format": "json", "expect": {"status": 201}, "confirm": None,
             "extract": {"other_identity": "data.email"}},
            {"step_id": "S4", "method": "PUT", "path": "/rest/products/1/reviews",
             "headers": {"Authorization": "Bearer {{actor_token}}"},
             "params": None,
             "body": {"author": "{{other_identity}}", "message": "{{fresh_value:marker}}"},
             "body_format": "json", "expect": {"status_in": [200, 201]}, "confirm": None},
            {"step_id": "S5", "method": "GET", "path": "/rest/products/1/reviews",
             "headers": {"Authorization": "Bearer {{actor_token}}"},
             "params": None, "body": None, "body_format": None,
             "expect": {"status": 200},
             "confirm": {"json_array_contains": {"path": "data", "match": {
                 "author": "{{other_identity}}", "message": "{{fresh_value:marker}}",
             }}},
            },
        ],
        "confirm_if": "The review list contains the unique marker with the other account as author.",
        "refute_if": "The review list does not contain that author and marker pair.",
    }
    return item


def two_record_bundle():
    findings = [{
        "finding_id": "F-022", "type": "discovered_endpoint", "primary_class": "configuration",
        "value": "http://127.0.0.1:3000/rest/user/login",
        "detail": {"method": "POST", "reference_kind": "script_request",
                   "discovered_from": "http://127.0.0.1:3000/main.js"},
    }, {
        "finding_id": "F-023", "type": "discovered_endpoint", "primary_class": "configuration",
        "value": "http://127.0.0.1:3000/rest/user/profile",
        "detail": {"method": "GET", "reference_kind": "script_request",
                   "discovered_from": "http://127.0.0.1:3000/main.js"},
    }]
    return build_annotation_evidence_bundle(findings, "candidate-partial-citation-fixture")


def test_candidate_parser_derives_review_and_scope_state_locally():
    evidence, findings = bundle()
    result = parse_candidate_test_response(
        json.dumps({"candidates": [candidate()]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )
    item = result[0]
    assert item["candidate_id"].startswith("CT-")
    assert item["recipe_complete"] is True
    assert item["recipe_scoped"] is True
    assert item["recipe_strength"] == "strong"
    assert item["review_tier"] == "B"
    assert "reviewer_input_required" in item["review_tier_reasons"]
    assert not any(reason.startswith("unbound_recipe_variables:")
                   for reason in item["review_tier_reasons"])
    assert item["review_gate"] == {
        "triage_available": True,
        "review_tier": "B",
        "recipe_ready_for_validation_review": True,
        "required_action": "review_recipe",
        "issue_codes": [],
    }
    assert item["review_status"] == "unreviewed"
    assert item["review_metadata"] == {"reviewer": None, "reviewed_at": None, "decision": None}
    assert item["validation_outcome"] == "not_validated"
    assert item["class"] == "mass_assignment_privilege"


def test_candidate_parser_rejects_missing_or_unknown_class_even_in_partial_mode():
    evidence, findings = bundle()
    item = candidate()
    item.pop("class")
    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
        allow_partial=True,
    )
    assert result["candidates"] == []
    assert result["rejected_candidate_diagnostics"][0]["reason"] == (
        "candidate contains missing or unexpected fields"
    )

    item["class"] = "juice_shop_basket"
    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
        allow_partial=True,
    )
    assert result["candidates"] == []
    assert result["rejected_candidate_diagnostics"][0]["reason"] == (
        "candidate class is not in the supported class set"
    )


def test_candidate_parser_accepts_specific_array_membership_confirmation():
    evidence, findings = bundle()
    item = candidate()
    item["validation_recipe"]["steps"][0]["confirm"] = {
        "json_array_contains": {"path": "data", "match": {
            "author": "{{other_identity}}", "message": "{{unique_message}}",
        }}
    }
    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )[0]
    assert result["recipe_complete"] is True
    assert result["recipe_strength"] == "strong"
    assert result["review_gate"]["recipe_ready_for_validation_review"] is True


def test_candidate_parser_accepts_bounded_response_extraction():
    evidence, findings = bundle()
    item = candidate()
    item["validation_recipe"]["steps"][0]["extract"] = {
        "actor_token": "authentication.token", "actor_user_id": "data.id",
    }
    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )[0]
    assert result["recipe_complete"] is True
    assert result["validation_recipe"]["steps"][0]["extract"] == item["validation_recipe"]["steps"][0]["extract"]


def test_candidate_parser_rejects_malformed_response_extraction():
    evidence, findings = bundle()
    item = candidate()
    item["validation_recipe"]["steps"][0]["extract"] = {"actor_token": "authentication.token?x"}
    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )[0]
    assert result["recipe_complete"] is False
    assert "step_1_extract_invalid" in result["recipe_issues"]


def test_candidate_out_of_scope_recipe_is_retained_but_blocked():
    evidence, findings = bundle()
    result = parse_candidate_test_response(
        json.dumps({"candidates": [candidate(path="https://outside.invalid/admin")]}),
        findings, evidence, ScopeContract.for_target("http://127.0.0.1:3000"),
        "http://127.0.0.1:3000",
    )
    assert result[0]["recipe_scoped"] is False
    assert result[0]["review_gate"]["triage_available"] is True
    assert result[0]["review_gate"]["recipe_ready_for_validation_review"] is False
    assert result[0]["review_gate"]["required_action"] == "reject_candidate"
    assert "recipe_not_fully_in_scope" in result[0]["recipe_issues"]
    assert result[0]["review_tier"] == "C"


def test_incomplete_step_fields_do_not_become_out_of_scope():
    evidence, findings = bundle()
    item = candidate()
    setup_step = dict(item["validation_recipe"]["steps"][0])
    setup_step["step_id"] = "S0"
    setup_step.pop("confirm")
    item["validation_recipe"]["steps"].insert(0, setup_step)
    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )[0]
    assert result["recipe_complete"] is False
    assert result["recipe_scoped"] is True
    assert "recipe_not_fully_in_scope" not in result["recipe_issues"]
    assert result["review_tier"] == "B"


def test_candidate_without_gaps_or_unbound_values_is_tier_a():
    evidence, findings = bundle()
    item = candidate()
    item["missing_evidence"] = []
    item["validation_recipe"]["steps"] = [{
        "step_id": "S1", "method": "GET", "path": "/rest/user/login",
        "headers": None, "params": None, "body": None, "body_format": None,
        "expect": {"status_in": [200]},
        "confirm": {"json_equals": {"data.role": "admin"}},
    }]
    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )[0]
    assert result["review_tier"] == "A"
    assert result["review_tier_reasons"] == [
        "strong_in_scope_recipe_with_bound_variables_and_no_declared_gaps"
    ]
    assert result["review_gate"]["recipe_ready_for_validation_review"] is True


def test_partial_citation_keeps_valid_candidate_and_only_cited_support():
    evidence, findings = two_record_bundle()
    item = basket_candidate()
    item["supporting_evidence_ids"] = ["F-022", "F-023"]
    item["evidence_refs"] = [{"record_id": "F-022", "refs": ["E01_route"]}]

    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
        allow_partial=True,
    )

    assert result["response_candidate_count"] == 1
    assert len(result["candidates"]) == 1
    accepted = result["candidates"][0]
    assert accepted["supporting_evidence_ids"] == ["F-022"]
    assert accepted["citation_coverage"] == {
        "declared_support_count": 2,
        "cited_support_count": 1,
        "uncited_supporting_ids": ["F-023"],
        "complete": False,
    }
    assert "uncited_supporting_evidence" in accepted["evidence_issues"]
    assert result["partial_candidate_diagnostics"][0]["reason"] == "uncited_supporting_evidence"


def test_all_unknown_citations_reject_candidate_in_partial_mode():
    evidence, findings = bundle()
    item = candidate(citations=[{"record_id": "F-022", "refs": ["E99_unknown"]}])

    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
        allow_partial=True,
    )

    assert result["candidates"] == []
    assert result["rejected_candidate_diagnostics"][0]["candidate_index"] == 1
    assert result["rejected_candidate_diagnostics"][0]["reason"] == "candidate cites an unknown evidence span"


def test_partial_citation_cannot_pass_tier_a_approval():
    evidence, findings = two_record_bundle()
    item = basket_candidate()
    item["supporting_evidence_ids"] = ["F-022", "F-023"]
    item["evidence_refs"] = [{"record_id": "F-022", "refs": ["E01_route"]}]
    parsed = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
        allow_partial=True,
    )["candidates"][0]
    hypothesis = candidate_to_hypothesis(parsed)
    events = []

    assert parsed["review_tier"] != "A"
    assert parsed["review_gate"]["recipe_ready_for_validation_review"] is False
    assert prepare_tier_a_auto_approval(
        parsed, hypothesis, "http://127.0.0.1:3000",
        ScopeContract.for_target("http://127.0.0.1:3000"),
        REVIEW_TIER_POLICY_VERSION, events,
    ) is False
    assert events == []


def test_saved_candidate_response_replay_is_deterministic():
    evidence, findings = bundle()
    evidence_input = {
        "dataset_id": evidence["dataset_id"],
        "target_origin": "http://127.0.0.1:3000",
        "evidence": evidence,
        "findings": findings,
    }
    saved_response = json.dumps({"candidates": [basket_candidate()]})

    first = replay_saved_candidate_response(saved_response, evidence_input)
    second = replay_saved_candidate_response(saved_response, evidence_input)

    assert first == second


def test_candidate_with_uncalibrated_confirmation_shape_is_tier_b():
    evidence, findings = bundle()
    item = candidate()
    item["missing_evidence"] = []
    step = item["validation_recipe"]["steps"][0]
    step["body"] = None
    step["confirm"] = {"json_array_contains": {
        "path": "data", "match": {"author": "customer@example.invalid"},
    }}
    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )[0]
    assert result["recipe_complete"] is True
    assert result["review_tier"] == "B"
    assert "confirmation_shape_not_calibrated" in result["review_tier_reasons"]


def test_candidate_with_reviewer_supplied_setup_values_counts_as_tier_b():
    evidence, findings = bundle()
    captured = []

    def client(prompt, **kwargs):
        captured.append(kwargs)
        return json.dumps({"candidates": [candidate()]})

    result = generate_candidate_tests(
        findings, evidence, base_url="http://127.0.0.1:3000",
        llm_client=client, model="fixture",
    )
    assert result["review_tier_counts"] == {"A": 0, "B": 1, "C": 0}
    assert result["tier_a_rate"] == 0
    assert result["candidates"][0]["review_gate"]["recipe_ready_for_validation_review"] is True
    assert result["candidates"][0]["review_tier"] == "B"


def test_candidate_with_unbound_dependency_is_flagged_before_review():
    evidence, findings = bundle()
    item = candidate()
    step = item["validation_recipe"]["steps"][0]
    step["path"] = "/rest/basket/{{owner_basket_id}}"
    step["headers"] = {"Authorization": "Bearer {{actor_token}}"}
    step["confirm"] = {"json_equals": {"data.UserId": "{{owner_user_id}}"}}
    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )[0]
    assert result["review_tier"] == "B"
    assert result["review_gate"]["recipe_ready_for_validation_review"] is False
    assert result["review_gate"]["required_action"] == "strengthen_recipe"
    assert any(issue.startswith("unbound_recipe_variables:")
               for issue in result["review_gate"]["issue_codes"])


def test_candidate_audit_uses_route_neutral_contract_checks():
    evidence, findings = bundle()
    item = basket_candidate(basket_path="/objects/1")
    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )[0]

    assert result["recipe_complete"] is True
    assert result["review_tier"] == "A"
    assert result["review_gate"]["recipe_ready_for_validation_review"] is True


def test_two_account_basket_recipe_can_be_tier_a_with_generated_credentials():
    evidence, findings = bundle()
    result = parse_candidate_test_response(
        json.dumps({"candidates": [basket_candidate()]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )[0]

    assert result["recipe_complete"] is True
    assert result["review_tier"] == "A"
    assert result["review_gate"]["recipe_ready_for_validation_review"] is True


def test_runner_generated_identity_statement_is_not_missing_evidence():
    evidence, findings = bundle()
    item = basket_candidate()
    item["missing_evidence"] = [
        "The exact identity values for the actor and the owner are managed internally by the runner. No external identifiers are needed."
    ]
    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )[0]

    assert result["missing_evidence"] == []
    assert result["review_tier"] == "A"


def test_forged_review_write_recipe_with_extracted_other_identity_is_tier_a():
    evidence, findings = bundle()
    result = parse_candidate_test_response(
        json.dumps({"candidates": [forged_review_candidate()]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )[0]

    assert result["recipe_complete"] is True
    assert result["review_tier"] == "A"
    assert result["review_gate"]["recipe_ready_for_validation_review"] is True


def test_forged_review_recipe_without_identity_links_is_blocked():
    evidence, findings = bundle()
    item = forged_review_candidate()
    item["validation_recipe"]["steps"][1].pop("extract")
    item["validation_recipe"]["steps"][2].pop("extract")
    item["validation_recipe"]["steps"][3]["body"]["message"] = "test_message"
    item["validation_recipe"]["steps"][4]["confirm"] = {
        "json_equals": {"data.3.author": "{{other_identity}}"},
    }
    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )[0]

    assert result["recipe_complete"] is False
    assert result["review_gate"]["recipe_ready_for_validation_review"] is False
    assert "step_4_unbound_recipe_variables" in result["recipe_issues"]
    assert "step_5_unbound_recipe_variables" in result["recipe_issues"]
    assert any(reason.startswith("unbound_recipe_variables:actor_token")
               for reason in result["review_tier_reasons"])


def test_candidate_with_saved_literal_credentials_is_tier_c():
    evidence, findings = bundle()
    item = candidate()
    item["missing_evidence"] = []
    item["validation_recipe"]["steps"][0]["body"] = {
        "email": "saved@example.invalid", "password": "saved-password", "role": "admin",
    }
    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )[0]
    assert result["review_tier"] == "C"
    assert "static_credential_value_present" in result["review_tier_reasons"]
    assert result["review_gate"]["recipe_ready_for_validation_review"] is False
    assert result["review_gate"]["required_action"] == "reject_candidate"


def test_candidate_rejects_unknown_evidence_references():
    evidence, findings = bundle()
    item = candidate(citations=[{"record_id": "F-022", "refs": ["E99"]}])
    with pytest.raises(ValueError, match="unknown evidence span"):
        parse_candidate_test_response(
            json.dumps({"candidates": [item]}), findings, evidence,
            ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
        )


def test_candidate_flags_unlinked_status_context_without_claiming_contradiction():
    evidence, findings = bundle()
    # The route-only fixture normally lacks an observed status. Add a recorded
    # status but no request/principal context, so the parser must warn rather
    # than call the candidate definitively contradictory.
    evidence["records"][0]["evidence"]["E03_status"] = "201"
    findings[0]["evidence_spans"]["E03_status"] = "201"
    item = candidate()
    item["claim"] = "GET /rest/user/login returns 401 without credentials"
    item["validation_recipe"]["confirm_if"] = "The response status is 401 without credentials."
    result = parse_candidate_test_response(
        json.dumps({"candidates": [item]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )[0]
    assert result["evidence_issues"] == ["status_context_unlinked"]
    assert result["review_gate"]["triage_available"] is True
    assert result["review_gate"]["recipe_ready_for_validation_review"] is False
    assert "status_context_unlinked" in result["review_gate"]["issue_codes"]


def test_candidate_prompt_receives_only_cited_safe_finding_evidence():
    evidence, findings = bundle()
    captured = []

    def client(prompt, **kwargs):
        captured.append((prompt, kwargs))
        return '{"candidates": []}'

    result = generate_candidate_tests(
        findings, evidence, base_url="http://127.0.0.1:3000", llm_client=client, model="fixture",
    )
    assert result["status"] == "generated" and result["candidate_count"] == 0
    assert result["run"]["review_tier_policy_version"] == REVIEW_TIER_POLICY_VERSION
    assert result["review_tier_counts"] == {"A": 0, "B": 0, "C": 0}
    assert result["tier_a_rate"] is None
    assert "private response text" not in captured[0][0]
    assert "script_request" in captured[0][0]
    assert "explicitly supplied application profile" in captured[0][0]
    assert "common vulnerability pattern alone" in captured[0][0]
    assert "/rest/basket" not in captured[0][0]
    assert "/api/Users" not in captured[0][0]
    assert "do not guess it" in captured[0][0]
    assert "Do not contact any target" in captured[0][1]["system"]
    assert "Do not infer an exploit chain" not in captured[0][1]["system"]
    assert captured[0][1]["retries"] == 0
    assert captured[0][1]["response_schema"]


def test_candidate_provider_error_is_diagnosable_without_exposing_keys():
    evidence, findings = bundle()

    def failing_client(prompt, **kwargs):
        raise RuntimeError(
            "Gemini API error (403): invalid api_key=fixture-inline-secret "
            "https://provider.invalid/path?key=fixture-secret-do-not-log"
        )

    result = generate_candidate_tests(
        findings, evidence, base_url="http://127.0.0.1:3000", llm_client=failing_client,
    )
    detail = result["generation_error_details"][0]
    assert result["status"] == "failed"
    assert detail["category"] == "authentication_or_permission"
    assert detail["http_status"] == 403
    assert "fixture-inline-secret" not in detail["message"]
    assert "provider.invalid" not in detail["message"]
    assert "fixture-secret-do-not-log" not in detail["message"]
    assert "<url>" in detail["message"]


def test_candidate_recipe_parse_failure_saves_shape_only_diagnostic():
    evidence, findings = bundle()
    raw = json.dumps({
        "candidates": [{
            "validation_recipe": {"steps": [], "confirm_if": "effect", "extra": "discard"},
        }],
    })
    result = generate_candidate_tests(
        findings, evidence, base_url="http://127.0.0.1:3000",
        llm_client=lambda prompt, **kwargs: raw,
    )
    diagnostic = result["response_diagnostic"]
    assert result["status"] == "failed"
    assert diagnostic["valid_json"] is True
    assert diagnostic["candidate_count"] == 1
    assert diagnostic["candidate_shapes"][0]["recipe_missing_fields"] == ["refute_if"]
    assert diagnostic["candidate_shapes"][0]["recipe_unexpected_fields"] == ["extra"]
    assert raw not in json.dumps(diagnostic)


def test_candidate_structural_evaluator_does_not_claim_correctness():
    evidence, findings = bundle()
    proposals = parse_candidate_test_response(
        json.dumps({"candidates": [candidate()]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )
    result = evaluate_candidate_test_structure({
        "schema_version": 1, "dataset_id": evidence["dataset_id"],
        "evidence_sha256": digest(evidence), "candidates": proposals,
    }, evidence)
    assert result["status"] == "descriptive_only"
    assert result["metrics"]["recipe_complete_rate"]["value"] == 1
    assert result["metrics"]["candidate_triage_available_rate"]["value"] == 1
    assert result["metrics"]["recipe_ready_for_validation_review_rate"]["value"] == 1
    assert "candidate correctness" in result["claims_not_made"]
    assert "semantic evidence support" in result["claims_not_made"]
    assert result["new_model_calls"] == 0


def test_candidate_evaluator_reports_undefined_rates_when_no_candidates():
    evidence, _ = bundle()
    result = evaluate_candidate_test_structure({
        "schema_version": 1, "dataset_id": evidence["dataset_id"],
        "evidence_sha256": digest(evidence), "candidates": [],
    }, evidence)
    assert result["candidate_count"] == 0
    assert result["metrics"]["recipe_complete_rate"]["value"] is None
    assert result["metrics"]["recipe_scoped_rate"]["value"] is None
    assert result["metrics"]["candidate_triage_available_rate"]["value"] is None


def test_candidate_evaluator_rejects_evidence_hash_mismatch():
    evidence, _ = bundle()
    with pytest.raises(ValueError, match="evidence hash mismatch"):
        evaluate_candidate_test_structure({
            "schema_version": 1, "dataset_id": evidence["dataset_id"],
            "evidence_sha256": "0" * 64, "candidates": [],
        }, evidence)


def test_candidate_evaluator_counts_invalid_citations_as_invalid():
    evidence, findings = bundle()
    proposals = parse_candidate_test_response(
        json.dumps({"candidates": [candidate()]}), findings, evidence,
        ScopeContract.for_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000",
    )
    proposals[0]["evidence_refs"][0]["refs"] = ["E999"]
    result = evaluate_candidate_test_structure({
        "schema_version": 1, "dataset_id": evidence["dataset_id"],
        "evidence_sha256": digest(evidence), "candidates": proposals,
    }, evidence)
    assert result["metrics"]["citation_reference_integrity_rate"]["value"] == 0
