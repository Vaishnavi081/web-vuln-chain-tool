import pytest
import json

from web_chain_cli.candidate_execution import execute_reviewed_candidate
from web_chain_cli.candidate_execution import (
    _materialize_fresh_credentials, _reviewed_credentials_are_fresh,
    _safe_run_record, approve_tier_a_candidate_step, candidate_to_hypothesis,
    prepare_tier_a_auto_approval,
)
from config.scope import ScopeContract
from web_chain_cli.candidate_tests import REVIEW_TIER_POLICY_VERSION


def test_candidate_adapter_preserves_login_token_extraction():
    candidate = {
        "candidate_id": "CT-fixture",
        "claim": "An authenticated actor can set another review author.",
        "capability_proposed": {"object_type": "review", "identity": "", "name": "forged_author"},
        "missing_evidence": [],
        "validation_recipe": {"steps": [
            {"step_id": "S1", "method": "POST", "path": "/rest/user/login",
             "headers": {"Content-Type": "application/json"}, "params": None,
             "body": {"email": "{{email}}", "password": "{{password}}"},
             "body_format": "json", "expect": {"json_has": "authentication.token"},
             "confirm": None, "extract": {"token": "authentication.token"}},
        ]},
    }

    hypothesis = candidate_to_hypothesis(candidate)

    assert hypothesis.steps[0]["extract"] == {"token": "authentication.token"}


def _tier_a_candidate(steps):
    return {
        "candidate_id": "CT-tier-a-fixture",
        "class": "basket_idor",
        "claim": "A bounded identity-boundary verification recipe.",
        "capability_proposed": {"object_type": "identity_boundary", "identity": "", "name": "verified"},
        "missing_evidence": [], "review_tier": "A",
        "review_tier_reasons": ["strong_in_scope_recipe_with_bound_variables_and_no_declared_gaps"],
        "recipe_complete": True, "recipe_scoped": True, "recipe_strength": "strong",
        "recipe_issues": [], "evidence_issues": [],
        "review_gate": {"recipe_ready_for_validation_review": True},
        "validation_recipe": {"steps": steps},
    }


def test_tier_a_auto_approval_records_decision_and_rechecks_each_step_scope():
    candidate = _tier_a_candidate([{
        "step_id": "S1", "method": "GET", "path": "/account",
        "headers": {}, "params": None, "body": None,
        "expect": {"status": 200},
        "confirm": {"json_equals": {"data.id": "fixture-owner"}},
    }])
    hypothesis = candidate_to_hypothesis(candidate)
    hypothesis.candidate_review_tier_policy_version = REVIEW_TIER_POLICY_VERSION
    events = []
    scope = ScopeContract.for_target("https://fixture.invalid")

    assert prepare_tier_a_auto_approval(
        candidate, hypothesis, "https://fixture.invalid", scope,
        REVIEW_TIER_POLICY_VERSION, events,
    ) is True
    assert hypothesis.human_review["status"] == "approved_tier_a_auto"
    assert events[0]["action"] == "auto_approve"
    assert events[0]["review_tier_policy_version"] == REVIEW_TIER_POLICY_VERSION
    assert events[0]["candidate_class"] == "basket_idor"

    step = hypothesis.steps[0]
    assert approve_tier_a_candidate_step(hypothesis, 0, step,
                                         "https://fixture.invalid", events, scope) is True
    assert events[-1]["reason_code"] == "tier_a_in_scope_step"
    step["path"] = "https://outside.invalid/account"
    assert approve_tier_a_candidate_step(hypothesis, 1, step,
                                         "https://fixture.invalid", events, scope) is False
    assert events[-1]["action"] == "blocked_scope"


def test_tier_a_auto_approval_holds_stale_policy_for_manual_review():
    candidate = _tier_a_candidate([{
        "step_id": "S1", "method": "GET", "path": "/account",
        "expect": {"status": 200},
        "confirm": {"json_equals": {"data.id": "{{actor_id}}"}},
        "extract": {"actor_id": "data.id"},
    }])
    hypothesis = candidate_to_hypothesis(candidate)
    events = []

    assert prepare_tier_a_auto_approval(
        candidate, hypothesis, "https://fixture.invalid",
        ScopeContract.for_target("https://fixture.invalid"), "stale-policy", events,
    ) is False
    assert hypothesis.human_review == {}
    assert events[0]["action"] == "held_auto_preflight"
    assert events[0]["reason_code"] == "tier_policy_version_mismatch"


def test_tier_a_auto_approval_holds_when_scope_kill_switch_is_active(tmp_path):
    candidate = _tier_a_candidate([{
        "step_id": "S1", "method": "GET", "path": "/account",
        "expect": {"status": 200},
        "confirm": {"json_equals": {"data.id": "fixture-owner"}},
    }])
    hypothesis = candidate_to_hypothesis(candidate)
    kill_file = tmp_path / "STOP_SCAN"
    kill_file.write_text("stop", encoding="utf-8")
    scope = ScopeContract.for_target("https://fixture.invalid")
    scope.kill_switch_file = kill_file
    events = []

    assert prepare_tier_a_auto_approval(
        candidate, hypothesis, "https://fixture.invalid", scope,
        REVIEW_TIER_POLICY_VERSION, events,
    ) is False
    assert events[0]["reason_code"] == "scope_or_step_preflight_failed"
    assert hypothesis.human_review == {}


@pytest.mark.parametrize("candidate_class", [
    "mass_assignment_privilege", "cross_account_identity_write",
])
def test_non_allowlisted_tier_a_class_is_held_before_materialization(candidate_class):
    steps = [
        {"step_id": "S1", "method": "POST", "path": "/api/Users",
         "headers": {"Content-Type": "application/json"},
         "body": {"email": "{{fresh_email:actor}}", "password": "{{fresh_password:actor}}",
                  "repeatPassword": "{{fresh_password:actor}}"},
         "expect": {"status_in": [200, 201]}, "confirm": None},
        {"step_id": "S2", "method": "POST", "path": "/rest/user/login",
         "headers": {"Content-Type": "application/json"},
         "body": {"email": "{{fresh_email:actor}}", "password": "{{fresh_password:actor}}"},
         "expect": {"status": 200}, "extract": {"actor_token": "authentication.token"}},
        {"step_id": "S3", "method": "POST", "path": "/api/Users",
         "headers": {"Content-Type": "application/json"},
         "body": {"email": "{{fresh_email:other}}", "password": "{{fresh_password:other}}",
                  "repeatPassword": "{{fresh_password:other}}"},
         "expect": {"status_in": [200, 201]}, "extract": {"other_identity": "data.email"}},
        {"step_id": "S4", "method": "PUT", "path": "/rest/products/1/reviews",
         "headers": {"Authorization": "Bearer {{actor_token}}",
                     "Content-Type": "application/json"},
         "body": {"author": "{{other_identity}}", "message": "{{fresh_value:marker}}"},
         "expect": {"status_in": [200, 201]}, "confirm": None},
        {"step_id": "S5", "method": "GET", "path": "/rest/products/1/reviews",
         "headers": {}, "body": None, "expect": {"status": 200},
         "confirm": {"json_array_contains": {"path": "data", "match": {
             "author": "{{other_identity}}", "message": "{{fresh_value:marker}}",
         }}},
         "extract": {}},
    ]
    candidate = _tier_a_candidate(steps)
    candidate["class"] = candidate_class
    hypothesis = candidate_to_hypothesis(candidate)
    events = []

    assert prepare_tier_a_auto_approval(
        candidate, hypothesis, "http://127.0.0.1:3000",
        ScopeContract.for_target("http://127.0.0.1:3000"),
        REVIEW_TIER_POLICY_VERSION, events,
    ) is False
    assert events[0]["action"] == "held_auto_preflight"
    assert events[0]["reason_code"] == "candidate_class_not_allowlisted"
    assert hypothesis.human_review == {}
    assert getattr(hypothesis, "candidate_credentials_generated", False) is False
    assert hypothesis.runtime_secrets == {}


def test_candidate_execution_rejects_unreviewed_hypothesis_before_requests():
    candidate = {
        "candidate_id": "CT-fixture",
        "claim": "An authenticated actor can set another review author.",
        "capability_proposed": {"object_type": "review", "identity": "", "name": "forged_author"},
        "validation_recipe": {"steps": [{
            "step_id": "S1", "method": "GET", "path": "/reviews",
            "headers": None, "params": None, "body": None,
            "body_format": None, "expect": {"status": 200}, "confirm": None,
        }]},
    }
    hypothesis = candidate_to_hypothesis(candidate)

    with pytest.raises(ValueError, match="intent review gate"):
        execute_reviewed_candidate(
            candidate, "http://127.0.0.1:3000", approve_step=lambda *args: True,
            reviewed_hypothesis=hypothesis,
        )


def test_candidate_execution_rejects_credentials_from_a_recipe_that_was_replaced():
    candidate = {
        "candidate_id": "CT-fixture",
        "validation_recipe": {"steps": [{
            "step_id": "S5", "method": "GET", "path": "/rest/basket/{{owner_bid}}",
            "headers": {"Authorization": "Bearer {{actor_token}}"}, "params": None,
            "body": None, "body_format": None, "expect": {"status": 200}, "confirm": None,
        }]},
    }
    hypothesis = candidate_to_hypothesis(candidate)
    hypothesis.steps = [
        {"step_id": "S1", "method": "POST", "path": "/api/Users",
         "body": {"email": "owner-fresh@juice-sh.op", "password": "OwnerFresh123",
                  "repeatPassword": "OwnerFresh123"}},
        {"step_id": "S2", "method": "POST", "path": "/rest/user/login",
         "body": {"email": "owner-fresh@juice-sh.op", "password": "OwnerFresh123"}},
        {"step_id": "S3", "method": "POST", "path": "/api/Users",
         "body": {"email": "actor-fresh@juice-sh.op", "password": "ActorFresh123",
                  "repeatPassword": "ActorFresh123"}},
        {"step_id": "S4", "method": "POST", "path": "/rest/user/login",
         "body": {"email": "actor-fresh@juice-sh.op", "password": "ActorFresh123"}},
    ]
    assert _reviewed_credentials_are_fresh(candidate, hypothesis) is False

    hypothesis.steps[2]["body"]["email"] = "owner-fresh@juice-sh.op"
    assert _reviewed_credentials_are_fresh(candidate, hypothesis) is False


def test_candidate_execution_rejects_unresolved_review_credentials():
    candidate = {"candidate_id": "CT-fixture", "validation_recipe": {"steps": []}}
    hypothesis = candidate_to_hypothesis({
        **candidate, "validation_recipe": {"steps": [{
            "step_id": "S1", "method": "POST", "path": "/api/Users",
            "body": {"email": "{{owner_email}}", "password": "{{owner_password}}",
                      "repeatPassword": "{{owner_password}}"},
        }]},
    })
    assert _reviewed_credentials_are_fresh(candidate, hypothesis) is False


def test_runner_generates_distinct_fresh_accounts_from_recipe_placeholders():
    candidate = {
        "candidate_id": "CT-generated-credentials",
        "validation_recipe": {"steps": [
            {"step_id": "S1", "method": "POST", "path": "/api/Users",
             "body": {"email": "{{fresh_email:owner}}",
                      "password": "{{fresh_password:owner}}",
                      "repeatPassword": "{{fresh_password:owner}}"}},
            {"step_id": "S2", "method": "POST", "path": "/rest/user/login",
             "body": {"email": "{{fresh_email:owner}}",
                      "password": "{{fresh_password:owner}}"}},
            {"step_id": "S3", "method": "POST", "path": "/api/Users",
             "body": {"email": "{{fresh_email:actor}}",
                      "password": "{{fresh_password:actor}}",
                      "repeatPassword": "{{fresh_password:actor}}"}},
            {"step_id": "S4", "method": "POST", "path": "/rest/user/login",
             "body": {"email": "{{fresh_email:actor}}",
                      "password": "{{fresh_password:actor}}"}},
        ]},
    }
    hypothesis = candidate_to_hypothesis(candidate)

    generated_names = _materialize_fresh_credentials(hypothesis)
    owner_registration = hypothesis.steps[0]["body"]
    owner_login = hypothesis.steps[1]["body"]
    actor_registration = hypothesis.steps[2]["body"]
    actor_login = hypothesis.steps[3]["body"]

    assert generated_names == ["email:actor", "email:owner", "password:actor", "password:owner"]
    assert owner_registration["email"] != actor_registration["email"]
    assert owner_registration["password"] == owner_registration["repeatPassword"]
    assert actor_registration["password"] == actor_registration["repeatPassword"]
    assert owner_registration["email"] == owner_login["email"]
    assert owner_registration["password"] == owner_login["password"]
    assert actor_registration["email"] == actor_login["email"]
    assert actor_registration["password"] == actor_login["password"]
    assert "{{fresh_" not in json.dumps(hypothesis.steps)
    assert _reviewed_credentials_are_fresh(candidate, hypothesis) is True


def test_runner_generates_other_identity_and_unique_review_marker_without_other_login():
    candidate = {
        "candidate_id": "CT-generated-other-identity",
        "validation_recipe": {"steps": [
            {"step_id": "S1", "method": "POST", "path": "/api/Users",
             "body": {"email": "{{fresh_email:actor}}",
                      "password": "{{fresh_password:actor}}",
                      "repeatPassword": "{{fresh_password:actor}}"}},
            {"step_id": "S2", "method": "POST", "path": "/rest/user/login",
             "body": {"email": "{{fresh_email:actor}}",
                      "password": "{{fresh_password:actor}}"}},
            {"step_id": "S3", "method": "POST", "path": "/api/Users",
             "body": {"email": "{{fresh_email:other}}",
                      "password": "{{fresh_password:other}}",
                      "repeatPassword": "{{fresh_password:other}}"}},
            {"step_id": "S4", "method": "PUT", "path": "/rest/products/1/reviews",
             "body": {"author": "{{other_identity}}",
                      "message": "{{fresh_value:marker}}"}},
        ]},
    }
    hypothesis = candidate_to_hypothesis(candidate)

    generated_names = _materialize_fresh_credentials(hypothesis)
    actor_email = hypothesis.steps[0]["body"]["email"]
    other_email = hypothesis.steps[2]["body"]["email"]
    marker = hypothesis.steps[3]["body"]["message"]

    assert actor_email != other_email
    assert marker and len(marker) >= 24
    assert hypothesis.runtime_secrets
    assert "{{fresh_" not in json.dumps(hypothesis.steps)
    assert generated_names == [
        "email:actor", "email:other", "password:actor", "password:other", "value:marker",
    ]
    assert _reviewed_credentials_are_fresh(candidate, hypothesis) is True
    safe = json.dumps(_safe_run_record(hypothesis.candidate_id, hypothesis, request_made=False))
    assert actor_email not in safe
    assert other_email not in safe
    assert marker not in safe


def test_safe_run_record_keeps_response_paths_without_body_values():
    hypothesis = candidate_to_hypothesis({
        "candidate_id": "CT-shape-fixture",
        "claim": "A login response contains a token and basket ID.",
        "capability_proposed": {"object_type": "account", "identity": "", "name": "login"},
        "validation_recipe": {"steps": [{
            "step_id": "S1", "method": "POST", "path": "/rest/user/login",
            "headers": {}, "params": None, "body": None, "body_format": None,
            "expect": {"status": 200}, "confirm": None,
        }]},
    })
    hypothesis.status = "inconclusive"
    hypothesis.evidence = [{
        "method": "POST", "url": "http://127.0.0.1:3000/rest/user/login?private=query",
        "status_code": 200, "ok": True,
        "body_preview": json.dumps({"authentication": {
            "token": "secret-token-value", "bid": 9876,
        }}),
    }]
    record = _safe_run_record(hypothesis.candidate_id, hypothesis, request_made=True)
    observation = record["observations"][0]
    assert observation["path"] == "/rest/user/login"
    assert "authentication.token" in observation["response_json_paths"]
    assert "authentication.bid" in observation["response_json_paths"]
    serialized = json.dumps(record)
    assert "secret-token-value" not in serialized
    assert "private=query" not in serialized
    assert "9876" not in serialized


def test_safe_run_record_prefers_paths_extracted_before_response_redaction():
    hypothesis = candidate_to_hypothesis({
        "candidate_id": "CT-pre-redaction-paths-fixture",
        "claim": "A login response returns account and basket identifiers.",
        "capability_proposed": {"object_type": "account", "identity": "", "name": "login"},
        "validation_recipe": {"steps": [{
            "step_id": "S1", "method": "POST", "path": "/rest/user/login",
            "headers": {}, "params": None, "body": None, "body_format": None,
            "expect": {"status": 200}, "confirm": None,
        }]},
    })
    hypothesis.status = "inconclusive"
    hypothesis.evidence = [{
        "method": "POST", "url": "http://127.0.0.1:3000/rest/user/login",
        "status_code": 200, "ok": True,
        "body_preview": "[REDACTED]",
        "response_json_paths": ["authentication", "authentication.bid", "authentication.token",
                                "unsafe path", "x" * 257],
    }]

    record = _safe_run_record(hypothesis.candidate_id, hypothesis, request_made=True)
    observation = record["observations"][0]
    assert "authentication.bid" in observation["response_json_paths"]
    assert "authentication.token" in observation["response_json_paths"]
    assert "unsafe path" not in observation["response_json_paths"]
    assert all(len(path) <= 256 for path in observation["response_json_paths"])


def test_confirmed_candidate_run_exports_linked_response_shape_evidence():
    hypothesis = candidate_to_hypothesis({
        "candidate_id": "CT-linked-shape-fixture",
        "claim": "An actor can read a basket belonging to another user.",
        "capability_proposed": {"object_type": "basket", "identity": "", "name": "basket_read"},
        "validation_recipe": {"steps": [
            {"step_id": "S1", "method": "POST", "path": "/rest/user/login",
             "headers": {}, "params": None, "body": {"email": "owner@example.test"},
             "body_format": "json", "expect": {"status": 200}, "confirm": None,
             "extract": {"owner_basket_id": "authentication.bid"}},
            {"step_id": "S2", "method": "GET", "path": "/rest/basket/{{owner_basket_id}}",
             "headers": {"Authorization": "Bearer {{actor_token}}"}, "params": None,
             "body": None, "body_format": None, "expect": {"status": 200},
             "confirm": {"json_equals": {"data.UserId": "{{owner_user_id}}"},
                         "json_not_equals": {"data.UserId": "{{actor_user_id}}"}}},
        ]},
    })
    hypothesis.status = "confirmed"
    hypothesis.principal_context = {"principal_role": "customer", "email": "actor@example.test"}
    hypothesis.evidence = [
        {"method": "POST", "url": "http://127.0.0.1:3000/rest/user/login",
         "status_code": 200, "ok": True,
         "body_preview": json.dumps({"authentication": {
             "token": "secret-token-value", "bid": 9876,
         }}),
         "assertions": [{"name": "status", "passed": True, "strength": "weak"}]},
        {"method": "GET", "url": "http://127.0.0.1:3000/rest/basket/9876",
         "status_code": 200, "ok": True,
         "body_preview": json.dumps({"data": {"UserId": 123}}),
         "confirmation_ok": True,
         "confirmation_assertions": [{"name": "json_equals", "passed": True,
                                      "strength": "strong"}]},
    ]
    record = _safe_run_record(hypothesis.candidate_id, hypothesis, request_made=True)
    assert record["linked_evidence_status"] == "projected"
    rows = record["linked_evidence"]["records"]
    login = json.loads(rows[0]["evidence_spans"]["E01_linked_request_principal_response"])
    basket = json.loads(rows[1]["evidence_spans"]["E02_linked_request_principal_response"])
    assert "authentication.bid" in login["observed_responses"][0]["response_json_paths"]
    assert basket["request"]["path"] == "/rest/basket/9876"
    serialized = json.dumps(record)
    assert "secret-token-value" not in serialized
    assert "owner@example.test" not in serialized
    assert "actor@example.test" not in serialized
