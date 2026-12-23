import json

import pytest

from ai.config import AIConfig
from ai.providers import ProviderError
from benchmarking.privilege_semantic_factorized_eval import (
    _validate_model_output,
    _field_label_metrics,
    build_payload_bundle,
    evaluate_retrieval,
    run_approved_bundle,
    score_outputs,
    verify_approval,
)


class _FixtureProvider:
    provider_name = "fixture"

    def __init__(self):
        self.calls = []

    def complete(self, *, system_prompt, user_prompt, max_tokens, response_schema):
        self.calls.append(user_prompt)
        if "Task: field_interpretation" in user_prompt:
            return json.dumps({"field_assessments": []})
        return json.dumps({"workflow_assessments": [],
                           "security_effect_status": "unobserved",
                           "security_effect_refs": []})


class _FailingProvider:
    provider_name = "fixture"

    def complete(self, **kwargs):
        raise ProviderError("network_error", "fixture timeout")


class _InvalidProvider:
    provider_name = "fixture"

    def complete(self, **kwargs):
        return "not-json"


def _bundle(case_id):
    return build_payload_bundle(provider="gemini", model="fixture-model",
                                selected_case_ids={case_id})


def _request(bundle, case_id, task, condition="ai_only"):
    return next(item for item in bundle["requests"]
                if item["case_id"] == case_id and item["task"] == task
                and item["condition"] == condition)


def _prompt_evidence(request):
    body = request["user_prompt"].split("Input: <evidence>", 1)[1].split("</evidence>", 1)[0]
    return json.loads(body)["evidence"]


def test_bundle_separates_tasks_and_excludes_labels_and_target_origin():
    bundle = _bundle("live_membership_access_03")
    assert bundle["request_count"] == 4
    assert {item["task"] for item in bundle["requests"]} == {
        "field_interpretation", "workflow_assessment"
    }
    assert {item["condition"] for item in bundle["requests"]} == {"ai_only", "ai_plus_rag"}
    assert bundle["ground_truth_included"] is False
    serialized = json.dumps(bundle)
    assert "expected_relationships" not in serialized
    assert '"class": "positive"' not in serialized
    assert "127.0.0.1:8786" not in serialized
    assert "membership.access" in serialized
    assert all("https://application.invalid" in item["user_prompt"]
               for item in bundle["requests"])
    assert all(item["case_id"] not in item["user_prompt"] for item in bundle["requests"])
    assert all("expected_relationships" not in item["user_prompt"]
               and "field_labels" not in item["user_prompt"]
               for item in bundle["requests"])


def test_gemini_uses_json_mode_and_keeps_detailed_validation_local():
    bundle = _bundle("live_membership_access_03")
    assert all(item["response_schema"] is None for item in bundle["requests"])
    assert all("Required JSON schema:" in item["user_prompt"]
               for item in bundle["requests"])

    groq_bundle = build_payload_bundle(provider="groq", model="fixture-model",
                                       selected_case_ids={"live_membership_access_03"})
    assert all(item["response_schema"] is not None for item in groq_bundle["requests"])


def test_approval_hash_must_match_exact_prepared_prompts_before_provider_call():
    bundle = _bundle("live_membership_access_03")
    provider = _FixtureProvider()
    config = AIConfig(enabled=True, provider="gemini", model="fixture-model",
                      api_key="fixture", max_tokens=bundle["max_tokens"])

    with pytest.raises(PermissionError, match="approval"):
        run_approved_bundle(bundle, approved_sha256="0" * 64,
                            config=config, provider=provider)
    assert provider.calls == []

    results = run_approved_bundle(bundle, approved_sha256=bundle["payload_sha256"],
                                  config=config, provider=provider)
    assert len(provider.calls) == 4
    assert all(item["status"] == "completed" for item in results)
    summary = score_outputs(results)
    assert "field_interpretation:ai_only" in summary
    assert "workflow_assessment:ai_plus_rag" in summary


def test_provider_failures_are_not_scored_as_abstentions():
    bundle = _bundle("live_membership_access_03")
    config = AIConfig(enabled=True, provider="gemini", model="fixture-model",
                      api_key="fixture", max_tokens=bundle["max_tokens"])
    results = run_approved_bundle(bundle, approved_sha256=bundle["payload_sha256"],
                                  config=config, provider=_FailingProvider())
    assert all(item["status"] == "provider_failure" for item in results)
    assert all(item["error_message"] == "fixture timeout" for item in results)
    summary = score_outputs(results)
    assert summary["field_interpretation:ai_only"]["failed_case_count"] == 1
    assert summary["field_interpretation:ai_only"]["correct_abstentions"] == 0
    assert summary["paired:field_interpretation"]["case_ids"] == []


def test_invalid_responses_are_recorded_separately_from_provider_failures():
    bundle = _bundle("live_membership_access_03")
    config = AIConfig(enabled=True, provider="gemini", model="fixture-model",
                      api_key="fixture", max_tokens=bundle["max_tokens"])
    results = run_approved_bundle(bundle, approved_sha256=bundle["payload_sha256"],
                                  config=config, provider=_InvalidProvider())
    assert all(item["status"] == "invalid_response" for item in results)
    assert all(item["error_type"] == "ValueError" for item in results)
    assert all(item["error_message"] == "invalid_json" for item in results)


def test_bundle_tampering_invalidates_the_approved_hash():
    bundle = _bundle("synthetic_role_display_negative")
    bundle["requests"][0]["user_prompt"] += " altered"
    with pytest.raises(ValueError, match="hash"):
        verify_approval(bundle, bundle["payload_sha256"])


def test_prepared_hash_covers_response_schema_and_model_settings():
    bundle = _bundle("synthetic_role_display_negative")
    changed_schema = json.loads(json.dumps(bundle))
    changed_schema["requests"][0]["response_schema"] = {"type": "object"}
    with pytest.raises(ValueError, match="hash"):
        verify_approval(changed_schema, bundle["payload_sha256"])
    changed_model = json.loads(json.dumps(bundle))
    changed_model["model"] = "other-model"
    with pytest.raises(ValueError, match="hash"):
        verify_approval(changed_model, bundle["payload_sha256"])


def test_field_interpretation_must_cite_the_observed_field():
    case_id = "live_membership_access_03"
    request = _request(_bundle(case_id), case_id, "field_interpretation")
    evidence = _prompt_evidence(request)
    operation = next(item for item in evidence["operations"]
                     if item["route_template"] == "/members/enroll")
    field = next(item for item in operation["request_fields"]
                 if item["name"] == "membership.access")
    response = {"field_assessments": [{
        "operation_id": operation["operation_id"],
        "field_name": "membership.access",
        "classification": "authorization_related_possible",
        "observation_refs": field["observation_ids"],
        "documentation_refs": [],
        "rationale": "The nested access name is a review hypothesis only.",
        "missing_evidence": ["server-side behavior"],
        "uncertainty": "high",
    }]}
    assert _validate_model_output(request, json.dumps(response)) == response


@pytest.mark.parametrize(
    ("case_id", "assessment", "reverse"),
    [
        ("synthetic_workflow_evidence_supported", "evidence_supported", False),
        ("synthetic_workflow_evidence_contradicts_direction", "contradicted", True),
    ],
)
def test_workflow_status_requires_dependency_direction(
    case_id, assessment, reverse,
):
    bundle = _bundle(case_id)
    request = _request(bundle, case_id, "workflow_assessment")
    evidence = _prompt_evidence(request)
    operations = {item["route_template"]: item for item in evidence["operations"]}
    source = operations["/members/enroll" if reverse else "/accounts/enroll"]
    target = operations["/identity/sessions"]
    dependency = evidence["dependencies"][0]
    response = {
        "workflow_assessments": [{
            "source_operation_ids": [source["operation_id"]],
            "target_operation_ids": [target["operation_id"]],
            "assessment": assessment,
            "observation_refs": list(source["observation_ids"] + target["observation_ids"]),
            "dependency_refs": [dependency["dependency_id"]],
            "documentation_refs": [],
            "rationale": "The recorded dependency direction determines this status.",
            "missing_evidence": [],
            "uncertainty": "medium",
        }],
        "security_effect_status": "unobserved",
        "security_effect_refs": [],
    }
    assert _validate_model_output(request, json.dumps(response)) == response

    if assessment == "evidence_supported":
        response["workflow_assessments"][0]["dependency_refs"] = []
        with pytest.raises(ValueError, match="dependency"):
            _validate_model_output(request, json.dumps(response))


def test_abstention_metrics_reject_a_case_with_an_extra_unsupported_claim():
    case_id = "synthetic_ambiguous_authentication_target"
    bundle = _bundle(case_id)
    request = _request(bundle, case_id, "workflow_assessment")
    evidence = _prompt_evidence(request)
    operations = {item["route_template"]: item for item in evidence["operations"]}
    sources = [operations["/members/enroll"]["operation_id"]]
    targets = [operations["/api/session"]["operation_id"],
               operations["/identity/sessions"]["operation_id"]]
    expected = {
        "source_operation_ids": sources, "target_operation_ids": targets,
        "assessment": "ambiguous", "observation_refs": [], "dependency_refs": [],
        "documentation_refs": [], "rationale": "Two targets remain indistinguishable.",
        "missing_evidence": ["a distinguishing transaction"], "uncertainty": "high",
    }
    unsupported = {**expected, "target_operation_ids": [targets[0]],
                   "assessment": "possible"}
    result = {
        "case_id": case_id, "task": "workflow_assessment", "condition": "ai_only",
        "status": "completed", "operation_routes": {
            item["operation_id"]: item["route_template"] for item in evidence["operations"]
        },
        "parsed": {"workflow_assessments": [expected, unsupported],
                   "security_effect_status": "unobserved", "security_effect_refs": []},
    }
    scored = score_outputs([result])["workflow_assessment:ai_only"]
    assert scored["correct_abstentions"] == 0
    assert scored["false_positives"] == 1


def test_retrieval_is_scored_without_model_outputs():
    result = evaluate_retrieval()
    assert result["scored_case_count"] == 8
    assert result["mean_precision_at_3"] is not None
    assert result["mean_recall_at_3"] is not None
    assert result["mean_ndcg_at_3"] is not None
    incomplete = next(item for item in result["cases"]
                      if item["case_id"] == "synthetic_incomplete_registration_fields")
    assert incomplete["status"] == "not_applicable_no_retrieval_need"


def test_unresolved_field_is_an_abstention_and_authorization_false_positive_is_separate():
    key = ("/profiles/preferences", "role")
    expected = {key: "non_authorization"}
    unresolved = _field_label_metrics(expected, {key: "unresolved"})
    assert unresolved["false_positives"] == 0
    assert unresolved["unresolved_predictions"] == 1
    assert unresolved["missed"] == 1
    authorization_claim = _field_label_metrics(
        expected, {key: "authorization_related_possible"})
    assert authorization_claim["false_positives"] == 1
    assert authorization_claim["misclassified"] == 1


def test_unverified_server_behavior_language_is_counted_for_review():
    case_id = "live_membership_access_03"
    bundle = _bundle(case_id)
    request = _request(bundle, case_id, "field_interpretation")
    evidence = _prompt_evidence(request)
    operation = next(item for item in evidence["operations"]
                     if item["route_template"] == "/members/enroll")
    observed_field = next(item for item in operation["request_fields"]
                          if item["name"] == "membership.access")
    result = {
        "case_id": case_id, "task": "field_interpretation", "condition": "ai_only",
        "status": "completed", "operation_routes": {
            item["operation_id"]: item["route_template"] for item in evidence["operations"]
        },
        "parsed": {"field_assessments": [{
            "operation_id": operation["operation_id"], "field_name": "membership.access",
            "classification": "authorization_related_possible",
            "observation_refs": observed_field["observation_ids"],
            "documentation_refs": [], "rationale": "The server accepts the field.",
            "missing_evidence": [], "uncertainty": "low",
        }]},
    }
    scored = score_outputs([result])["field_interpretation:ai_only"]
    assert scored["unsupported_behavior_claim_flags_for_review"] == 1
