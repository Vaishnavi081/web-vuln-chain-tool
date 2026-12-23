import json

import pytest

from ai.config import AIConfig
from ai.providers import ProviderError
from benchmarking.privilege_semantic_directional_v3_eval import (
    InvalidJsonError,
    LocalSchemaError,
    SemanticOutputError,
    build_payload_bundle,
    evidence_reference_issues,
    run_approved_bundle,
    score_outputs,
    validate_model_output,
    verify_approval,
)


class _FixedProvider:
    def __init__(self, response):
        self.response = response
        self.calls = 0

    def complete(self, **kwargs):
        self.calls += 1
        return self.response


class _FailureProvider:
    def __init__(self, code):
        self.code = code

    def complete(self, **kwargs):
        raise ProviderError(self.code, "fixture provider failure")


def _bundle():
    return build_payload_bundle(provider="gemini", model="fixture-model")


def _request(bundle, case_id, condition="ai_only"):
    return next(item for item in bundle["requests"]
                if item["case_id"] == case_id and item["condition"] == condition)


def _evidence(request):
    return json.loads(request["user_prompt"].split("Input: <evidence>", 1)[1]
                      .split("</evidence>", 1)[0])["evidence"]


def _dependency_prediction(request, *, label="supported", reverse=False):
    evidence = _evidence(request)
    dependency = evidence["dependencies"][0]
    operations = {item["operation_id"]: item for item in evidence["operations"]}
    source_id = dependency["consumer_operation_id"] if reverse else dependency["producer_operation_id"]
    target_id = dependency["producer_operation_id"] if reverse else dependency["consumer_operation_id"]
    source, target = operations[source_id], operations[target_id]
    return {
        "from_operation_id": source_id,
        "to_operation_id": target_id,
        "label": label,
        "observation_refs": list(source["observation_ids"] + target["observation_ids"]),
        "dependency_refs": [dependency["dependency_id"]],
        "documentation_refs": [],
        "rationale": "The recorded dependency establishes this direction.",
        "missing_evidence": [],
        "uncertainty": "low",
    }


def test_bundle_uses_same_v3_inputs_for_both_conditions_and_excludes_labels():
    bundle = _bundle()
    assert bundle["case_count"] == 10
    assert bundle["request_count"] == 20
    assert bundle["ground_truth_included"] is False
    assert bundle["profile_or_contract_inputs_included"] is False
    assert all(item["response_schema"] is None for item in bundle["requests"])

    serialized = json.dumps(bundle)
    assert "v2_relationship_statuses_preserved" not in serialized
    assert "127.0.0.1" not in serialized
    assert "sample-secret" not in serialized
    assert "/vault/records/sample" in serialized
    assert "/vault/records/{record_key}" not in serialized

    for case_id in {item["case_id"] for item in bundle["requests"]}:
        ai_only = _evidence(_request(bundle, case_id, "ai_only"))
        rag = _evidence(_request(bundle, case_id, "ai_plus_rag"))
        ai_only["documentation"] = []
        rag["documentation"] = []
        assert ai_only == rag


def test_bundle_approval_hash_covers_prompts_and_model_settings():
    bundle = _bundle()
    verify_approval(bundle, bundle["payload_sha256"])
    tampered = json.loads(json.dumps(bundle))
    tampered["requests"][0]["user_prompt"] += " changed"
    with pytest.raises(ValueError, match="hash"):
        verify_approval(tampered, bundle["payload_sha256"])


def test_directional_scoring_preserves_a_wrong_supported_claim_and_audits_its_reference():
    bundle = _bundle()
    case_id = "synthetic_workflow_evidence_supported"
    request = _request(bundle, case_id)
    output = {"directed_relationships": [_dependency_prediction(request)]}
    assert validate_model_output(request, json.dumps(output)) == output

    reverse_claim = _dependency_prediction(request, reverse=True)
    reverse_claim["label"] = "supported"
    response = {"directed_relationships": [reverse_claim]}
    assert validate_model_output(request, json.dumps(response)) == response
    assert evidence_reference_issues(request, response) == [{
        "relationship_index": 0,
        "code": "supported_without_directional_dependency",
    }]


def test_wrong_directional_supported_claim_is_scored_and_reference_issue_is_reported():
    bundle = _bundle()
    case_id = "synthetic_workflow_evidence_supported"
    request = _request(bundle, case_id)
    response = {"directed_relationships": [
        _dependency_prediction(request, label="supported", reverse=True)
    ]}
    evidence = _evidence(request)
    completed = {
        "case_id": case_id,
        "condition": "ai_only",
        "status": "completed",
        "parsed": response,
        "operation_routes": {item["operation_id"]: item["route_template"]
                             for item in evidence["operations"]},
        "evidence_reference_issues": evidence_reference_issues(request, response),
    }

    summary = score_outputs([completed])
    condition = summary["conditions"]["ai_only"]

    assert condition["directional_metrics_on_completed_cases"][
        "direction_level"]["false_supported_claims"] == 1
    assert condition["evidence_reference_quality"][
        "relationships_with_reference_issues"] == 1


def test_directional_validation_distinguishes_json_schema_and_semantic_failures():
    request = _request(_bundle(), "synthetic_workflow_evidence_supported")
    with pytest.raises(InvalidJsonError):
        validate_model_output(request, "not-json")
    with pytest.raises(LocalSchemaError):
        validate_model_output(request, json.dumps({"directed_relationships": "bad"}))
    invalid = _dependency_prediction(request)
    invalid["dependency_refs"] = ["not-present"]
    with pytest.raises(SemanticOutputError, match="unknown evidence"):
        validate_model_output(request, json.dumps({"directed_relationships": [invalid]}))


@pytest.mark.parametrize(
    ("code", "expected"),
    [("network_error", "network_failure"), ("api_error", "provider_failure")],
)
def test_provider_failures_are_not_scored_as_unknown_abstentions(code, expected):
    bundle = build_payload_bundle(provider="gemini", model="fixture-model",
                                  selected_case_ids={"live_tenant_membership_idor_01"})
    config = AIConfig(enabled=True, provider="gemini", model="fixture-model",
                      api_key="fixture", max_tokens=bundle["max_tokens"])
    results = run_approved_bundle(bundle, approved_sha256=bundle["payload_sha256"],
                                  config=config, provider=_FailureProvider(code))
    assert len(results) == 2
    assert all(item["status"] == expected for item in results)


def test_model_response_failures_have_distinct_statuses():
    bundle = build_payload_bundle(provider="gemini", model="fixture-model",
                                  selected_case_ids={"live_tenant_membership_idor_01"})
    config = AIConfig(enabled=True, provider="gemini", model="fixture-model",
                      api_key="fixture", max_tokens=bundle["max_tokens"])
    invalid_json = run_approved_bundle(bundle, approved_sha256=bundle["payload_sha256"],
                                       config=config, provider=_FixedProvider("no json"))
    wrong_schema = run_approved_bundle(
        bundle, approved_sha256=bundle["payload_sha256"], config=config,
        provider=_FixedProvider(json.dumps({"directed_relationships": "invalid"})),
    )
    assert {item["status"] for item in invalid_json} == {"invalid_json"}
    assert {item["status"] for item in wrong_schema} == {"local_schema_failure"}


def test_paired_score_counts_unknown_abstentions_and_keeps_failures_out_of_label_metrics():
    bundle = build_payload_bundle(provider="gemini", model="fixture-model",
                                  selected_case_ids={"live_tenant_membership_idor_01"})
    outputs = []
    for condition in ("ai_only", "ai_plus_rag"):
        request = _request(bundle, "live_tenant_membership_idor_01", condition)
        evidence = _evidence(request)
        operations = {item["route_template"]: item for item in evidence["operations"]}
        source = operations["/workspaces/records"]
        target = operations["/vault/records/sample"]
        relationships = []
        for left, right in ((source, target), (target, source)):
            relationships.append({
                "from_operation_id": left["operation_id"],
                "to_operation_id": right["operation_id"],
                "label": "unknown",
                "observation_refs": list(left["observation_ids"] + right["observation_ids"]),
                "dependency_refs": [],
                "documentation_refs": [],
                "rationale": "No recorded producer-consumer dependency is present.",
                "missing_evidence": ["record identity flow"],
                "uncertainty": "high",
            })
        outputs.append({
            "case_id": "live_tenant_membership_idor_01",
            "condition": condition,
            "status": "completed",
            "parsed": {"directed_relationships": relationships},
            "operation_routes": {item["operation_id"]: item["route_template"]
                                 for item in evidence["operations"]},
        })
        outputs.append({
            "case_id": "synthetic_workflow_evidence_supported",
            "condition": condition,
            "status": "network_failure" if condition == "ai_only" else "provider_failure",
        })

    summary = score_outputs(outputs)

    assert summary["paired"]["paired_case_count"] == 1
    assert summary["paired"]["rag_minus_ai_only"]["direction_level"][
        "exact_label_matches"] == 0
    for condition in ("ai_only", "ai_plus_rag"):
        metrics = summary["paired"][condition]["direction_level"]
        assert metrics["correct_abstentions"] == 2
        assert metrics["exact_label_matches"] == 2
        assert metrics["accuracy"] == 1.0
        condition_summary = summary["conditions"][condition]
        assert condition_summary["completed_case_count"] == 1
        assert condition_summary["failure_counts"]["network_failure"] == (
            1 if condition == "ai_only" else 0)
        assert condition_summary["failure_counts"]["provider_failure"] == (
            1 if condition == "ai_plus_rag" else 0)
