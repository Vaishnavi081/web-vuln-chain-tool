import json

from ai.config import AIConfig
from ai.providers import ProviderError
from benchmarking.privilege_semantic_comparison import (
    DATASET_DIR,
    _inventory_for_case,
    ai_result,
    deterministic_result,
    retrieve_documents,
    reasoning_input,
    evaluate,
    _unsupported_behavior_claim_flag,
)


class _FixedProvider:
    provider_name = "fixture"

    def __init__(self, response):
        self.response = response
        self.calls = []

    def complete(self, **kwargs):
        self.calls.append(kwargs)
        return self.response


class _UnavailableProvider:
    provider_name = "fixture"

    def complete(self, **kwargs):
        raise ProviderError("network_error", "fixture provider unavailable")


def _data():
    cases = json.loads((DATASET_DIR / "cases.json").read_text())["cases"]
    docs = json.loads((DATASET_DIR / "rag_documents.json").read_text())["documents"]
    return cases, docs


def test_cases_keep_labels_out_of_model_input_and_reuse_same_evidence():
    cases, docs = _data()
    case = next(item for item in cases if item["case_id"] == "synthetic_nested_entitlements_positive")
    inventory = _inventory_for_case(case)
    retrieved = retrieve_documents(inventory, docs)
    ai_only = reasoning_input(inventory)
    ai_rag = reasoning_input(inventory, retrieved)

    assert ai_only.operations == ai_rag.operations
    assert ai_only.groups == ai_rag.groups
    assert "expected_relationships" not in ai_only.to_json()
    assert '"class":"positive"' not in ai_only.to_json()
    assert all(item["score"] > 0 for item in retrieved)
    assert ai_rag.documentation


def test_live_model_input_anonymizes_target_origin():
    cases, _ = _data()
    case = next(item for item in cases if item["case_id"] == "live_membership_access_03")
    model_input = reasoning_input(_inventory_for_case(case))
    serialized = model_input.to_json()

    assert "127.0.0.1:8786" not in serialized
    assert all(item.origin == "https://application.invalid" for item in model_input.operations)
    assert "membership.access" in serialized


def test_deterministic_baseline_preserves_nested_signal_as_abstention():
    cases, _ = _data()
    case = next(item for item in cases if item["case_id"] == "live_membership_access_03")
    result = deterministic_result(_inventory_for_case(case))

    assert result["candidate_pairs"] == []
    assert "PRIVILEGE_SIGNAL_UNRECOGNIZED" in result["abstention_reason_codes"]
    assert "PRIVILEGE_FIELD_ABSENT" not in result["abstention_reason_codes"]


def test_ai_proposals_must_cite_both_operation_observations_and_remain_hypotheses():
    cases, _ = _data()
    case = next(item for item in cases if item["case_id"] == "synthetic_nested_entitlements_positive")
    inventory = _inventory_for_case(case)
    source = next(item for item in inventory.operations if item.route_template == "/accounts/enroll")
    target = next(item for item in inventory.operations if item.route_template == "/sessions")
    response = json.dumps({"proposals": [{
        "proposal_id": "AI-P001",
        "relationship_type": "workflow_dependency",
        "source_operation_ids": [source.operation_id],
        "target_operation_ids": [target.operation_id],
        "evidence_refs": list(source.observation_ids + target.observation_ids),
        "dependency_candidate_ids": [],
        "explanation": "These operations may form an account workflow. The observed account.entitlements.level field merits a privilege review hypothesis.",
        "assumptions": [],
        "missing_evidence": ["application behavior and effective access change are unverified"],
        "uncertainty": "high",
    }]})
    fake = _FixedProvider(response)
    config = AIConfig(enabled=True, provider="gemini", model="fixture", api_key="fixture")
    result = ai_result(inventory, config, provider=fake)

    assert result["status"] == "completed"
    row, = result["candidate_pairs"]
    assert row["source_route"] == "/accounts/enroll"
    assert row["target_route"] == "/sessions"
    assert row["evidence_cites_both_operations"] is True
    assert row["evidence_support_status"] == "not_established"
    assert row["observed_request_fields_mentioned"] == ["account.entitlements.level"]
    assert "privilege" in row["security_concept_terms_mentioned"]
    assert row["unsupported_behavior_claim_flag_for_review"] is False
    assert len(fake.calls) == 1
    assert "expected_relationships" not in fake.calls[0]["user_prompt"]
    assert "AI-P001" in fake.calls[0]["user_prompt"]
    assert "privilege change" in fake.calls[0]["system_prompt"]


def test_retrieval_citations_are_separate_from_observation_evidence_refs():
    cases, docs = _data()
    case = next(item for item in cases if item["case_id"] == "synthetic_nested_entitlements_positive")
    inventory = _inventory_for_case(case)
    retrieved = retrieve_documents(inventory, docs)
    model_input = reasoning_input(inventory, retrieved)

    assert {item.document_id for item in model_input.documentation} == {
        item["document_id"] for item in retrieved
    }
    assert all(item.observation_ids for operation in model_input.operations
               for item in operation.request_fields)


def test_provider_failures_do_not_erase_ground_truth_denominator():
    config = AIConfig(enabled=True, provider="gemini", model="fixture", api_key="fixture")
    report = evaluate("gemini", config=config, provider=_UnavailableProvider())

    assert report["summary"]["ai_only"]["failed_case_count"] == 7
    assert report["summary"]["ai_only"]["labelled_positive_relationships"] == 3
    assert report["summary"]["ai_only"]["recall"] is None
    assert report["summary"]["ai_only"]["failure_status_counts"] == {"provider_failure": 7}
    assert report["captured_live_field_signal_audit"]["ai_plus_rag"]["mentions_field"] is False


def test_schema_invalid_model_output_is_reported_without_saving_response_text():
    cases, _ = _data()
    case = next(item for item in cases if item["case_id"] == "synthetic_flat_role_positive")
    config = AIConfig(enabled=True, provider="gemini", model="fixture", api_key="fixture")
    result = ai_result(_inventory_for_case(case), config,
                       provider=_FixedProvider('{"proposals":[{}]}'))

    assert result["status"] == "invalid_response"
    assert result["error_code"]
    assert result["output_sha256"]
    assert "response" not in result


def test_behavior_claim_flag_is_sentence_scoped():
    assert _unsupported_behavior_claim_flag(
        "The operation accepts this field. Its security meaning is only a hypothesis.")
    assert not _unsupported_behavior_claim_flag(
        "The field could be accepted if server-side binding occurs.")
