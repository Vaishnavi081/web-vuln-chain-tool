import json
from dataclasses import replace
from pathlib import Path

from ai.config import AIConfig
from ai.providers.base import ProviderCompletion, ProviderError
from ai.reasoning import SemanticReasoner, build_reasoning_input, run_semantic_discovery, verify_proposal
from ai.schemas import SchemaValidationError, SemanticProposal, parse_semantic_response
from evidence.passive_dependencies import infer_passive_dependencies_from_har
from evidence.records import build_operation_inventory, observation_from_finding


ROOT = Path(__file__).resolve().parents[1]
HAR = ROOT / "data/discovery_engine_v2_1/development/unique_response_to_path.har"
TARGET = "https://app.example.test"


def _result():
    return infer_passive_dependencies_from_har(HAR, TARGET)


def _model_response(result):
    edge = result.dependency_candidates[0]
    return json.dumps({
        "proposals": [{
            "proposal_id": "AI-P001",
            "relationship_type": "workflow_dependency",
            "source_operation_ids": [edge.producer_operation_id],
            "target_operation_ids": [edge.consumer_operation_id],
            "evidence_refs": [edge.producer_observation_id, edge.consumer_observation_id],
            "dependency_candidate_ids": [edge.dependency_id],
            "explanation": "The later operation may consume a value produced by the earlier operation.",
            "assumptions": ["The value has the same application-level meaning."],
            "missing_evidence": ["Independent resource identity evidence."],
            "uncertainty": "medium",
        }]
    })


class FakeProvider:
    def __init__(self, text):
        self.text = text
        self.calls = 0

    def complete(self, **kwargs):
        self.calls += 1
        return ProviderCompletion(self.text, "fake", "fixture-model")


def test_input_is_sanitized_and_disabled_by_default_without_calling_provider():
    result = _result()
    fake = FakeProvider(_model_response(result))

    output = run_semantic_discovery(result, provider=fake)

    assert output.status == "disabled"
    assert output.structurally_valid_proposals == ()
    assert fake.calls == 0
    serialized = build_reasoning_input(result).to_json()
    assert "obj-K7P4" not in serialized
    assert "private" not in serialized.casefold()


def test_structured_response_accepts_illustrative_ai_proposal_id_and_rejects_unknown_fields():
    result = _result()
    parsed = parse_semantic_response(_model_response(result))
    assert parsed[0].proposal_id == "AI-P001"
    assert parsed[0].relationship_type == "workflow_dependency"

    invalid = json.loads(_model_response(result))
    invalid["proposals"][0]["invented_evidence"] = ["EO-not-real"]
    try:
        parse_semantic_response(invalid)
    except SchemaValidationError as exc:
        assert exc.reason_code == "UNKNOWN_PROPOSAL_FIELD"
    else:
        raise AssertionError("unknown model fields must be rejected")


def test_verifier_checks_ids_direction_and_keeps_inference_distinct():
    result = _result()
    edge = result.dependency_candidates[0]
    proposal = parse_semantic_response(_model_response(result))[0]

    verification = verify_proposal(
        proposal, result.inventory, result.dependency_candidates,
        resource_relationships=result.resource_relationships,
    )
    assert verification.structural_status == "structurally_valid"
    assert verification.evidence_support_status == "supported"
    assert verification.classification == "inferred"
    assert "DETERMINISTIC_DEPENDENCY_SUPPORTS_WORKFLOW_DIRECTION" in verification.reason_codes
    assert verification.checked_observation_ids == (
        edge.producer_observation_id, edge.consumer_observation_id,
    )

    bad = SemanticProposal(
        proposal.proposal_id, proposal.relationship_type,
        proposal.source_operation_ids, proposal.target_operation_ids,
        ("EO-not-in-inventory",), proposal.explanation,
        proposal.assumptions, proposal.missing_evidence, proposal.uncertainty,
        proposal.dependency_candidate_ids,
    )
    rejected = verify_proposal(bad, result.inventory, result.dependency_candidates)
    assert rejected.structural_status == "rejected"
    assert "UNKNOWN_EVIDENCE_REF" in rejected.reason_codes


def test_provider_failure_is_recorded_and_does_not_raise_or_change_deterministic_result():
    result = _result()

    class BrokenProvider:
        def complete(self, **kwargs):
            raise ProviderError("network_error", "fixture provider unavailable")

    config = AIConfig(enabled=True, provider="gemini", model="fixture-model", api_key="fixture-key")
    output = run_semantic_discovery(result, config=config, provider=BrokenProvider())

    assert output.status == "model_unavailable"
    assert output.error_code == "network_error"
    assert output.proposals == ()
    assert result.dependency_candidates == _result().dependency_candidates


def test_success_records_provider_model_prompt_version_and_verification():
    result = _result()
    config = AIConfig(enabled=True, provider="groq", model="fixture-model", api_key="fixture-key")
    output = run_semantic_discovery(
        result, config=config, provider=FakeProvider(_model_response(result))
    )

    assert output.status == "completed"
    assert output.config["provider"] == "groq"
    assert output.config["model"] == "fixture-model"
    assert output.prompt_version == "semantic-discovery-v1.3"
    assert output.prompt_sha256
    assert output.output_sha256 == __import__("hashlib").sha256(_model_response(result).encode()).hexdigest()
    assert output.structurally_valid_proposals[0].proposal_id == "AI-P001"
    assert output.to_dict()["verifications"][0]["classification"] == "inferred"


def test_valid_references_without_a_deterministic_edge_remain_inferred_and_unsupported():
    result = _result()
    proposal = replace(
        parse_semantic_response(_model_response(result))[0],
        dependency_candidate_ids=(),
    )

    verification = verify_proposal(proposal, result.inventory, dependencies=())

    assert verification.structural_status == "structurally_valid"
    assert verification.classification == "inferred"
    assert verification.evidence_support_status == "not_established"
    assert "TEMPORAL_SUPPORT_NOT_ESTABLISHED" in verification.reason_codes


def test_known_but_unbound_observation_is_rejected_as_relationship_support():
    result = _result()
    proposal = replace(
        parse_semantic_response(_model_response(result))[0],
        dependency_candidate_ids=(),
    )
    unbound = replace(result.inventory.observations[0],
                      observation_id="EO-unbound-review", method=None)
    inventory = build_operation_inventory([*result.inventory.observations, unbound])
    proposal = replace(proposal, evidence_refs=proposal.evidence_refs + (unbound.observation_id,))

    verification = verify_proposal(proposal, inventory)

    assert verification.structural_status == "rejected"
    assert "EVIDENCE_NOT_BOUND_TO_OPERATION" in verification.reason_codes


def test_reversed_deterministic_dependency_is_conflicting_and_rejected():
    result = _result()
    proposal = parse_semantic_response(_model_response(result))[0]
    reversed_proposal = replace(
        proposal,
        source_operation_ids=proposal.target_operation_ids,
        target_operation_ids=proposal.source_operation_ids,
    )

    verification = verify_proposal(
        reversed_proposal, result.inventory, result.dependency_candidates,
    )

    assert verification.structural_status == "rejected"
    assert verification.evidence_support_status == "conflicting"
    assert "DEPENDENCY_DIRECTION_CONFLICT" in verification.reason_codes


def test_principal_and_session_differences_remain_explicit_without_rejection():
    def observation(reference, route, method, principal, session):
        value = observation_from_finding({
            "type": "endpoint", "source": "har", "finding_id": reference,
            "value": f"https://app.example.test{route}",
            "detail": {"method": method},
        })
        return replace(value, principal_ref=principal, session_ref=session)

    source = observation("HAR-1000", "/start", "POST", "P-source", "S-source")
    target = observation("HAR-1001", "/finish", "POST", "P-target", "S-target")
    inventory = build_operation_inventory([source, target])
    source_operation = next(item for item in inventory.operations if item.route_template == "/start")
    target_operation = next(item for item in inventory.operations if item.route_template == "/finish")
    proposal = SemanticProposal(
        "AI-P-context", "workflow_dependency", (source_operation.operation_id,),
        (target_operation.operation_id,), (source.observation_id, target.observation_id),
        "These operations may participate in one workflow.", (), (), "unknown",
    )

    verification = verify_proposal(proposal, inventory)

    assert verification.structural_status == "structurally_valid"
    assert verification.classification == "inferred"
    assert verification.evidence_support_status == "not_established"
    assert verification.context_relation == "distinct_principal_and_session"
    assert "CONTEXT_DIFFERENCE_RETAINED_AS_HYPOTHESIS" in verification.reason_codes


def test_relevant_groups_keep_ambiguous_correlation_records():
    case = ROOT / "data/discovery_engine_v2_1/holdout/same_value_different_sessions.har"
    result = infer_passive_dependencies_from_har(case, TARGET)

    reasoning_input = build_reasoning_input(result)
    serialized = reasoning_input.to_json()

    assert len(reasoning_input.operations) == len(result.inventory.operations)
    assert reasoning_input.groups
    assert reasoning_input.correlations[0].status == "ambiguous_multiple_producers_and_consumers"
    assert reasoning_input.groups[0].correlation_ids == (
        reasoning_input.correlations[0].correlation_id,
    )
    assert '"value":' not in serialized


def test_shared_field_names_alone_do_not_merge_operations_into_a_group():
    observations = []
    for index in range(5):
        observations.append(observation_from_finding({
            "type": "endpoint", "source": "har", "finding_id": f"HAR-{index:04d}",
            "value": f"https://app.example.test/route-{index}",
            "detail": {"method": "POST", "body_fields": ["commonField"]},
        }))
    inventory = build_operation_inventory(observations)

    reasoning_input = build_reasoning_input(inventory)

    assert len(reasoning_input.groups) == 5
    assert all(len(group.operation_ids) == 1 for group in reasoning_input.groups)


def test_relevant_input_caps_groups_and_reports_omitted_operations():
    observations = []
    for index in range(40):
        observations.append(observation_from_finding({
            "type": "endpoint", "source": "har", "finding_id": f"HAR-{index:04d}",
            "value": f"https://app.example.test/route-{index}",
            "detail": {"method": "GET"},
        }))
    inventory = build_operation_inventory(observations)

    reasoning_input = build_reasoning_input(inventory)

    assert len(reasoning_input.groups) == 32
    assert len(reasoning_input.operations) == 32
    assert dict(reasoning_input.truncation)["operations_omitted"] == 8


def test_reasoner_rejects_inventory_reference_omitted_from_presented_input():
    result = _result()
    proposal = parse_semantic_response(_model_response(result))[0]
    full_input = build_reasoning_input(result)
    shortened = replace(full_input, operations=full_input.operations[:1])
    config = AIConfig(enabled=True, provider="gemini", model="fixture-model", api_key="fixture-key")

    output = SemanticReasoner(config, provider=FakeProvider(_model_response(result))).discover(
        shortened, inventory=result.inventory, dependencies=result.dependency_candidates,
    )

    assert output.verifications[0].structural_status == "rejected"
    assert "REFERENCE_OUTSIDE_PRESENTED_INPUT" in output.verifications[0].reason_codes
