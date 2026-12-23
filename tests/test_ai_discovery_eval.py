import json
from pathlib import Path

from ai.config import AIConfig
from ai.discovery.result_manager import evaluate_case
from ai.providers.base import ProviderCompletion


ROOT = Path(__file__).resolve().parents[1]


def _case(split, case_id):
    cases = json.loads((ROOT / f"data/ai_discovery_v1/{split}.json").read_text())["cases"]
    return next(item for item in cases if item["case_id"] == case_id)


class PairProvider:
    def __init__(self, *, prefer_dependency=False):
        self.prefer_dependency = prefer_dependency

    def complete(self, *, user_prompt, **_kwargs):
        payload = user_prompt.split("<evidence>", 1)[1].split("</evidence>", 1)[0]
        evidence = json.loads(payload)
        operation_by_route = {item["route_template"]: item for item in evidence["operations"]}
        routes = sorted(operation_by_route)
        source = operation_by_route[routes[0]]
        target = operation_by_route[routes[1]]
        dependency = evidence["dependencies"][0] if self.prefer_dependency else None
        if dependency:
            operation_by_id = {item["operation_id"]: item for item in evidence["operations"]}
            source = operation_by_id[dependency["producer_operation_id"]]
            target = operation_by_id[dependency["consumer_operation_id"]]
        proposal = {
            "proposal_id": "AI-P-fixture",
            "relationship_type": "workflow_dependency",
            "source_operation_ids": [source["operation_id"]],
            "target_operation_ids": [target["operation_id"]],
            "evidence_refs": [source["observation_ids"][0], target["observation_ids"][0]],
            "explanation": "The operations may share a workflow.",
            "assumptions": [], "missing_evidence": [], "uncertainty": "high",
        }
        if dependency:
            proposal["evidence_refs"] = [dependency["producer_observation_id"],
                                          dependency["consumer_observation_id"]]
            proposal["dependency_candidate_ids"] = [dependency["dependency_id"]]
        return ProviderCompletion(json.dumps({"proposals": [proposal]}), "fixture", "fixture")


def _config():
    return AIConfig(enabled=True, provider="gemini", model="fixture", api_key="fixture")


def test_new_labelled_query_handoff_can_be_scored_independently():
    result = evaluate_case(_case("development", "dev_query_handoff"),
                           config=_config(), mode="ai_only", provider=PairProvider())

    assert result["deterministic_pairs"] == []
    assert result["additional_correct"] == 1
    assert result["missed_recovered"] == 1
    assert result["ai_false_positives"] == 0
    assert result["coverage"]["operations_included"] == 2
    assert result["discovery"]["verifications"][0]["evidence_support_status"] == "not_established"


def test_ambiguous_proposal_is_counted_as_a_false_positive():
    result = evaluate_case(_case("development", "dev_ambiguous_repeat"),
                           config=_config(), mode="ai_only", provider=PairProvider())

    assert result["coverage"]["ambiguous_relationships_available"] == 1
    assert result["ai_false_positives"] == 1
    assert result["proposal_classifications"][0]["category"] == "ambiguous"


def test_combined_mode_does_not_credit_an_existing_edge_as_additional():
    case = _case("holdout", "holdout_three_stage")
    result = evaluate_case(case, config=_config(), mode="combined",
                           provider=PairProvider(prefer_dependency=True))

    assert len(result["deterministic_pairs"]) == 1
    assert len(result["missed_labelled_pairs"]) == 1
    assert result["additional_correct"] == 0
    assert result["proposal_classifications"][0]["category"] == "already_known"
    assert result["discovery"]["config"]["model"] == "fixture"


def test_distinct_principal_context_is_preserved_for_a_legitimate_handoff():
    result = evaluate_case(_case("ambiguity_dev", "amb_distinct_context"),
                           config=_config(), mode="ai_only", provider=PairProvider())

    assert result["ground_truth_relationships"][0]["ground_truth_id"] == (
        "GT-amb_distinct_context-0-1"
    )
    assert result["coverage"]["observations_included"] == 2
    verification = result["discovery"]["verifications"][0]
    assert verification["context_relation"] == "distinct_principal_and_session"
    assert verification["classification"] == "inferred"
