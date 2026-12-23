import json
from dataclasses import replace
from pathlib import Path

import pytest

from ai.discovery.evidence_gate import assess_proposed_pair
from ai.discovery.result_manager import TARGET_ORIGIN, _case_har, evaluate_case
from ai.config import AIConfig
from ai.providers.base import ProviderCompletion
from evidence.passive_dependencies import infer_passive_dependencies_from_har
from evidence.records import build_operation_inventory

ROOT = Path(__file__).resolve().parents[1]


def _config():
    return AIConfig(enabled=True, provider="gemini", model="fixture", api_key="fixture")


def _case(case_id):
    manifest = json.loads((ROOT / "data/ai_discovery_v1/evidence_gate_holdout.json").read_text())
    return next(case for case in manifest["cases"] if case["case_id"] == case_id)


def _assess(tmp_path, case_id, source_index=0, target_index=1, cited=True,
            support=None, allow_controlled_fixture=True):
    case = _case(case_id)
    path = tmp_path / "case.har"
    path.write_bytes(_case_har(case))
    result = infer_passive_dependencies_from_har(path, TARGET_ORIGIN)
    if "contexts" in case:
        observations = [replace(item,
                                principal_ref=case["contexts"][int(item.source_reference[4:])].get("principal_ref"),
                                session_ref=case["contexts"][int(item.source_reference[4:])].get("session_ref"))
                        for item in result.inventory.observations]
        result = replace(result, inventory=build_operation_inventory(observations))
    observations = {item.source_reference: item.observation_id for item in result.inventory.observations}
    operations = {observation_id: item.operation_id
                  for item in result.inventory.operations for observation_id in item.observation_ids}
    source_ref = observations[f"HAR-{source_index:04d}"]
    target_ref = observations[f"HAR-{target_index:04d}"]
    refs = (source_ref, target_ref) if cited else (source_ref,)
    records = ({**support, "producer_observation_id": source_ref,
                "consumer_observation_id": target_ref},) if support else ()
    return assess_proposed_pair(path, result, operations[source_ref], operations[target_ref],
                                refs, records, allow_controlled_fixture=allow_controlled_fixture)


@pytest.mark.parametrize("case_id,source,target,state,reason", [
    ("gate_unique", 0, 1, "unresolved", "NO_INDEPENDENT_DEPENDENCY_EVIDENCE"),
    ("gate_competing", 0, 2, "unresolved", "COMPETING_PRODUCERS"),
    ("gate_resolved", 0, 2, "unresolved", "NO_INDEPENDENT_DEPENDENCY_EVIDENCE"),
    ("gate_overlap", 0, 1, "unresolved", "TEMPORAL_OVERLAP_OR_REVERSE"),
    ("gate_cross_principal", 0, 1, "unresolved", "NO_INDEPENDENT_DEPENDENCY_EVIDENCE"),
    ("gate_repeated_unrelated", 0, 1, "unresolved", "NO_INDEPENDENT_DEPENDENCY_EVIDENCE"),
    ("gate_unknown_context", 0, 1, "unresolved", "NO_INDEPENDENT_DEPENDENCY_EVIDENCE"),
    ("gate_missing_timing", 0, 1, "unresolved", "TIMING_UNKNOWN"),
])
def test_holdout_gate_decision(tmp_path, case_id, source, target, state, reason):
    decision = _assess(tmp_path, case_id, source, target)
    assert decision["state"] == state
    assert reason in decision["reason_codes"]


def test_uncited_endpoint_is_invalid(tmp_path):
    assert _assess(tmp_path, "gate_unique", cited=False)["state"] == "invalid"


def test_documented_dataflow_supports_structure_without_claiming_causality(tmp_path):
    decision = _assess(tmp_path, "gate_unique", support={
        "kind": "documented_dataflow", "document_ref": "fixture-spec-1",
        "producer_location": "/ticket", "consumer_location": "json/ticket",
    })
    assert decision["state"] == "supported"
    assert decision["evidence_level"] == "structural_dependency"
    assert decision["evidence_provenance"] == "documented"
    unsupported_document = _assess(tmp_path, "gate_unique", support={
        "kind": "documented_dataflow", "document_ref": "unknown-document",
        "producer_location": "/ticket", "consumer_location": "json/ticket",
    })
    assert unsupported_document["state"] == "unresolved"


def test_local_controlled_fixture_supports_causal_claim(tmp_path):
    support = {
        "kind": "controlled_fixture", "fixture": "resource_lookup",
        "produced_value": "G13-unique-71", "varied_value": "G13-unknown",
        "producer_location": "/ticket", "consumer_location": "json/ticket",
    }
    decision = _assess(tmp_path, "gate_unique", support=support)
    assert decision["state"] == "supported"
    assert decision["evidence_level"] == "causal_dependency"
    assert decision["evidence_provenance"] == "controlled"
    assert decision["controlled_fixture_trace"] == {
        "fixture": "resource_lookup", "baseline_observation": {"ok": True},
        "varied_observation": {"ok": False}, "input_varied": True,
    }
    ordinary_traffic = _assess(tmp_path, "gate_unique", support=support,
                               allow_controlled_fixture=False)
    assert ordinary_traffic["state"] == "unresolved"
    assert ordinary_traffic["evidence_level"] == "temporal_handoff"


class RawProvider:
    def __init__(self, response):
        self.response = response

    def complete(self, **_kwargs):
        return ProviderCompletion(self.response, "fixture", "fixture")


@pytest.mark.parametrize("response", ["{bad json", '{"proposals":[{"proposal_id":"P-only"}]}'])
def test_malformed_and_incomplete_proposals_are_invalid(response):
    result = evaluate_case(_case("gate_unique"), config=_config(), mode="ai_only",
                           provider=RawProvider(response))
    assert result["discovery"]["status"] == "invalid_response"
    assert result["gated_pairs"] == []
