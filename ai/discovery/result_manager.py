"""Record Phase 11 case results without changing passive evidence."""

from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from urllib.parse import urlencode

from ai.config import AIConfig
from ai.discovery.deduplication import classify_proposals
from ai.discovery.evidence_gate import assess_proposed_pair
from ai.discovery.input_builder import build_discovery_input, input_coverage
from ai.reasoning import SemanticReasoner
from evidence.passive_dependencies import infer_passive_dependencies_from_har
from evidence.records import build_operation_inventory


TARGET_ORIGIN = "https://app.example.test"


def _json_scalars(value):
    if isinstance(value, dict):
        for child in value.values():
            yield from _json_scalars(child)
    elif isinstance(value, list):
        for child in value:
            yield from _json_scalars(child)
    elif isinstance(value, (str, int)) and not isinstance(value, bool):
        yield str(value)


def _evidence_supported_pairs(case: dict) -> set[tuple[int, int]]:
    """Evaluation-only exact handoff check; values never enter the report."""
    producers = {}
    consumers = {}
    for index, entry in enumerate(case["entries"]):
        for value in set(_json_scalars(entry.get("response_json", {}))):
            producers.setdefault(value, set()).add(index)
        request_values = set(_json_scalars(entry.get("request_json", {})))
        request_values.update(str(value) for value in entry.get("query", {}).values())
        request_values.update(str(value) for value in entry.get("form", {}).values())
        for value in request_values:
            consumers.setdefault(value, set()).add(index)
    supported = set()
    for value in producers.keys() & consumers.keys():
        if len(producers[value]) == len(consumers[value]) == 1:
            source = next(iter(producers[value]))
            target = next(iter(consumers[value]))
            if source < target:
                supported.add((source, target))
    return supported


def _case_har(case: dict) -> bytes:
    entries = []
    for index, item in enumerate(case["entries"]):
        url = TARGET_ORIGIN + item["route"]
        query = item.get("query") or {}
        if query:
            url += "?" + urlencode(query)
        request = {"method": item["method"], "url": url,
                   "queryString": [{"name": name, "value": value}
                                   for name, value in query.items()]}
        if "request_json" in item:
            request["postData"] = {"mimeType": "application/json",
                                   "text": json.dumps(item["request_json"])}
        if "form" in item:
            request["postData"] = {
                "mimeType": "application/x-www-form-urlencoded",
                "text": urlencode(item["form"]),
                "params": [{"name": name, "value": value}
                           for name, value in item["form"].items()],
            }
        response_content = {"mimeType": "application/json",
                            "text": json.dumps(item.get("response_json", {}))}
        start_seconds, duration_ms = case.get("timing", [[index, 5] for index in range(len(case["entries"]))])[index]
        entries.append({
            "startedDateTime": f"2026-08-01T00:00:{start_seconds:02d}.000Z",
            "time": duration_ms,
            "request": request,
            "response": {"status": 200, "content": response_content},
        })
        if index in case.get("omit_timing", []):
            entries[-1].pop("startedDateTime")
            entries[-1].pop("time")
    return (json.dumps({"log": {"version": "1.2", "entries": entries}},
                       sort_keys=True, separators=(",", ":")) + "\n").encode()


def evaluate_case(case: dict, *, config: AIConfig, mode: str,
                  provider=None) -> dict[str, object]:
    har_bytes = _case_har(case)
    with TemporaryDirectory(prefix="phase11-har-") as temporary:
        path = Path(temporary) / "case.har"
        path.write_bytes(har_bytes)
        passive = infer_passive_dependencies_from_har(path, TARGET_ORIGIN)
        if "contexts" in case:
            refs = {f"HAR-{index:04d}": item for index, item in enumerate(case["contexts"])}
            observations = [replace(item,
                                    principal_ref=refs.get(item.source_reference, {}).get("principal_ref"),
                                    session_ref=refs.get(item.source_reference, {}).get("session_ref"))
                            for item in passive.inventory.observations]
            passive = replace(passive, inventory=build_operation_inventory(observations))
        reasoning_input = build_discovery_input(path, passive, mode=mode)
    observation_by_reference = {item.source_reference: item.observation_id
                                for item in passive.inventory.observations}
    operation_by_observation = {observation_id: operation.operation_id
                                for operation in passive.inventory.operations
                                for observation_id in operation.observation_ids}

    def operation_at(index: int) -> str:
        return operation_by_observation[observation_by_reference[f"HAR-{index:04d}"]]

    labels = {(operation_at(left), operation_at(right))
              for left, right in case["labelled_relationships"]}
    ground_truth_ids = {(operation_at(left), operation_at(right)):
                        f"GT-{case['case_id']}-{left}-{right}"
                        for left, right in case["labelled_relationships"]}
    independently_supported = {(operation_at(left), operation_at(right))
                               for left, right in _evidence_supported_pairs(case)}
    baseline = {(item.producer_operation_id, item.consumer_operation_id)
                for item in passive.dependency_candidates}
    started = perf_counter()
    discovery = SemanticReasoner(config, provider=provider).discover(
        reasoning_input,
        inventory=passive.inventory,
        dependencies=passive.dependency_candidates if mode == "combined" else (),
        resource_relationships=passive.resource_relationships,
    )
    latency = round(perf_counter() - started, 4)
    classifications = classify_proposals(discovery.proposals, discovery.verifications, passive)
    proposal_by_id = {proposal.proposal_id: proposal for proposal in discovery.proposals}
    support_records = tuple({
        **record,
        "producer_observation_id": observation_by_reference[f"HAR-{record['producer_index']:04d}"],
        "consumer_observation_id": observation_by_reference[f"HAR-{record['consumer_index']:04d}"],
    } for record in case.get("support_records", []))
    with TemporaryDirectory(prefix="phase11-gate-") as temporary:
        gate_path = Path(temporary) / "case.har"
        gate_path.write_bytes(har_bytes)
        for item in classifications:
            item["evidence_gate"] = [
                {"operation_pair": pair,
                 **assess_proposed_pair(gate_path, passive, pair[0], pair[1],
                                        proposal_by_id[item["proposal_id"]].evidence_refs,
                                        support_records,
                                        allow_controlled_fixture=True)}
                for pair in item["operation_pairs"]
            ]
    ai_pairs = {tuple(pair) for item in classifications
                if item["structural_status"] == "structurally_valid"
                and item["category"] != "duplicate"
                for pair in item["operation_pairs"]}
    gated_pairs = {tuple(gate["operation_pair"])
                   for item in classifications if item["structural_status"] == "structurally_valid"
                   and item["category"] != "duplicate"
                   for gate in item["evidence_gate"] if gate["state"] == "supported"}
    new_pairs = ai_pairs - baseline
    combined_pairs = baseline | new_pairs
    coverage = input_coverage(reasoning_input, passive)
    for item in classifications:
        item["depends_on_truncated_context"] = bool(coverage["context_truncated"])
    return {
        "application_id": "synthetic-app-v1",
        "case_id": case["case_id"],
        "kind": case["kind"],
        "mode": mode,
        "input_evidence_sha256": sha256(har_bytes).hexdigest(),
        "input_context_sha256": discovery.input_sha256,
        "labelled_pairs": [list(item) for item in sorted(labels)],
        "ground_truth_relationships": [
            {"ground_truth_id": ground_truth_ids[pair], "operation_pair": list(pair)}
            for pair in sorted(labels)
        ],
        "recovered_ground_truth_ids": sorted(ground_truth_ids[pair] for pair in ai_pairs & labels),
        "additional_recovered_ground_truth_ids": sorted(ground_truth_ids[pair] for pair in new_pairs & labels),
        "labelled_pairs_with_exact_handoff_support": [list(item) for item in sorted(labels & independently_supported)],
        "deterministic_pairs": [list(item) for item in sorted(baseline)],
        "missed_labelled_pairs": [list(item) for item in sorted(labels - baseline)],
        "ambiguous_correlation_statuses": sorted(item.status for item in passive.correlations
                                                  if item.status.startswith("ambiguous_") or item.status in {
                                                      "temporal_overlap", "capture_order_only",
                                                      "timestamp_completion_unknown", "entry_order_conflict",
                                                  }),
        "ai_pairs": [list(item) for item in sorted(ai_pairs)],
        "gated_pairs": [list(item) for item in sorted(gated_pairs)],
        "gated_correct": len(gated_pairs & labels),
        "gated_missed": len(labels - gated_pairs),
        "gated_false_positives": len(gated_pairs - labels),
        "gated_unresolved": sum(gate["state"] == "unresolved" for item in classifications
                                for gate in item["evidence_gate"]),
        "additional_pairs": [list(item) for item in sorted(new_pairs)],
        "combined_pairs": [list(item) for item in sorted(combined_pairs)],
        "coverage": coverage,
        "discovery": discovery.to_dict(),
        "proposal_classifications": classifications,
        "latency_seconds": latency,
        "api_cost_usd": None,
        "baseline_correct": len(baseline & labels),
        "ai_correct": len(ai_pairs & labels),
        "ai_false_positives": len(ai_pairs - labels),
        "additional_correct": len(new_pairs & labels),
        "additional_correct_with_exact_handoff_support": len(new_pairs & labels & independently_supported),
        "additional_false_positives": len(new_pairs - labels),
        "missed_recovered": len((labels - baseline) & new_pairs),
    }
