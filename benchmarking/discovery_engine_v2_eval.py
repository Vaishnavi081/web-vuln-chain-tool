"""Evaluate passive producer-consumer dependency extraction on frozen HAR cases."""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

from evidence.candidates import analyze_offline_candidates
from evidence.diagnostics import assess_contract_readiness
from evidence.passive_dependencies import (
    infer_passive_dependencies_from_har,
    longest_workflow_paths,
)

DEFAULT_DIR = Path(__file__).resolve().parents[1] / "data/discovery_engine_v2"
_SPLITS = ("development", "holdout")


def _edge_key(item: dict) -> tuple[str, str, str]:
    return (
        item["producer_finding_id"],
        item["consumer_finding_id"],
        item["correlation_kind"],
    )


def _expected_edge_key(item: dict) -> tuple[str, str, str]:
    return (
        item["producer_finding_id"],
        item["consumer_finding_id"],
        item["correlation_kind"],
    )


def evaluate() -> dict:
    truth = json.loads((DEFAULT_DIR / "ground_truth.json").read_text(encoding="utf-8"))
    if (truth.get("schema_version") != 1
            or not isinstance(truth.get("cases"), dict)):
        raise ValueError("v2 ground truth must use schema_version 1 and a cases map")
    results = {}
    evaluated_case_ids = set()
    for split in _SPLITS:
        case_results = []
        files = sorted((DEFAULT_DIR / split).glob("*.har"))
        listed_ids = {path.stem for path in files}
        if listed_ids - set(truth["cases"]):
            raise ValueError(f"{split} contains a HAR without frozen ground truth")
        evaluated_case_ids.update(listed_ids)
        for path in files:
            label = truth["cases"][path.stem]
            result = infer_passive_dependencies_from_har(path, "https://app.example.test")
            predicted = [
                {
                    "dependency_id": item.dependency_id,
                    "producer_finding_id": item.producer_finding_id,
                    "consumer_finding_id": item.consumer_finding_id,
                    "correlation_kind": item.correlation_kind,
                    "interpretation": item.interpretation,
                    "value_correlation_id": item.value_correlation_id,
                    "producer_location": item.producer_location,
                    "consumer_location": item.consumer_location,
                }
                for item in result.dependencies
            ]
            expected_counts = Counter(
                _expected_edge_key(item) for item in label["expected_dependency_edges"]
            )
            predicted_counts = Counter(_edge_key(item) for item in predicted)
            correct = sum((expected_counts & predicted_counts).values())
            paths = longest_workflow_paths(result)
            max_nodes = max((item["node_count"] for item in paths), default=0)
            readiness = assess_contract_readiness(result.inventory)
            security_candidates = analyze_offline_candidates(
                result.inventory, readiness, result.resource_relationships
            )
            relationship_statuses = []
            operation_by_observation = {
                observation_id: operation.operation_id
                for operation in result.inventory.operations
                for observation_id in operation.observation_ids
            }
            for claim in result.resource_claims:
                assessment = result.resource_relationships.assess(
                    operation_by_observation[claim.left_observation_id],
                    operation_by_observation[claim.right_observation_id],
                )
                relationship_statuses.append(assessment.status)
            resource_pair_assessments = []
            for left_index, left in enumerate(result.inventory.operations):
                for right in result.inventory.operations[left_index + 1:]:
                    assessment = result.resource_relationships.assess(
                        left.operation_id, right.operation_id
                    )
                    resource_pair_assessments.append({
                        "left_route": left.route_template,
                        "left_method": left.method,
                        "right_route": right.route_template,
                        "right_method": right.method,
                        "status": assessment.status,
                        "reason_codes": list(assessment.reason_codes),
                        "supporting_evidence_count": len(assessment.supporting_evidence_ids),
                        "contradicting_evidence_count": len(assessment.contradicting_evidence_ids),
                    })
            case_results.append({
                "case_id": path.stem,
                "raw_har_entry_count": result.diagnostics["har_entry_count"],
                "imported_finding_ids": sorted(
                    item.source_reference for item in result.inventory.observations
                    if item.source_reference is not None
                ),
                "expected_dependency_edge_count": len(label["expected_dependency_edges"]),
                "predicted_dependency_edge_count": len(predicted),
                "correct_dependency_edge_count": correct,
                "false_positive_dependency_edge_count": sum(
                    (predicted_counts - expected_counts).values()
                ),
                "missed_dependency_edge_count": sum(
                    (expected_counts - predicted_counts).values()
                ),
                "dependency_edges": predicted,
                "resource_relationship_pair_assessments": resource_pair_assessments,
                "expected_max_workflow_nodes": label["expected_max_workflow_nodes"],
                "actual_max_workflow_nodes": max_nodes,
                "workflow_length_matches_ground_truth": (
                    max_nodes == label["expected_max_workflow_nodes"]
                ),
                "workflow_paths": paths,
                "expected_inferred_resource_reference_count": (
                    label["expected_inferred_resource_reference_count"]
                ),
                "actual_inferred_resource_reference_count": len(result.resource_claims),
                "inferred_resource_relationship_statuses": relationship_statuses,
                "security_candidate_count": len(security_candidates.proposals),
                "repeat_run_deterministic": _repeat_run_deterministic(path),
                "all_edges_cite_imported_observations": all(
                    edge.producer_finding_id in {
                        item.source_reference for item in result.inventory.observations
                    }
                    and edge.consumer_finding_id in {
                        item.source_reference for item in result.inventory.observations
                    }
                    for edge in result.dependencies
                ),
                "matched_reference_values_retained": (
                    result.diagnostics["matched_reference_values_retained"]
                ),
                "ambiguous_repeated_value_count": (
                    result.diagnostics["ambiguous_repeated_value_count"]
                ),
            })
        if not case_results:
            raise ValueError(f"{split} contains no HAR cases")
        expected_count = sum(item["expected_dependency_edge_count"] for item in case_results)
        predicted_count = sum(item["predicted_dependency_edge_count"] for item in case_results)
        correct_count = sum(item["correct_dependency_edge_count"] for item in case_results)
        false_count = sum(item["false_positive_dependency_edge_count"] for item in case_results)
        missed_count = sum(item["missed_dependency_edge_count"] for item in case_results)
        labels_for_split = {
            case_id: truth["cases"][case_id]
            for case_id in sorted(item["case_id"] for item in case_results)
        }
        results[split] = {
            "case_count": len(case_results),
            "expected_dependency_edge_count": expected_count,
            "predicted_dependency_edge_count": predicted_count,
            "correct_dependency_edge_count": correct_count,
            "false_positive_dependency_edge_count": false_count,
            "missed_dependency_edge_count": missed_count,
            "precision": correct_count / predicted_count if predicted_count else None,
            "recall": correct_count / expected_count if expected_count else None,
            "ground_truth_sha256": hashlib.sha256(
                json.dumps(labels_for_split, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
            "cases": case_results,
        }

    if evaluated_case_ids != set(truth["cases"]):
        raise ValueError("development and holdout HAR IDs must exactly match frozen ground truth")

    return {
        "schema_version": 1,
        "report_id": "discovery-engine-v2-passive-dependencies",
        "ground_truth_dataset_id": truth["dataset_id"],
        "holdout_protocol": "frozen_before_implementation; exploratory_smoke_access_during_development",
        "interpretation": (
            "Exact output-to-input recurrence supports a workflow dependency. "
            "Path reuse is only an inferred resource reference. Neither implies a vulnerability."
        ),
        "matched_reference_values_retained": False,
        "splits": results,
    }


def _repeat_run_deterministic(path: Path) -> bool:
    first = infer_passive_dependencies_from_har(path, "https://app.example.test")
    second = infer_passive_dependencies_from_har(path, "https://app.example.test")
    return first == second


def main() -> int:
    report = evaluate()
    output = DEFAULT_DIR / "report.json"
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
