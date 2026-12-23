"""Replay a frozen interaction inventory through current passive discovery."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from evidence.candidates import analyze_offline_candidates  # noqa: E402
from evidence.diagnostics import assess_contract_readiness  # noqa: E402
from evidence.records import EvidenceObservation, build_operation_inventory  # noqa: E402
from evidence.relationships import (  # noqa: E402
    ResourceRelationshipClaim,
    build_resource_relationship_model,
)
from benchmarking.live_candidate_discovery_eval import (  # noqa: E402
    _route_matches,
    _validate_ground_truth,
)


RUN_DIR = ROOT / "data/live_candidate_discovery_v3/runs/tenant-membership-live-02"
DISCOVERY_PATH = RUN_DIR / "discovery-frozen.json"
CAPTURE_PATH = RUN_DIR / "interaction-capture.json"
GROUND_TRUTH_PATH = (
    ROOT
    / "data/live_candidate_discovery_v3/tenant-membership-interaction-ground-truth-v1.json"
)
OUTPUT_PATH = RUN_DIR / "candidate-replay-v1.json"


def _sha256(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def _candidate_matches(
    candidate: dict, operations: dict[str, dict], label: dict
) -> bool:
    if candidate.get("family") != label.get("family"):
        return False
    roles = {
        role: operations[operation_id]
        for role, operation_id in candidate.get("operation_roles", [])
        if operation_id in operations
    }
    expected_roles = label["roles"]
    return set(roles) == set(expected_roles) and all(
        roles[role]["method"].upper() == expected["method"].upper()
        and _route_matches(expected["route"], roles[role]["route_template"])
        for role, expected in expected_roles.items()
    )


def replay_frozen(
    discovery_path: Path = DISCOVERY_PATH,
    capture_path: Path = CAPTURE_PATH,
    ground_truth_path: Path = GROUND_TRUTH_PATH,
    output_path: Path = OUTPUT_PATH,
) -> dict:
    discovery_path = discovery_path.expanduser().resolve()
    capture_path = capture_path.expanduser().resolve()
    ground_truth_path = ground_truth_path.expanduser().resolve()
    output_path = output_path.expanduser().resolve()
    snapshot = json.loads(discovery_path.read_text(encoding="utf-8"))
    capture = json.loads(capture_path.read_text(encoding="utf-8"))
    if capture.get("run_id") != snapshot.get("run_id") or capture.get(
        "discovery_artifact", {}
    ).get("sha256") != _sha256(discovery_path):
        raise ValueError(
            "interaction capture does not bind to this frozen discovery snapshot"
        )
    ground_truth_bytes = ground_truth_path.read_bytes()
    ground_truth = _validate_ground_truth(json.loads(ground_truth_bytes))
    observations = [EvidenceObservation(**item) for item in snapshot["observations"]]
    inventory = build_operation_inventory(observations)
    claims = [
        ResourceRelationshipClaim(
            left_observation_id=item["left_observation_id"],
            right_observation_id=item["right_observation_id"],
            left_resource_ref=item["left_resource_ref"],
            right_resource_ref=item["right_resource_ref"],
            comparison=item["comparison"],
            basis=item["basis"],
        )
        for item in snapshot["resource_relationships"]["evidence"]
    ]
    relationships = build_resource_relationship_model(inventory, claims)
    analysis = analyze_offline_candidates(
        inventory, assess_contract_readiness(inventory), relationships
    )
    operations = {
        item.operation_id: {
            "method": item.method,
            "route_template": item.route_template,
        }
        for item in inventory.operations
    }
    labels = ground_truth["relationships"]
    matched_indices = set()
    candidate_results = []
    for candidate in analysis.proposals:
        candidate_record = asdict(candidate)
        label_index = next(
            (
                index
                for index, label in enumerate(labels)
                if index not in matched_indices
                and _candidate_matches(candidate_record, operations, label)
            ),
            None,
        )
        if label_index is not None:
            matched_indices.add(label_index)
        candidate_results.append(
            {
                "candidate_id": candidate.candidate_id,
                "result": "matched" if label_index is not None else "false_positive",
                "matched_label_index": label_index,
            }
        )
    label_results = [
        {
            "label_index": index,
            "status": "matched" if index in matched_indices else "missed",
        }
        for index in range(len(labels))
    ]
    result = {
        "schema_version": 1,
        "baseline_run_id": snapshot["run_id"],
        "input_discovery_sha256": _sha256(discovery_path),
        "input_interaction_capture_sha256": _sha256(capture_path),
        "ground_truth_dataset_id": ground_truth["dataset_id"],
        "ground_truth_sha256": sha256(ground_truth_bytes).hexdigest(),
        "replayed_same_frozen_capture": True,
        "profile_loaded": False,
        "fixture_modified": False,
        "ground_truth_modified": False,
        "validation_contract_modified": False,
        "validation_requests_dispatched": 0,
        "interaction_link_evidence": [asdict(item) for item in relationships.evidence],
        "candidate_count": len(analysis.proposals),
        "matched_count": len(matched_indices),
        "false_positive_count": sum(
            item["result"] == "false_positive" for item in candidate_results
        ),
        "label_results": label_results,
        "candidate_results": candidate_results,
        "candidates": [asdict(item) for item in analysis.proposals],
        "rejection_count": len(analysis.rejections),
        "diagnostics": {
            "request_budget_used": capture["request_ledger"]["total_http_requests"],
            "request_ledger_status": capture["request_ledger"]["status"],
            "same_resource_evidence_count": len(relationships.evidence),
            "distinct_principal_relationship_count": sum(
                item.resource_relationship.principal_context_relation
                == "distinct_references"
                for item in analysis.proposals
            ),
        },
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--discovery", type=Path, default=DISCOVERY_PATH)
    parser.add_argument("--capture", type=Path, default=CAPTURE_PATH)
    parser.add_argument("--ground-truth", type=Path, default=GROUND_TRUTH_PATH)
    parser.add_argument("--output", type=Path, default=OUTPUT_PATH)
    arguments = parser.parse_args()
    print(
        json.dumps(
            replay_frozen(
                arguments.discovery,
                arguments.capture,
                arguments.ground_truth,
                arguments.output,
            ),
            indent=2,
            sort_keys=True,
        )
    )
