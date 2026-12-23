"""Run focused experiments on missing and behavior-derived relationships."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from threading import Thread

from benchmarking.candidate_eval import _matches, _proposal_signature
from evidence.candidates import analyze_offline_candidates
from evidence.diagnostics import assess_contract_readiness
from evidence.records import build_operation_inventory, observation_from_finding
from evidence.relationships import ResourceRelationshipClaim, build_resource_relationship_model
from fixtures.positive_chain.server import PositiveMassAssignmentServer
from reasoning.react_loop import generate_hypotheses
from validation.evidence import evidence_assessment
from validation.validator import validate_hypothesis

DEFAULT_DIR = Path(__file__).resolve().parents[1] / "data/discovery_evaluation_v1_1"


def _build_findings(findings: list[dict], claim_specs: list[dict]):
    observations = [observation_from_finding(item) for item in findings]
    if any(item is None for item in observations):
        raise ValueError("experiment contains an unusable passive observation")
    inventory = build_operation_inventory(observations)
    observations_by_ref = {
        item.source_reference: item for item in inventory.observations
    }
    claims = []
    for item in claim_specs:
        left = observations_by_ref.get(item["left_finding_id"])
        right = observations_by_ref.get(item["right_finding_id"])
        if left is None or right is None:
            raise ValueError("resource claim references an absent passive observation")
        claims.append(ResourceRelationshipClaim(
            left.observation_id,
            right.observation_id,
            item["left_resource_ref"],
            item["right_resource_ref"],
            item["comparison"],
            item["basis"],
        ))
    relationships = build_resource_relationship_model(inventory, claims)
    readiness = assess_contract_readiness(inventory)
    analysis = analyze_offline_candidates(inventory, readiness, relationships)
    return inventory, relationships, readiness, analysis


def _score(inventory, analysis, labels: list[dict]) -> dict:
    operations = {item.operation_id: item for item in inventory.operations}
    observations = {item.observation_id: item for item in inventory.observations}
    matched = set()
    proposals = []
    for proposal in analysis.proposals:
        signature = _proposal_signature(proposal, operations, observations)
        label_index = next(
            (index for index, label in enumerate(labels)
             if index not in matched and _matches(signature, label)),
            None,
        )
        if label_index is not None:
            matched.add(label_index)
        proposals.append({
            "candidate_id": proposal.candidate_id,
            "family": proposal.family,
            "judgement": "matched" if label_index is not None else "false_positive",
            "label_index": label_index,
            "role_finding_ids": signature["roles"],
            "uncertainty": proposal.uncertainty,
            "validation_eligible": proposal.validation_eligible,
        })
    traceable = all(
        set(proposal.observation_ids) <= observations.keys()
        for proposal in analysis.proposals
    )
    return {
        "labelled_relationship_count": len(labels),
        "proposed_relationship_count": len(analysis.proposals),
        "correct_match_count": len(matched),
        "false_positive_count": len(analysis.proposals) - len(matched),
        "missed_relationship_count": len(labels) - len(matched),
        "proposals": proposals,
        "all_proposals_traceable": traceable,
    }


def _relationship_assessments(inventory, model, claim_specs: list[dict]) -> list[dict]:
    operation_by_observation = {
        observation_id: operation.operation_id
        for operation in inventory.operations
        for observation_id in operation.observation_ids
    }
    observation_by_reference = {
        item.source_reference: item for item in inventory.observations
    }
    output = []
    for spec in claim_specs:
        left = observation_by_reference[spec["left_finding_id"]]
        right = observation_by_reference[spec["right_finding_id"]]
        assessment = model.assess(
            operation_by_observation[left.observation_id],
            operation_by_observation[right.observation_id],
        )
        output.append({
            "left_finding_id": spec["left_finding_id"],
            "right_finding_id": spec["right_finding_id"],
            "status": assessment.status,
            "principal_context_relation": assessment.principal_context_relation,
            "reason_codes": list(assessment.reason_codes),
            "supporting_evidence_count": len(assessment.supporting_evidence_ids),
            "contradicting_evidence_count": len(assessment.contradicting_evidence_ids),
        })
    return output


def _reversed_is_equal(findings: list[dict], claims: list[dict], analysis) -> bool:
    _, _, _, reverse = _build_findings(list(reversed(findings)), claims)
    return analysis == reverse


def _loopback_validation(findings: list[dict]) -> dict:
    server = PositiveMassAssignmentServer(("127.0.0.1", 0))
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        origin = f"http://127.0.0.1:{server.server_port}"
        validation_findings = json.loads(json.dumps(findings))
        for item in validation_findings:
            item["value"] = item["value"].replace("https://{app}.fixture", origin)
        hypotheses = generate_hypotheses(
            validation_findings,
            target_chains=["mass_assignment_to_admin"],
            profile="test-fixture",
            use_llm=False,
        )
        if not hypotheses:
            return {"status": "not_generated", "evidence_grade": None, "request_count": 0}
        hypothesis = hypotheses[0]
        success = validate_hypothesis(hypothesis, origin)
        assessment = evidence_assessment(hypothesis.evidence, status=hypothesis.status)
        return {
            "status": hypothesis.status,
            "confirmed": bool(success and hypothesis.status == "confirmed"),
            "evidence_grade": assessment["grade"],
            "request_count": sum(
                1 for item in hypothesis.evidence if type(item.get("status_code")) is int
            ),
            "profile_class": "test-fixture_reference",
            "target_scope": "local_loopback_fixture",
        }
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def evaluate() -> dict:
    data = json.loads((DEFAULT_DIR / "cases.json").read_text(encoding="utf-8"))
    truth = json.loads((DEFAULT_DIR / "ground_truth.json").read_text(encoding="utf-8"))
    if data.get("schema_version") != 1 or truth.get("schema_version") != 1:
        raise ValueError("v1.1 experiment inputs must use schema_version 1")
    cases = {item["experiment_id"]: item for item in data["experiments"]}
    labels = truth["experiments"]
    if set(cases) != set(labels):
        raise ValueError("v1.1 case IDs and ground-truth IDs must match")
    output = {}

    missing_id = "missing_operation_observation"
    missing_case = cases[missing_id]
    missing_truth = labels[missing_id]["relationship"]
    before_inventory, _, _, before_analysis = _build_findings(
        missing_case["baseline_findings"], []
    )
    augmented_findings = missing_case["baseline_findings"] + missing_case["additional_findings"]
    after_inventory, _, _, after_analysis = _build_findings(augmented_findings, [])
    output[missing_id] = {
        "profile_free_discovery": missing_case["profile_free_discovery"] is True,
        "baseline": {
            "finding_count": len(missing_case["baseline_findings"]),
            "result": _score(before_inventory, before_analysis, [missing_truth]),
            "input_order_independent": _reversed_is_equal(
                missing_case["baseline_findings"], [], before_analysis
            ),
        },
        "after_additional_observation": {
            "added_finding_ids": [item["finding_id"] for item in missing_case["additional_findings"]],
            "finding_count": len(augmented_findings),
            "additional_observation_source": missing_case["additional_findings"][0]["source"],
            "result": _score(after_inventory, after_analysis, [missing_truth]),
            "input_order_independent": _reversed_is_equal(
                augmented_findings, [], after_analysis
            ),
            "validation": _loopback_validation(augmented_findings),
        },
    }

    for experiment_id in ("same_resource_unrelated_fields", "unfamiliar_recovery_flow"):
        case = cases[experiment_id]
        expected = labels[experiment_id]
        inventory, model, readiness, analysis = _build_findings(
            case["findings"], case["resource_claims"]
        )
        assessments = _relationship_assessments(
            inventory, model, case["resource_claims"]
        )
        reason_codes = sorted({
            reason
            for rejection in analysis.rejections
            for reason in rejection.reason_codes
        })
        output[experiment_id] = {
            "profile_free_discovery": case["profile_free_discovery"] is True,
            "finding_count": len(case["findings"]),
            "resource_relationship_assessments": assessments,
            "expected_relationship_status": expected["relationship_status"],
            "resource_relationship_matches_ground_truth": all(
                assessment["status"] == expected["relationship_status"]
                for assessment in assessments
            ),
            "relationship_kind": expected["relationship_kind"],
            "candidate_scope_status": expected["candidate_scope_status"],
            "candidate_proposal_count": len(analysis.proposals),
            "candidate_families": [item.family for item in analysis.proposals],
            "supported_candidate_families": sorted(item.family for item in readiness.contracts),
            "rejection_reason_codes": reason_codes,
            "all_proposals_traceable": all(
                set(item.observation_ids) <= {obs.observation_id for obs in inventory.observations}
                for item in analysis.proposals
            ),
            "input_order_independent": _reversed_is_equal(
                case["findings"], case["resource_claims"], analysis
            ),
        }

    labels_canonical = json.dumps(labels, sort_keys=True, separators=(",", ":"))
    return {
        "schema_version": 1,
        "dataset_id": data["dataset_id"],
        "ground_truth_dataset_id": truth["dataset_id"],
        "ground_truth_sha256": hashlib.sha256(labels_canonical.encode()).hexdigest(),
        "experiment_count": len(output),
        "profile_free_discovery": all(
            item["profile_free_discovery"] for item in output.values()
        ),
        "experiments": output,
    }


def main() -> int:
    report = evaluate()
    output = DEFAULT_DIR / "report.json"
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
