"""User-facing passive candidate reports for HAR files supplied to the CLI."""

from __future__ import annotations

from dataclasses import asdict
from hashlib import sha256
from pathlib import Path

from evidence.candidates import CandidateProposal, analyze_passive_candidates
from evidence.passive_dependencies import infer_passive_dependencies_from_har


def _candidate_report(candidate: CandidateProposal, inventory) -> dict:
    operations = {item.operation_id: item for item in inventory.operations}
    operation_roles = []
    for role, operation_id in candidate.operation_roles:
        operation = operations[operation_id]
        operation_roles.append(
            {
                "role": role,
                "operation_id": operation_id,
                "method": operation.method,
                "route_template": operation.route_template,
                "origin": operation.origin,
            }
        )
    return {
        "candidate_id": candidate.candidate_id,
        "family_hypothesis": candidate.family,
        "contract_id": candidate.contract_id,
        "operation_roles": operation_roles,
        "observation_ids": list(candidate.observation_ids),
        "interaction_link_ids": list(candidate.interaction_link_ids),
        "status": candidate.status,
        "semantic_assessment": candidate.lifecycle.semantic_assessment,
        "evidence_completeness": candidate.lifecycle.evidence_completeness,
        "reason_codes": list(candidate.reason_codes),
        "trigger_signals": [asdict(item) for item in candidate.trigger_signals],
        "resource_relationship": {
            "status": candidate.resource_relationship.status,
            "principal_context_relation": candidate.resource_relationship.principal_context_relation,
            "supporting_evidence_ids": list(
                candidate.resource_relationship.supporting_evidence_ids
            ),
        },
        "assumptions": list(candidate.assumptions),
        "missing_prerequisites": list(candidate.missing_prerequisites),
        "missing_semantic_evidence": list(candidate.missing_semantic_evidence),
        "validation_eligible": candidate.validation_eligible,
        "validation_dispatched": False,
    }


def analyze_har_inputs(paths, target_url: str) -> dict:
    """Normalize supplied HARs, discover passive candidates, and explain gaps.

    This function is invoked by the ordinary ``--har`` CLI path. It does not
    load a profile and it never dispatches validation requests.
    """
    artifacts = []
    for raw_path in paths:
        path = Path(raw_path).expanduser().resolve()
        passive = infer_passive_dependencies_from_har(path, target_url)
        raw_bytes = path.read_bytes()
        analysis = analyze_passive_candidates(passive)
        artifacts.append(
            {
                "artifact_name": path.name,
                "input_sha256": sha256(raw_bytes).hexdigest(),
                "origin_filter": "exact_target_origin",
                "observation_count": len(passive.inventory.observations),
                "operation_count": len(passive.inventory.operations),
                "observations": [
                    {
                        "observation_id": item.observation_id,
                        "source_reference": item.source_reference,
                        "source": item.source,
                        "observation_mode": item.observation_mode,
                        "route_template": item.route_template,
                        "method": item.method,
                        "request_fields": list(item.request_fields),
                        "response_fields": list(item.response_fields),
                        "principal_context_available": item.principal_ref is not None,
                    }
                    for item in passive.inventory.observations
                ],
                "interaction_links": [
                    asdict(item) for item in passive.interaction_links
                ],
                "resource_identity_evidence_count": len(
                    passive.resource_relationships.evidence
                ),
                "candidates": [
                    _candidate_report(item, passive.inventory)
                    for item in analysis.proposals
                ],
                "rejections": [asdict(item) for item in analysis.rejections],
                "omitted_rejections": analysis.omitted_rejections,
                "diagnostics": passive.diagnostics,
            }
        )
    candidates = [item for artifact in artifacts for item in artifact["candidates"]]
    return {
        "schema_version": 1,
        "status": "completed",
        "source": "operator_supplied_har",
        "profile_used": False,
        "artifacts": artifacts,
        "candidate_count": len(candidates),
        "incomplete_candidate_count": sum(
            item["status"] == "incomplete" for item in candidates
        ),
        "validation_eligible_candidate_count": sum(
            item["validation_eligible"] for item in candidates
        ),
        "validation_requests_dispatched": 0,
        "validation_boundary": "passive_har_candidates_are_not_connected_to_validation",
    }
