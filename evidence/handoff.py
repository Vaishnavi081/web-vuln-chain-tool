"""Offline handoff manifest for passive candidates.

This module carries lineage and blockers only. It cannot create a recipe or
invoke the controlled validator.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json

from evidence.candidates import CandidateLifecycle, CandidateProposal
from evidence.records import OperationInventory


@dataclass(frozen=True)
class ValidationHandoffManifest:
    candidate_id: str
    family: str
    contract_id: str
    operation_roles: tuple[tuple[str, str], ...]
    observation_ids: tuple[str, ...]
    lifecycle: CandidateLifecycle
    missing_prerequisites: tuple[str, ...]
    blocker_codes: tuple[str, ...]
    required_artifacts: tuple[str, ...]
    ready_for_handoff: bool


@dataclass(frozen=True)
class ValidationFeedback:
    feedback_id: str
    candidate_id: str
    source: str
    validator_outcome: str
    validation_outcome: str
    request_made: bool
    completed_requests: int
    supporting_observation_ids: tuple[str, ...]
    linked_evidence_status: str | None
    evidence_grade: str | None
    reason_codes: tuple[str, ...]
    prerequisite_checks: tuple[tuple[str, str, tuple[str, ...]], ...]
    run_id: str
    required_prerequisite_ids: tuple[str, ...]


def build_handoff_manifest(candidate: CandidateProposal,
                           inventory: OperationInventory) -> ValidationHandoffManifest:
    """Check lineage and enumerate the remaining controlled-validation inputs."""
    if not isinstance(candidate, CandidateProposal):
        raise TypeError("handoff requires a passive CandidateProposal")
    operations = {item.operation_id: item for item in inventory.operations}
    if not candidate.operation_roles or any(operation_id not in operations
                                             for _, operation_id in candidate.operation_roles):
        raise ValueError("candidate refers to an unknown operation")
    expected_ids = tuple(sorted({observation_id for _, operation_id in candidate.operation_roles
                                 for observation_id in operations[operation_id].observation_ids}))
    if candidate.observation_ids != expected_ids:
        raise ValueError("candidate observation lineage is inconsistent")
    blockers = []
    if candidate.lifecycle.structural_assessment != "matched":
        blockers.append("STRUCTURAL_RELATIONSHIP_UNSUPPORTED")
    if candidate.lifecycle.semantic_assessment != "suggested":
        blockers.append("SEMANTIC_RELATIONSHIP_UNSUPPORTED")
    if candidate.lifecycle.evidence_completeness != "sufficient" or candidate.missing_prerequisites:
        blockers.append("EVIDENCE_INCOMPLETE")
    if candidate.missing_semantic_evidence:
        blockers.append("SECURITY_RELATIONSHIP_UNVERIFIED")
    if (not candidate.validation_eligible
            or candidate.lifecycle.validation_eligibility != "eligible"):
        blockers.append("VALIDATION_INELIGIBLE")
    if candidate.lifecycle.validation_outcome != "not_attempted":
        blockers.append("VALIDATION_ALREADY_ATTEMPTED")
    # A passive candidate has no recipe, scope decision, or review record. Those
    # must be supplied and checked by a future adapter before live execution.
    blockers.extend(("BOUND_RECIPE_REQUIRED", "SCOPE_REVIEW_REQUIRED",
                     "INTENT_REVIEW_REQUIRED"))
    return ValidationHandoffManifest(
        candidate.candidate_id, candidate.family, candidate.contract_id,
        candidate.operation_roles, candidate.observation_ids, candidate.lifecycle,
        candidate.missing_prerequisites,
        tuple(blockers),
        ("bound_validation_recipe", "scope_contract", "intent_review",
         "per_step_approval", "result_provenance"),
        False,
    )


def feedback_from_run_record(record: dict,
                             manifest: ValidationHandoffManifest) -> ValidationFeedback:
    """Project an existing sanitized run record to candidate-linked evidence.

    This preserves the run outcome without promoting a failed assertion to a
    general claim that the application is secure. It does not reconsider the
    candidate or add route observations to the inventory.
    """
    if not isinstance(record, dict) or record.get("schema_version") != 1:
        raise ValueError("run record must use schema_version 1")
    if record.get("candidate_id") != manifest.candidate_id:
        raise ValueError("run record candidate does not match handoff")
    if type(record.get("request_made")) is not bool:
        raise ValueError("run record must state whether requests were made")
    observations = record.get("observations")
    if not isinstance(observations, list) or any(not isinstance(item, dict)
                                                  for item in observations):
        raise ValueError("run record observations must be a list of objects")
    if any(type(item.get("request_completed")) is not bool for item in observations):
        raise ValueError("each run observation must state request completion")
    if any(item.get("status_code") is not None and
           (type(item["status_code"]) is not int or not 100 <= item["status_code"] <= 599)
           for item in observations):
        raise ValueError("run observation has an invalid status code")
    completed = sum(item["request_completed"] for item in observations)
    if completed and not record["request_made"]:
        raise ValueError("completed requests contradict request_made")
    raw_outcome = record.get("chain_outcome")
    if not isinstance(raw_outcome, str):
        raise ValueError("run record needs a chain outcome")
    linked_status = record.get("linked_evidence_status")
    linked = record.get("linked_evidence")
    grade = record.get("evidence_grade")
    if grade is not None and grade not in {"E0", "E1", "E2", "NA"}:
        raise ValueError("run record has an unknown evidence grade")
    projected = (linked_status == "projected" and isinstance(linked, dict)
                 and isinstance(linked.get("records"), list) and bool(linked["records"]))
    reasons = []
    if not record["request_made"]:
        outcome = "not_attempted"
        reasons.append("NO_REQUEST_MADE")
    elif raw_outcome == "confirmed" and completed and projected and grade == "E2":
        outcome = "confirmed"
        reasons.append("LINKED_CONFIRMATION_PROJECTED")
    else:
        outcome = "inconclusive"
        reasons.append("RUN_DID_NOT_ESTABLISH_SECURITY_RELATIONSHIP")
        if raw_outcome == "confirmed" and not projected:
            reasons.append("LINKED_CONFIRMATION_UNAVAILABLE")
        if raw_outcome == "confirmed" and grade != "E2":
            reasons.append("EVIDENCE_GRADE_BELOW_VERIFIED")
    identity = json.dumps([manifest.candidate_id, record.get("created_at"), raw_outcome,
                           record["request_made"], completed,
                           record.get("validation_context_id", "C-default"), linked_status, grade,
                           [(item.get("step_id"), item["request_completed"], item.get("status_code"),
                             item.get("confirmation_ok")) for item in observations]],
                          separators=(",", ":"))
    feedback_id = "VF-" + sha256(identity.encode()).hexdigest()[:16]
    final_checks = [item.get("confirmation_ok") for item in observations
                    if type(item.get("confirmation_ok")) is bool]
    run_id = "VR-" + sha256(identity.encode()).hexdigest()[:16]
    final_step = next((item for item in reversed(observations)
                       if type(item.get("confirmation_ok")) is bool), None)
    final_outcome = ("inconclusive" if raw_outcome == "inconclusive" else
                     "supported" if final_checks[-1] else "contradicted") if final_checks else "not_checked"
    final_observation_id = None
    if final_step is not None:
        step_id = final_step.get("step_id")
        if not isinstance(step_id, str) or not step_id:
            step_id = "S" + str(observations.index(final_step) + 1)
        ref = [run_id, step_id, final_step.get("status_code"), final_step["confirmation_ok"]]
        final_observation_id = "VO-" + sha256(json.dumps(ref, separators=(",", ":")).encode()).hexdigest()[:16]
    prerequisite_checks = tuple(
        (prerequisite, final_outcome if prerequisite == "effect.final_confirmation" and final_checks
         else "not_checked",
         (final_observation_id,) if prerequisite == "effect.final_confirmation"
         and final_observation_id else ())
        for prerequisite in manifest.missing_prerequisites
    )
    return ValidationFeedback(
        feedback_id, manifest.candidate_id, "adaptive_validator", raw_outcome,
        outcome, record["request_made"], completed,
        manifest.observation_ids, linked_status if isinstance(linked_status, str) else None,
        grade,
        tuple(reasons),
        prerequisite_checks,
        run_id,
        manifest.missing_prerequisites,
    )
