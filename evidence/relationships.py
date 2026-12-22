"""Explicit, provenance-bound resource relationships between operations.

Opaque resource references are comparison tokens scoped to one inventory.
Neither a shared token nor a distinct principal proves ownership or an
authorization consequence.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import re

from evidence.records import OperationInventory


_RESOURCE_REF = re.compile(r"R-[A-Za-z0-9_-]{1,64}\Z")
_BASES = {"observed", "documented", "inferred"}
_COMPARISONS = {"same_resource", "different_resource"}


@dataclass(frozen=True)
class ResourceRelationshipClaim:
    left_observation_id: str
    right_observation_id: str
    left_resource_ref: str
    right_resource_ref: str
    comparison: str
    basis: str

    def __post_init__(self):
        if (not _RESOURCE_REF.fullmatch(self.left_resource_ref)
                or not _RESOURCE_REF.fullmatch(self.right_resource_ref)):
            raise ValueError("resource references must be opaque R- identifiers")
        if self.comparison not in _COMPARISONS or self.basis not in _BASES:
            raise ValueError("unsupported resource relationship claim")
        if (self.comparison == "same_resource") != (
                self.left_resource_ref == self.right_resource_ref):
            raise ValueError("resource comparison disagrees with opaque references")


@dataclass(frozen=True)
class ResourceRelationshipEvidence:
    evidence_id: str
    left_operation_id: str
    right_operation_id: str
    left_observation_id: str
    right_observation_id: str
    left_resource_ref: str
    right_resource_ref: str
    comparison: str
    basis: str


@dataclass(frozen=True)
class ResourceRelationshipAssessment:
    left_operation_id: str
    right_operation_id: str
    status: str
    supporting_evidence_ids: tuple[str, ...]
    contradicting_evidence_ids: tuple[str, ...]
    observation_ids: tuple[str, ...]
    principal_context_relation: str
    reason_codes: tuple[str, ...]
    claim_evidence: tuple[ResourceRelationshipEvidence, ...]


@dataclass(frozen=True)
class ResourceRelationshipModel:
    operation_ids: tuple[str, ...]
    evidence: tuple[ResourceRelationshipEvidence, ...]
    principal_contexts: tuple[tuple[str, str | None], ...]

    def assess(self, left_operation_id: str, right_operation_id: str) -> ResourceRelationshipAssessment:
        if left_operation_id not in self.operation_ids or right_operation_id not in self.operation_ids:
            raise ValueError("relationship refers to an unknown operation")
        if left_operation_id == right_operation_id:
            raise ValueError("relationship needs two distinct operations")
        pair = {left_operation_id, right_operation_id}
        claims = tuple(item for item in self.evidence
                       if {item.left_operation_id, item.right_operation_id} == pair)
        shared = tuple(item for item in claims if item.comparison == "same_resource")
        distinct = tuple(item for item in claims if item.comparison == "different_resource")
        if distinct:
            status = "conflicting"
            reason = "CONFLICTING_RESOURCE_ASSERTIONS" if shared else "EXPLICIT_DISTINCT_RESOURCE"
        elif shared:
            status = ("observed" if any(item.basis == "observed" for item in shared)
                      else "documented" if any(item.basis == "documented" for item in shared)
                      else "inferred")
            reason = "SHARED_RESOURCE_REFERENCE_" + status.upper()
        else:
            status = "unknown"
            reason = "RESOURCE_RELATIONSHIP_UNKNOWN"
        contexts = dict(self.principal_contexts)
        principal_pairs = {(contexts[item.left_observation_id], contexts[item.right_observation_id])
                           for item in claims if contexts[item.left_observation_id]
                           and contexts[item.right_observation_id]}
        if not principal_pairs:
            principal_relation = "unknown"
        elif {left == right for left, right in principal_pairs} == {True}:
            principal_relation = "same_reference"
        elif {left == right for left, right in principal_pairs} == {False}:
            principal_relation = "distinct_references"
        else:
            principal_relation = "conflicting"
        return ResourceRelationshipAssessment(
            left_operation_id, right_operation_id, status,
            tuple(sorted(item.evidence_id for item in shared)),
            tuple(sorted(item.evidence_id for item in distinct)),
            tuple(sorted({observation_id for item in claims
                          for observation_id in (item.left_observation_id, item.right_observation_id)})),
            principal_relation, (reason,),
            tuple(sorted(claims, key=lambda item: item.evidence_id)),
        )


def build_resource_relationship_model(
        inventory: OperationInventory,
        claims: tuple[ResourceRelationshipClaim, ...] | list[ResourceRelationshipClaim] = (),
) -> ResourceRelationshipModel:
    """Validate claimed comparisons against the cited inventory observations."""
    observations = {item.observation_id: item for item in inventory.observations}
    operation_by_observation = {observation_id: operation
                                for operation in inventory.operations
                                for observation_id in operation.observation_ids}
    evidence_by_id = {}
    for claim in claims:
        if not isinstance(claim, ResourceRelationshipClaim):
            raise TypeError("resource relationship claims must be typed records")
        left = observations.get(claim.left_observation_id)
        right = observations.get(claim.right_observation_id)
        left_operation = operation_by_observation.get(claim.left_observation_id)
        right_operation = operation_by_observation.get(claim.right_observation_id)
        if (left is None or right is None or left_operation is None or right_operation is None
                or left_operation.operation_id == right_operation.operation_id):
            raise ValueError("resource relationship must cite two bound operations")
        if left_operation.origin != right_operation.origin:
            raise ValueError("resource relationship crosses application origins")
        if claim.basis == "observed" and not (
                left.observation_mode == right.observation_mode == "recorded_transaction"):
            raise ValueError("observed relationship needs two recorded transactions")
        if claim.basis == "documented" and not (
                left.observation_mode == right.observation_mode == "imported_documentation"):
            raise ValueError("documented relationship needs two imported records")
        record = [left_operation.operation_id, right_operation.operation_id,
                  claim.left_observation_id, claim.right_observation_id,
                  claim.left_resource_ref, claim.right_resource_ref,
                  claim.comparison, claim.basis]
        evidence_id = "RR-" + sha256(json.dumps(record, separators=(",", ":")).encode()).hexdigest()[:16]
        evidence_by_id[evidence_id] = ResourceRelationshipEvidence(
            evidence_id, left_operation.operation_id, right_operation.operation_id,
            claim.left_observation_id, claim.right_observation_id,
            claim.left_resource_ref, claim.right_resource_ref,
            claim.comparison, claim.basis,
        )
    return ResourceRelationshipModel(
        tuple(sorted(item.operation_id for item in inventory.operations)),
        tuple(evidence_by_id[key] for key in sorted(evidence_by_id)),
        tuple(sorted((item.observation_id, item.principal_ref) for item in inventory.observations)),
    )
