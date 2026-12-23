"""Explainable passive relationships; never executable validation hypotheses."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json

from evidence.diagnostics import DiscoveryReadiness
from evidence.records import ApplicationOperation, EvidenceObservation, OperationInventory
from evidence.relationships import (ResourceRelationshipAssessment, ResourceRelationshipModel,
                                    build_resource_relationship_model)


_IDENTITY_FIELDS = {"email", "username", "user", "handle"}
_PASSWORD_FIELDS = {"password", "passphrase", "passwd"}
_PRIVILEGE_FIELDS = {"role", "isadmin", "is_admin", "permission"}
_OWNER_FIELDS = {"owner", "ownerid", "owner_id", "owner.id", "item.owner.id"}
_OBJECT_ID_FIELDS = {"id", "objectid", "object_id", "item.id", "record.id"}
_MAX_PER_FAMILY = 8
_MAX_REJECTIONS_PER_FAMILY = 64


@dataclass(frozen=True)
class TriggerSignal:
    kind: str
    value: str
    observation_ids: tuple[str, ...]


@dataclass(frozen=True)
class CandidateLifecycle:
    structural_assessment: str
    semantic_assessment: str
    evidence_completeness: str
    validation_eligibility: str
    validation_outcome: str


@dataclass(frozen=True)
class CandidateProposal:
    candidate_id: str
    family: str
    contract_id: str
    operation_roles: tuple[tuple[str, str], ...]
    observation_ids: tuple[str, ...]
    missing_prerequisites: tuple[str, ...]
    status: str
    reason_codes: tuple[str, ...]
    trigger_signals: tuple[TriggerSignal, ...]
    assumptions: tuple[str, ...]
    missing_semantic_evidence: tuple[str, ...]
    uncertainty: str
    validation_eligible: bool
    lifecycle: CandidateLifecycle
    resource_relationship: ResourceRelationshipAssessment


@dataclass(frozen=True)
class RejectedRelationship:
    family: str
    operation_roles: tuple[tuple[str, str], ...]
    observation_ids: tuple[str, ...]
    reason_codes: tuple[str, ...]
    uncertainty: str
    missing_semantic_evidence: tuple[str, ...]
    lifecycle: CandidateLifecycle


@dataclass(frozen=True)
class CandidateAnalysis:
    proposals: tuple[CandidateProposal, ...]
    rejections: tuple[RejectedRelationship, ...]
    omitted_rejections: int


def _observation_ids(roles: tuple[tuple[str, ApplicationOperation], ...]) -> tuple[str, ...]:
    return tuple(sorted({item for _, operation in roles for item in operation.observation_ids}))


def _declared_roles(operation: ApplicationOperation,
                    observations: dict[str, EvidenceObservation]) -> set[str]:
    return {observations[item].operation_role for item in operation.observation_ids
            if observations[item].operation_role}


def _field_signals(operation: ApplicationOperation, observations: dict[str, EvidenceObservation],
                   names: set[str], meanings: set[str], *, response: bool = False) -> tuple[TriggerSignal, ...]:
    support = operation.response_field_support if response else operation.request_field_support
    available = {item.name: item.observation_ids for item in support}
    signals = []
    for name, ids in available.items():
        if name.casefold() in names:
            signals.append(TriggerSignal("response_field_name" if response else "request_field_name",
                                         name, ids))
    for item in operation.observation_ids:
        observation = observations[item]
        for name, meaning in observation.field_semantics:
            observed_fields = observation.response_fields if response else observation.request_fields
            if meaning in meanings and name in observed_fields:
                signals.append(TriggerSignal("declared_field_semantics", f"{name}:{meaning}", (item,)))
    return tuple(sorted(set(signals), key=lambda signal: (signal.kind, signal.value, signal.observation_ids)))


def _role_signals(operation: ApplicationOperation, observations: dict[str, EvidenceObservation],
                  expected: str) -> tuple[TriggerSignal, ...]:
    ids = tuple(item for item in operation.observation_ids
                if observations[item].operation_role == expected)
    return (TriggerSignal("declared_operation_role", expected, ids),) if ids else ()


def _proposal(family: str, contract_id: str, roles: tuple[tuple[str, ApplicationOperation], ...],
              missing: tuple[str, ...], signals: tuple[TriggerSignal, ...],
              semantic: bool, relationship: ResourceRelationshipAssessment) -> CandidateProposal:
    operation_roles = tuple((role, operation.operation_id) for role, operation in roles)
    record = json.dumps([family, operation_roles], separators=(",", ":"))
    candidate_id = "CP-" + sha256(record.encode()).hexdigest()[:16]
    if family == "mass_assignment_to_admin":
        assumptions = ("field labels describe accepted account and privilege inputs",
                       "the two operations belong to one account workflow")
        missing_semantic = ("registration actually accepts a privilege-changing input",
                            "authentication returns a session for the registered account",
                            "a protected operation demonstrates elevated access")
        reason = "ACCOUNT_AND_PRIVILEGE_EVIDENCE"
    else:
        if (relationship.status == "observed"
                and relationship.principal_context_relation == "distinct_references"):
            assumptions = (
                "the response-to-path value flow identifies an application resource",
                "the recorded operation contexts represent distinct principals",
            )
            missing_semantic = (
                "the shared value is an object reference rather than another workflow token",
                "the consuming principal is outside the resource's authorization boundary",
                "the observed read violates the application's intended access policy",
            )
            reason = "OBSERVED_CROSS_PRINCIPAL_RESOURCE_REFERENCE"
        else:
            assumptions = ("object and owner fields refer to the same resource",
                           "the two operations form a create and read workflow")
            missing_semantic = ("the created object is bound to the reading principal",
                                "two distinct principals can exercise the read",
                                "a cross-principal read demonstrates an authorization failure")
            reason = "OBJECT_AND_OWNER_EVIDENCE"
    semantic_assessment = ("conflicting" if relationship.status == "conflicting"
                           else "suggested" if semantic or relationship.status in {"observed", "documented"}
                           else "unknown")
    uncertainty = ("conflicting_evidence" if semantic_assessment == "conflicting"
                   else "semantic_suggested" if semantic_assessment == "suggested"
                   else "structural_only")
    relation_reasons = relationship.reason_codes if relationship.status != "unknown" else ()
    return CandidateProposal(
        candidate_id, family, contract_id, operation_roles, _observation_ids(roles),
        missing, "incomplete", (reason, "FINAL_EFFECT_UNVERIFIED") + relation_reasons, signals,
        assumptions, missing_semantic,
        uncertainty, False,
        CandidateLifecycle("matched", semantic_assessment,
                           "incomplete", "ineligible", "not_attempted"),
        relationship,
    )


def _reject(family: str, roles: tuple[tuple[str, ApplicationOperation], ...],
            reasons: tuple[str, ...], *, conflict: bool = False) -> RejectedRelationship:
    return RejectedRelationship(
        family, tuple((role, operation.operation_id) for role, operation in roles),
        _observation_ids(roles), reasons,
        "conflicting_evidence" if conflict else "insufficient_evidence",
        ("confirm operation purpose and shared workflow from independent evidence",),
        CandidateLifecycle("unsupported" if conflict or "DIFFERENT_ORIGIN" in reasons else "partial",
                           "conflicting" if conflict else "unknown", "incomplete",
                           "ineligible", "not_attempted"),
    )


def analyze_offline_candidates(inventory: OperationInventory,
                               readiness: DiscoveryReadiness,
                               relationships: ResourceRelationshipModel | None = None) -> CandidateAnalysis:
    """Assess bounded method-compatible pairs and retain rejection reasons."""
    if readiness.operations != inventory.operations:
        raise ValueError("readiness and inventory must describe the same operations")
    contracts = {item.family: item.contract_id for item in readiness.contracts}
    observations = {item.observation_id: item for item in inventory.observations}
    relationships = relationships or build_resource_relationship_model(inventory)
    if (relationships.operation_ids != tuple(sorted(item.operation_id for item in inventory.operations))
            or relationships.principal_contexts != tuple(sorted(
                (item.observation_id, item.principal_ref) for item in inventory.observations))):
        raise ValueError("resource relationships must describe the same inventory")
    operations = tuple(sorted(inventory.operations, key=lambda item: (
        item.origin, item.route_template, item.method, item.operation_id)))
    proposals: list[CandidateProposal] = []
    rejections: list[RejectedRelationship] = []
    omitted = 0
    family_counts: dict[str, int] = {}
    rejection_counts: dict[str, int] = {}

    def record(family: str, roles: tuple[tuple[str, ApplicationOperation], ...],
               expected_roles: tuple[str, ...], requirements: tuple[tuple[TriggerSignal, ...], ...],
               missing_codes: tuple[str, ...], missing_prereqs: tuple[str, ...]) -> None:
        nonlocal omitted
        relationship = relationships.assess(roles[0][1].operation_id,
                                             roles[1][1].operation_id)
        observed_cross_principal_resource = (
            family == "multi_session_idor_read"
            and relationship.status == "observed"
            and relationship.principal_context_relation == "distinct_references"
        )
        actual = [_declared_roles(operation, observations) for _, operation in roles]
        conflicting = any(len(found) > 1 or (found and expected not in found)
                          for found, expected in zip(actual, expected_roles))
        reasons = []
        if roles[0][1].origin != roles[1][1].origin:
            reasons.append("DIFFERENT_ORIGIN")
        if conflicting:
            reasons.append("CONFLICTING_OPERATION_ROLE")
        for signals, code in zip(requirements, missing_codes):
            if not signals and not observed_cross_principal_resource:
                reasons.append(code)
        if not reasons and family_counts.get(family, 0) >= _MAX_PER_FAMILY:
            reasons.append("PROPOSAL_LIMIT_REACHED")
        if reasons:
            if rejection_counts.get(family, 0) < _MAX_REJECTIONS_PER_FAMILY:
                rejections.append(_reject(family, roles, tuple(reasons), conflict=conflicting))
                rejection_counts[family] = rejection_counts.get(family, 0) + 1
            else:
                omitted += 1
            return
        semantic = all(expected in found for found, expected in zip(actual, expected_roles))
        signal_set = ({signal for group in requirements for signal in group}
                      | {signal for (_, operation), expected in zip(roles, expected_roles)
                         for signal in _role_signals(operation, observations, expected)})
        if observed_cross_principal_resource:
            signal_set.update(
                TriggerSignal("observed_same_resource", evidence_id,
                              relationship.observation_ids)
                for evidence_id in relationship.supporting_evidence_ids
            )
            signal_set.add(TriggerSignal("distinct_principal_contexts",
                                         relationship.principal_context_relation,
                                         relationship.observation_ids))
            missing_prereqs = (
                "relationship.authorization_boundary",
                "effect.authorization_impact",
            )
        signals = tuple(sorted(signal_set,
                               key=lambda signal: (signal.kind, signal.value, signal.observation_ids)))
        proposals.append(_proposal(family, contracts[family], roles, missing_prereqs,
                                   signals, semantic, relationship))
        family_counts[family] = family_counts.get(family, 0) + 1

    for registration in operations:
        if registration.method != "POST":
            continue
        identity = _field_signals(registration, observations, _IDENTITY_FIELDS, {"identity"})
        credential = _field_signals(registration, observations, _PASSWORD_FIELDS, {"credential"})
        privilege = _field_signals(registration, observations, _PRIVILEGE_FIELDS,
                                   {"privilege", "authorization_level"})
        privilege_missing_code = (
            "PRIVILEGE_SIGNAL_UNRECOGNIZED" if registration.request_field_support
            else "PRIVILEGE_FIELD_ABSENT"
        )
        for login in operations:
            if login.method != "POST" or login.operation_id == registration.operation_id:
                continue
            login_identity = _field_signals(login, observations, _IDENTITY_FIELDS, {"identity"})
            login_credential = _field_signals(login, observations, _PASSWORD_FIELDS, {"credential"})
            record("mass_assignment_to_admin",
                   (("possible_registration", registration), ("possible_login", login)),
                   ("registration", "authentication"),
                   (identity, credential, privilege, login_identity, login_credential),
                   ("REGISTRATION_IDENTITY_ABSENT", "REGISTRATION_CREDENTIAL_ABSENT",
                    privilege_missing_code, "AUTHENTICATION_IDENTITY_ABSENT",
                    "AUTHENTICATION_CREDENTIAL_ABSENT"),
                   ("operation.protected", "relationship.registration_to_session",
                    "effect.final_confirmation"))

    for object_create in operations:
        if object_create.method != "POST":
            continue
        object_id = _field_signals(object_create, observations, _OBJECT_ID_FIELDS,
                                   {"object_id"}, response=True)
        for object_read in operations:
            if object_read.method != "GET":
                continue
            owner = _field_signals(object_read, observations, _OWNER_FIELDS,
                                    {"owner_id"}, response=True)
            record("multi_session_idor_read",
                   (("possible_object_create", object_create), ("possible_object_read", object_read)),
                   ("object_create", "object_read"), (object_id, owner),
                   ("OBJECT_ID_FIELD_ABSENT", "OWNER_FIELD_ABSENT"),
                   ("relationship.distinct_principals", "relationship.object_owner",
                    "effect.final_confirmation"))
    for observation_id in inventory.unresolved_observation_ids:
        if rejection_counts.get("unclassified", 0) >= _MAX_REJECTIONS_PER_FAMILY:
            omitted += 1
            continue
        observation = observations[observation_id]
        conflict = observation.route_template_issue is not None
        rejections.append(RejectedRelationship(
            "unclassified", (), (observation_id,),
            ("CONFLICTING_ROUTE_METADATA" if conflict else "UNRESOLVED_OPERATION_METADATA",),
            "conflicting_evidence" if conflict else "insufficient_evidence",
            ("supply a consistent route template and HTTP method",),
            CandidateLifecycle("unsupported", "conflicting" if conflict else "unknown",
                               "incomplete", "ineligible", "not_attempted"),
        ))
        rejection_counts["unclassified"] = rejection_counts.get("unclassified", 0) + 1
    for operation in operations:
        if operation.method not in {"POST", "GET"}:
            if rejection_counts.get("unclassified", 0) >= _MAX_REJECTIONS_PER_FAMILY:
                omitted += 1
                continue
            rejections.append(RejectedRelationship(
                "unclassified", (("unclassified", operation.operation_id),),
                operation.observation_ids, ("OUTSIDE_SUPPORTED_METHOD_SCOPE",),
                "outside_scope", ("this operation has no supported candidate rule",),
                CandidateLifecycle("unsupported", "unknown", "incomplete",
                                   "ineligible", "not_attempted"),
            ))
            rejection_counts["unclassified"] = rejection_counts.get("unclassified", 0) + 1
    return CandidateAnalysis(tuple(proposals), tuple(rejections), omitted)


def generate_offline_candidates(inventory: OperationInventory,
                                readiness: DiscoveryReadiness) -> tuple[CandidateProposal, ...]:
    """Preserve the v1 proposal API while exposing v1.1 analysis separately."""
    return analyze_offline_candidates(inventory, readiness).proposals
