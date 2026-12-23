"""Explainable passive relationships; never executable validation hypotheses."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import json
import re

from evidence.diagnostics import DiscoveryReadiness
from evidence.records import ApplicationOperation, EvidenceObservation, OperationInventory
from evidence.interaction_links import InteractionLink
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
    interaction_link_ids: tuple[str, ...] = ()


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
              semantic: bool, relationship: ResourceRelationshipAssessment,
              interaction_link_ids: tuple[str, ...] = (),
              flow_context_relation: str = "unknown",
              grant_evidence=None) -> CandidateProposal:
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
        if interaction_link_ids:
            assumptions = (
                "recorded observations contain a response-to-request value flow",
                "the linked operation contexts refer to distinct principals"
                if flow_context_relation == "distinct_references"
                else "principal identity for the linked operations remains unresolved",
            )
            missing_semantic = (
                "the shared value identifies a protected application resource",
                "two distinct principals exercise the linked operations",
                "the consuming principal is outside that resource's authorization boundary",
                "the observed read violates the application's intended access policy",
            )
            reason = (
                "OBSERVED_CROSS_PRINCIPAL_VALUE_FLOW"
                if flow_context_relation == "distinct_references"
                else "OBSERVED_VALUE_FLOW_CONTEXT_UNRESOLVED"
            )
        elif (relationship.status == "observed"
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
        elif (relationship.status == "inferred"
                and relationship.principal_context_relation == "distinct_references"):
            assumptions = (
                "multiple recorded signals suggest that the create and read concern the same resource",
                "the linked operation contexts refer to distinct principals",
            )
            missing_semantic = (
                "the inferred repeated reference uniquely identifies the same protected resource",
                "the consuming principal is outside that resource's authorization boundary",
                "the observed read violates the application's intended access policy",
            )
            reason = "INFERRED_CROSS_PRINCIPAL_RESOURCE_RELATIONSHIP"
        elif grant_evidence is not None:
            assumptions = (
                "the observed share operation represents a grant for the recorded resource and principal",
                "the captured request set includes all authorization paths that could permit the read",
            )
            missing_semantic = (
                "the share-operation semantics match the application's documented policy",
                "no other role, group, public-link, or inherited grant permits the reader",
                "the successful response demonstrates policy-prohibited resource access",
            )
            reason = "INFERRED_READ_OUTSIDE_CAPTURED_GRANT"
        else:
            assumptions = ("object and owner fields refer to the same resource",
                           "the two operations form a create and read workflow")
            missing_semantic = ("the created object is bound to the reading principal",
                                "two distinct principals can exercise the read",
                                "a cross-principal read demonstrates an authorization failure")
            reason = "OBJECT_AND_OWNER_EVIDENCE"
    semantic_assessment = ("unknown" if interaction_link_ids
                           else "conflicting" if relationship.status == "conflicting"
                           else "suggested" if semantic or relationship.status in {"observed", "documented"}
                           else "unknown")
    uncertainty = ("conflicting_evidence" if semantic_assessment == "conflicting"
                   else "semantic_suggested" if semantic_assessment == "suggested"
                   else "structural_only")
    relation_reasons = relationship.reason_codes if relationship.status != "unknown" else ()
    observation_ids = set(_observation_ids(roles))
    if grant_evidence is not None:
        observation_ids.update((grant_evidence.create_observation_id,
                                grant_evidence.grant_observation_id,
                                grant_evidence.read_observation_id))
    return CandidateProposal(
        candidate_id, family, contract_id, operation_roles, tuple(sorted(observation_ids)),
        missing, "incomplete", (reason, "FINAL_EFFECT_UNVERIFIED") + relation_reasons, signals,
        assumptions, missing_semantic,
        uncertainty, False,
        CandidateLifecycle("matched", semantic_assessment,
                           "incomplete", "ineligible", "not_attempted"),
        relationship,
        interaction_link_ids,
    )


def _validate_authorization_grant_inferences(inventory, inferences):
    """Bind advisory grant records to recorded operations and principal contexts."""
    from evidence.passive_dependencies import AuthorizationGrantInference

    observations = {item.observation_id: item for item in inventory.observations}
    operation_by_observation = {
        observation_id: operation
        for operation in inventory.operations
        for observation_id in operation.observation_ids
    }
    validated = {}
    for item in inferences:
        if not isinstance(item, AuthorizationGrantInference):
            raise TypeError("authorization grant evidence must be typed records")
        create = observations.get(item.create_observation_id)
        grant = observations.get(item.grant_observation_id)
        read = observations.get(item.read_observation_id)
        if create is None or grant is None or read is None:
            raise ValueError("authorization grant evidence cites an unknown observation")
        create_operation = operation_by_observation.get(create.observation_id)
        grant_operation = operation_by_observation.get(grant.observation_id)
        read_operation = operation_by_observation.get(read.observation_id)
        if (create_operation is None or grant_operation is None or read_operation is None
                or create_operation.method != "POST" or grant_operation.method != "POST"
                or read_operation.method != "GET"
                or create_operation.route_template != "/api/documents"
                or grant_operation.route_template != "/api/shares"
                or not re.fullmatch(
                    r"/api/documents/\{[A-Za-z_][A-Za-z0-9_]*\}",
                    read_operation.route_template,
                )
                or len({create_operation.origin, grant_operation.origin,
                        read_operation.origin}) != 1):
            raise ValueError("authorization grant evidence is not bound to one create, grant, and read origin")
        if (grant.principal_ref != item.grantor_principal_ref
                or item.reader_principal_ref != read.principal_ref):
            raise ValueError("authorization grant evidence disagrees with principal context")
        if (item.status != "inferred" or item.authorization_entitlement != "unknown"
                or not re.fullmatch(r"AG-[a-f0-9]{16}", item.hypothesis_id)
                or not re.fullmatch(r"R-[A-Za-z0-9_-]{1,64}", item.resource_ref)
                or not re.fullmatch(r"P-[A-Za-z0-9_-]{1,64}", item.grantor_principal_ref)
                or not re.fullmatch(r"P-[A-Za-z0-9_-]{1,64}", item.grantee_principal_ref)
                or (item.reader_principal_ref is not None
                    and not re.fullmatch(r"P-[A-Za-z0-9_-]{1,64}",
                                         item.reader_principal_ref))
                or not item.grant_completed_before_read
                or item.permission != "read"
                or type(item.grant_response_status) is not int
                or not 200 <= item.grant_response_status < 300
                or item.grant_response_state != "active"
                or item.resource_identity_status != "inferred_from_repeated_resource_reference"
                or item.revocation_evidence not in {
                    "none_observed_in_har", "matching_revocation_observed"
                }
                or item.reader_relation_to_grant not in {
                    "grantor", "grantee", "other_authenticated_principal", "unknown"
                }):
            raise ValueError("authorization grant evidence must remain an unresolved inference")
        expected_relation = (
            "unknown" if read.principal_ref is None
            else "grantor" if read.principal_ref == item.grantor_principal_ref
            else "grantee" if read.principal_ref == item.grantee_principal_ref
            else "other_authenticated_principal"
        )
        if item.reader_relation_to_grant != expected_relation:
            raise ValueError("authorization grant reader relation disagrees with principal references")
        validated[item.hypothesis_id] = item
    return tuple(validated[key] for key in sorted(validated))


def _validate_interaction_links(
        inventory: OperationInventory,
        links: tuple[InteractionLink, ...] | list[InteractionLink],
) -> tuple[InteractionLink, ...]:
    """Bind value-flow records to real, same-origin transaction observations."""
    observation_by_id = {item.observation_id: item for item in inventory.observations}
    operation_by_id = {item.operation_id: item for item in inventory.operations}
    bound_operation = {
        observation_id: operation.operation_id
        for operation in inventory.operations
        for observation_id in operation.observation_ids
    }
    validated = {}
    for link in links:
        if not isinstance(link, InteractionLink):
            raise TypeError("interaction evidence must be typed value-flow links")
        producer = observation_by_id.get(link.producer_observation_id)
        consumer = observation_by_id.get(link.consumer_observation_id)
        producer_operation = operation_by_id.get(link.producer_operation_id)
        consumer_operation = operation_by_id.get(link.consumer_operation_id)
        if (producer is None or consumer is None or producer_operation is None
                or consumer_operation is None
                or bound_operation.get(link.producer_observation_id) != link.producer_operation_id
                or bound_operation.get(link.consumer_observation_id) != link.consumer_operation_id
                or link.producer_operation_id == link.consumer_operation_id):
            raise ValueError("interaction link must cite two bound, distinct operations")
        if (producer.observation_mode != "recorded_transaction"
                or consumer.observation_mode != "recorded_transaction"):
            raise ValueError("observed value flow requires recorded transactions")
        if producer_operation.origin != consumer_operation.origin:
            raise ValueError("interaction link cannot cross application origins")
        if link.capture_order_relation != "producer_before_consumer":
            raise ValueError("interaction link must establish producer-before-consumer order")
        try:
            completed = datetime.fromisoformat(link.producer_completed_at.replace("Z", "+00:00"))
            started = datetime.fromisoformat(link.consumer_started_at.replace("Z", "+00:00"))
        except (AttributeError, ValueError) as exc:
            raise ValueError("interaction link timestamps must be valid ISO values") from exc
        if (completed.tzinfo is None or started.tzinfo is None or completed > started):
            raise ValueError("interaction link timing must be timezone-aware and non-overlapping")
        if (not isinstance(link.link_id, str) or not link.link_id
                or not isinstance(link.value_ref, str) or not link.value_ref
                or not link.producer_location or not link.consumer_location):
            raise ValueError("interaction link identifiers and locations are required")
        prior = validated.get(link.link_id)
        if prior is not None and prior != link:
            raise ValueError("interaction link ID has conflicting evidence")
        validated[link.link_id] = link
    return tuple(validated[key] for key in sorted(validated))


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
                               relationships: ResourceRelationshipModel | None = None,
              interaction_links: tuple[InteractionLink, ...]
                               | list[InteractionLink] = (),
              authorization_grant_inferences=()) -> CandidateAnalysis:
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
    interaction_links = _validate_interaction_links(inventory, interaction_links)
    authorization_grant_inferences = _validate_authorization_grant_inferences(
        inventory, authorization_grant_inferences
    )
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
        flow_links = tuple(
            item for item in interaction_links
            if (item.producer_operation_id, item.consumer_operation_id)
            == (roles[0][1].operation_id, roles[1][1].operation_id)
        )
        context_by_observation = {
            item.observation_id: item.principal_ref for item in inventory.observations
        }
        known_flow_contexts = [
            (context_by_observation[item.producer_observation_id],
             context_by_observation[item.consumer_observation_id])
            for item in flow_links
            if context_by_observation[item.producer_observation_id]
            and context_by_observation[item.consumer_observation_id]
        ]
        flow_context_relation = "unknown"
        if known_flow_contexts and len(known_flow_contexts) == len(flow_links):
            if all(left != right for left, right in known_flow_contexts):
                flow_context_relation = "distinct_references"
            elif all(left == right for left, right in known_flow_contexts):
                flow_context_relation = "same_reference"
        observed_value_flow_candidate = (
            family == "multi_session_idor_read"
            and bool(flow_links)
            and flow_context_relation != "same_reference"
        )
        observed_cross_principal_resource = (
            family == "multi_session_idor_read"
            and relationship.status == "observed"
            and relationship.principal_context_relation == "distinct_references"
        )
        inferred_cross_principal_resource = (
            family == "multi_session_idor_read"
            and relationship.status == "inferred"
            and relationship.principal_context_relation == "distinct_references"
        )
        grant_evidence = next((item for item in authorization_grant_inferences
                               if item.create_observation_id in roles[0][1].observation_ids
                               and item.read_observation_id in roles[1][1].observation_ids
                               and item.reader_relation_to_grant == "other_authenticated_principal"
                               and item.read_response_status is not None
                               and 200 <= item.read_response_status < 300), None)
        successful_read_outside_grant = (
            family == "multi_session_idor_read" and grant_evidence is not None
        )
        has_dependency_evidence_for_candidate = (
            observed_cross_principal_resource or inferred_cross_principal_resource
            or observed_value_flow_candidate or successful_read_outside_grant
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
            if not signals and not has_dependency_evidence_for_candidate:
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
        selected_link_ids: tuple[str, ...] = ()
        if observed_value_flow_candidate:
            selected_link_ids = tuple(sorted(item.link_id for item in flow_links))
            signal_set.update(
                TriggerSignal("observed_value_flow", link_id,
                              tuple(sorted({
                                  observation_id
                                  for item in flow_links if item.link_id == link_id
                                  for observation_id in (item.producer_observation_id,
                                                         item.consumer_observation_id)
                              })))
                for link_id in selected_link_ids
            )
            if flow_context_relation == "distinct_references":
                signal_set.add(TriggerSignal("distinct_principal_contexts",
                                             "distinct_references",
                                             tuple(sorted({
                                                 observation_id for item in flow_links
                                                 for observation_id in (item.producer_observation_id,
                                                                        item.consumer_observation_id)
                                             }))))
            missing_prereqs = (
                "relationship.resource_identity",
                "relationship.distinct_principals",
                "relationship.authorization_boundary",
                "effect.authorization_impact",
            )
            if flow_context_relation == "distinct_references":
                missing_prereqs = tuple(
                    item for item in missing_prereqs
                    if item != "relationship.distinct_principals"
                )
        elif observed_cross_principal_resource:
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
        elif inferred_cross_principal_resource:
            signal_set.update(
                TriggerSignal("inferred_same_resource", evidence_id,
                              relationship.observation_ids)
                for evidence_id in relationship.supporting_evidence_ids
            )
            signal_set.add(TriggerSignal(
                "distinct_principal_contexts",
                relationship.principal_context_relation,
                relationship.observation_ids,
            ))
            missing_prereqs = (
                "relationship.resource_identity_confirmation",
                "relationship.authorization_boundary",
                "effect.authorization_impact",
            )
        elif successful_read_outside_grant:
            signal_set.update((
                TriggerSignal(
                    "authorization_grant_inference",
                    grant_evidence.hypothesis_id,
                    (grant_evidence.create_observation_id,
                     grant_evidence.grant_observation_id,
                     grant_evidence.read_observation_id),
                ),
                TriggerSignal(
                    "reader_outside_captured_grantee",
                    grant_evidence.reader_relation_to_grant,
                    (grant_evidence.grant_observation_id,
                     grant_evidence.read_observation_id),
                ),
                TriggerSignal(
                    "successful_read_response",
                    str(grant_evidence.read_response_status),
                    (grant_evidence.read_observation_id,),
                ),
            ))
            missing_prereqs = (
                "authorization.grant_capture_completeness",
                "authorization.alternate_access_paths",
                "authorization.documented_entitlement",
                "effect.policy_violation_confirmation",
            )
        signals = tuple(sorted(signal_set,
                               key=lambda signal: (signal.kind, signal.value, signal.observation_ids)))
        proposals.append(_proposal(family, contracts[family], roles, missing_prereqs,
                                   signals, semantic, relationship, selected_link_ids,
                                   flow_context_relation, grant_evidence))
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


def analyze_passive_candidates(passive_result, readiness: DiscoveryReadiness | None = None
                               ) -> CandidateAnalysis:
    """Run the ordinary passive candidate API on a normalized HAR result.

    The HAR parser owns value correlation and temporal evidence. This adapter
    carries its typed response-to-path links into candidate assessment without
    converting them into resource-identity claims.
    """
    from evidence.passive_dependencies import PassiveDependencyResult

    if not isinstance(passive_result, PassiveDependencyResult):
        raise TypeError("passive_result must come from passive HAR normalization")
    if readiness is None:
        from evidence.diagnostics import assess_contract_readiness

        readiness = assess_contract_readiness(passive_result.inventory)
    return analyze_offline_candidates(
        passive_result.inventory,
        readiness,
        passive_result.resource_relationships,
        passive_result.interaction_links,
        passive_result.authorization_grant_inferences,
    )
