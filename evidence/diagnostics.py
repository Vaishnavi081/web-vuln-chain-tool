"""Offline prerequisite diagnostics for the two unattended chain contracts.

The results describe metadata coverage. They do not construct HTTP steps or
claim that a security effect was observed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from config.settings import LIMITED_AUTOMATED_CHAIN_TYPES
from evidence.records import ApplicationOperation, EvidenceObservation, OperationInventory
from reasoning.chain_contracts import CONTRACT_VERSIONS


@dataclass(frozen=True)
class PrerequisiteDiagnostic:
    prerequisite_id: str
    status: str
    reason_code: str
    evidence_ids: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class ContractDiagnostic:
    family: str
    contract_id: str
    prerequisites: tuple[PrerequisiteDiagnostic, ...]


@dataclass(frozen=True)
class DiscoveryReadiness:
    """A passive interface for later candidate generation."""
    operations: tuple[ApplicationOperation, ...]
    contracts: tuple[ContractDiagnostic, ...]


_ROLES = {
    "mass_assignment_to_admin": (
        ("register", "POST"), ("login", "POST"), ("protected", "GET"),
    ),
    "multi_session_idor_read": (
        ("register", "POST"), ("login", "POST"),
        ("create", "POST"), ("object", "GET"),
    ),
}
_STRONG_MODES = {"recorded_transaction"}


def _diag(prerequisite_id: str, status: str, reason_code: str,
          evidence_ids=(), limitations=()) -> PrerequisiteDiagnostic:
    return PrerequisiteDiagnostic(prerequisite_id, status, reason_code,
                                  tuple(sorted(set(evidence_ids))), tuple(limitations))


def _path_matches(template: str, actual: str) -> bool:
    expected_parts = template.split("/")
    actual_parts = actual.split("/")
    if len(expected_parts) != len(actual_parts):
        return False
    return all(
        expected.startswith("{") and expected.endswith("}") and bool(value)
        or expected == value
        for expected, value in zip(expected_parts, actual_parts)
    )


def _role_spec(profile: Mapping, family: str, role: str, default_method: str):
    if family == "mass_assignment_to_admin":
        path = profile.get(f"{role}_path")
        method = profile.get(f"{role}_method") or default_method
    else:
        workflow = profile.get("idor_workflow")
        if not isinstance(workflow, Mapping):
            return None, default_method
        if role == "create" and workflow.get("create_mode") != "request":
            return "not_required", default_method
        path = workflow.get("object_path" if role == "object" else f"{role}_path")
        method = default_method
    return path, str(method).upper()


def _operation_diagnostic(inventory: OperationInventory, observations: Mapping[str, EvidenceObservation],
                          family: str, role: str, profile: Mapping, method: str,
                          origin: str | None):
    prerequisite = f"operation.{role}"
    path, expected_method = _role_spec(profile, family, role, method)
    if path == "not_required":
        return _diag(prerequisite, "supported", "NOT_REQUIRED_FOR_WORKFLOW")
    if not isinstance(path, str) or not path.startswith("/"):
        return _diag(prerequisite, "not_assessable", "PROFILE_ROUTE_UNAVAILABLE",
                     limitations=("No route convention was supplied for this role.",))
    if origin is None:
        return _diag(prerequisite, "not_assessable", "TARGET_ORIGIN_UNRESOLVED",
                     limitations=("Choose one inventory origin before assessing a workflow.",))
    matches = [operation for operation in inventory.operations
               if operation.origin == origin and operation.method == expected_method
               and _path_matches(path, operation.route_template)]
    if matches:
        ids = tuple(sorted({observation_id for operation in matches
                            for observation_id in operation.observation_ids}))
        if any(observations[item].observation_mode in _STRONG_MODES for item in ids):
            return _diag(prerequisite, "supported", "OPERATION_RECORDED", ids,
                         ("Recorded metadata does not establish the operation's security effect.",))
        return _diag(prerequisite, "inferred", "OPERATION_REPORTED_OR_DOCUMENTED", ids,
                     ("A scanner report or specification does not verify deployed behavior.",))
    conflicting = [observation for observation in inventory.observations
                   if observation.origin == origin
                   and observation.route_template_issue == "template_does_not_match_observed_route"
                   and observation.observed_route
                   and _path_matches(path, observation.observed_route)]
    if conflicting:
        return _diag(prerequisite, "conflicting", "CONFLICTING_ROUTE_METADATA",
                     (item.observation_id for item in conflicting),
                     ("A supplied route template disagrees with the observed route.",))
    unresolved = [observation for observation in inventory.observations
                  if observation.origin == origin and observation.method is None and observation.observed_route
                  and _path_matches(path, observation.observed_route)]
    if unresolved:
        return _diag(prerequisite, "not_assessable", "METHOD_UNKNOWN",
                     (item.observation_id for item in unresolved),
                     ("The route was represented without the required HTTP method.",))
    return _diag(prerequisite, "missing", "OPERATION_NOT_OBSERVED",
                 limitations=("No matching method-specific operation is in the inventory.",))


def _field_diagnostic(inventory: OperationInventory, observations: Mapping[str, EvidenceObservation],
                      family: str, role: str, profile: Mapping, origin: str | None,
                      fields: tuple[str, ...], *, response: bool) -> PrerequisiteDiagnostic:
    prerequisite = "field.response.owner" if response else "field.request.privilege"
    if not fields:
        return _diag(prerequisite, "not_assessable", "PROFILE_FIELD_UNAVAILABLE")
    method = "GET" if response else "POST"
    path, method = _role_spec(profile, family, role, method)
    if not isinstance(path, str) or origin is None:
        return _diag(prerequisite, "not_assessable", "OPERATION_CONTEXT_UNAVAILABLE")
    operations = [item for item in inventory.operations
                  if item.origin == origin and item.method == method
                  and _path_matches(path, item.route_template)]
    if not operations:
        return _diag(prerequisite, "not_assessable", "OPERATION_CONTEXT_UNAVAILABLE")
    support = [item for operation in operations
               for item in (operation.response_field_support if response
                            else operation.request_field_support)
               if item.name in fields]
    if not support:
        return _diag(prerequisite, "missing", "FIELD_NOT_REPRESENTED",
                     limitations=("Field absence from metadata does not prove absence in the application.",))
    ids = tuple(sorted({observation_id for item in support for observation_id in item.observation_ids}))
    if any(observations[item].observation_mode in _STRONG_MODES for item in ids):
        return _diag(prerequisite, "supported", "FIELD_RECORDED", ids,
                     ("Field metadata does not establish acceptance or security impact.",))
    return _diag(prerequisite, "inferred", "FIELD_REPORTED_OR_DOCUMENTED", ids,
                 ("A reported or documented field may differ from deployed behavior.",))


def assess_contract_readiness(inventory: OperationInventory,
                              profile: Mapping | None = None,
                              *, origin: str | None = None) -> DiscoveryReadiness:
    """Describe known operation coverage without making a validation decision."""
    profile = profile or {}
    observations = {item.observation_id: item for item in inventory.observations}
    origins = {item.origin for item in inventory.observations if item.origin}
    if origin is None and len(origins) == 1:
        origin = next(iter(origins))
    contracts = []
    for family in LIMITED_AUTOMATED_CHAIN_TYPES:
        prerequisites = [
            _operation_diagnostic(inventory, observations, family, role, profile, method, origin)
            for role, method in _ROLES[family]
        ]
        if family == "mass_assignment_to_admin":
            fields = profile.get("privilege_values")
            if isinstance(fields, Mapping) and fields:
                prerequisites.append(_diag(
                    "convention.privilege_field", "inferred", "PROFILE_CONVENTION_ONLY",
                    limitations=("The profile names a privilege field; acceptance is unverified.",),
                ))
            else:
                prerequisites.append(_diag(
                    "convention.privilege_field", "not_assessable", "PROFILE_CONVENTION_UNAVAILABLE",
                ))
            privilege_fields = tuple(sorted(key for key in fields if isinstance(key, str))) \
                if isinstance(fields, Mapping) else ()
            prerequisites.append(_field_diagnostic(
                inventory, observations, family, "register", profile, origin,
                privilege_fields, response=False,
            ))
            final_assertion = profile.get("admin_confirmation")
        else:
            workflow = profile.get("idor_workflow")
            owner_field = workflow.get("owner_id_path") if isinstance(workflow, Mapping) else None
            prerequisites.append(_field_diagnostic(
                inventory, observations, family, "object", profile, origin,
                (owner_field,) if isinstance(owner_field, str) and owner_field else (), response=True,
            ))
            prerequisites.append(_diag(
                "relationship.distinct_principals", "not_assessable",
                "PRINCIPAL_RELATIONSHIP_UNVERIFIED",
                limitations=("Context references alone do not prove two ordinary principals.",),
            ))
            final_assertion = owner_field
        prerequisites.append(_diag(
            "effect.final_confirmation", "inferred" if final_assertion else "not_assessable",
            "PROFILE_ASSERTION_ONLY" if final_assertion else "FINAL_ASSERTION_UNAVAILABLE",
            limitations=("A configured final assertion is not a verified final effect.",)
            if final_assertion else (),
        ))
        contracts.append(ContractDiagnostic(family, CONTRACT_VERSIONS[family], tuple(prerequisites)))
    return DiscoveryReadiness(inventory.operations, tuple(contracts))
