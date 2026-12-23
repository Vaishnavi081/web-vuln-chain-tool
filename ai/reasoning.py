"""Orchestration, sanitization, and deterministic verification for Phase 10."""

from __future__ import annotations

from dataclasses import dataclass, replace
from hashlib import sha256
import json
from typing import Iterable, Mapping

from ai.config import AIConfig, config_from_env
from ai.prompts.semantic_discovery import SYSTEM_PROMPT, build_prompt
from ai.providers import GeminiProvider, GroqProvider, LLMProvider, ProviderCompletion, ProviderError
from ai.schemas import (
    ProposalVerification,
    RelevantOperationGroup,
    SanitizedCorrelation,
    SanitizedCorrelationParticipant,
    SanitizedContext,
    SanitizedDependency,
    SanitizedDocument,
    SanitizedField,
    SanitizedOperation,
    SanitizedResourceEvidence,
    SemanticProposal,
    SemanticReasoningInput,
    SchemaValidationError,
    parse_semantic_response,
    semantic_response_json_schema,
)
from evidence.passive_dependencies import PassiveDependencyResult
from evidence.records import ApplicationOperation, EvidenceObservation, OperationInventory


_MAX_OPERATIONS_PER_GROUP = 12
_MAX_RELEVANT_GROUPS = 32
_MAX_OBSERVATIONS_PER_OPERATION = 32
_MAX_FIELDS_PER_OPERATION = 64
_MAX_FIELD_PROVENANCE = 16
_MAX_FIELD_SEMANTICS_PER_OPERATION = 64
_MAX_DEPENDENCIES = 256
_MAX_CORRELATIONS = 256
_MAX_RESOURCE_EVIDENCE = 128
_MAX_DOCUMENTS = 32


def _fields(items) -> tuple[SanitizedField, ...]:
    selected = sorted(items, key=lambda item: (-len(item.observation_ids), item.name))[
        :_MAX_FIELDS_PER_OPERATION
    ]
    return tuple(SanitizedField(item.name, tuple(item.observation_ids[:_MAX_FIELD_PROVENANCE]))
                 for item in selected)


def _operation_summary(operation: ApplicationOperation,
                       observations: Mapping[str, EvidenceObservation]) -> SanitizedOperation:
    roles = sorted({observations[item].operation_role for item in operation.observation_ids
                    if observations[item].operation_role})
    semantics = sorted({pair for item in operation.observation_ids
                        for pair in observations[item].field_semantics})
    return SanitizedOperation(
        operation_id=operation.operation_id,
        origin=operation.origin,
        method=operation.method,
        route_template=operation.route_template,
        observation_ids=tuple(operation.observation_ids[:_MAX_OBSERVATIONS_PER_OPERATION]),
        request_fields=_fields(operation.request_field_support),
        response_fields=_fields(operation.response_field_support),
        contexts=tuple(
            SanitizedContext(item.observation_id, item.principal_ref, item.session_ref)
            for item in operation.contexts[:_MAX_OBSERVATIONS_PER_OPERATION]
        ),
        operation_roles=tuple(roles),
        field_semantics=tuple(semantics[:_MAX_FIELD_SEMANTICS_PER_OPERATION]),
    )


def _dependency_summary(item) -> SanitizedDependency:
    return SanitizedDependency(
        dependency_id=item.dependency_id,
        producer_operation_id=item.producer_operation_id,
        consumer_operation_id=item.consumer_operation_id,
        producer_observation_id=item.producer_observation_id,
        consumer_observation_id=item.consumer_observation_id,
        producer_location=item.producer_location,
        consumer_location=item.consumer_location,
        correlation_kind=item.correlation_kind,
        interpretation=item.interpretation,
        resource_identity_status=item.resource_identity_status,
        temporal_basis=item.temporal_basis,
        capture_order_relation=item.capture_order_relation,
        timing_source=item.timing_source,
    )


def _correlation_summary(item, operation_by_observation: Mapping[str, str]) -> SanitizedCorrelation:
    participants = tuple(SanitizedCorrelationParticipant(
        observation_id=participant.observation_id,
        operation_id=participant.operation_id or operation_by_observation.get(participant.observation_id or ""),
        role=participant.role,
        entry_index=participant.entry_index,
        location=participant.location,
    ) for participant in item.participants)
    return SanitizedCorrelation(
        correlation_id=item.value_correlation_id,
        status=item.status,
        capture_order_relation=item.capture_order_relation,
        participants=participants,
        producer_started_at=item.producer_started_at,
        producer_completed_at=item.producer_completed_at,
        consumer_started_at=item.consumer_started_at,
    )


def _group_operations(inventory: OperationInventory, dependencies: tuple[object, ...],
                      correlations: tuple[object, ...], resource_evidence: tuple[object, ...]
                      ) -> tuple[tuple[RelevantOperationGroup, ...], tuple[tuple[str, int], ...]]:
    """Group operations from explicit evidence links and recorded contexts only."""
    operations = {item.operation_id: item for item in inventory.operations}
    observation_to_operation = {
        observation_id: operation.operation_id
        for operation in inventory.operations
        for observation_id in operation.observation_ids
    }
    observations = {item.observation_id: item for item in inventory.observations}
    parents = {operation_id: operation_id for operation_id in operations}
    pair_reasons: dict[tuple[str, str], set[str]] = {}

    def find(value: str) -> str:
        while parents[value] != value:
            parents[value] = parents[parents[value]]
            value = parents[value]
        return value

    def link(left: str, right: str, reason: str) -> None:
        if left not in operations or right not in operations:
            return
        if operations[left].origin != operations[right].origin:
            return
        left_root, right_root = find(left), find(right)
        if left_root != right_root:
            parents[right_root] = left_root
        pair = tuple(sorted((left, right)))
        pair_reasons.setdefault(pair, set()).add(reason)

    for item in dependencies:
        link(item.producer_operation_id, item.consumer_operation_id, "deterministic_dependency")
    correlation_operation_ids: dict[str, set[str]] = {}
    for item in correlations:
        member_ids = sorted({participant.operation_id or observation_to_operation.get(
            participant.observation_id or "") for participant in item.participants}
            - {None})
        correlation_operation_ids[item.value_correlation_id] = set(member_ids)
        for left, right in zip(member_ids, member_ids[1:]):
            link(left, right, "correlation_" + item.status)
    for item in resource_evidence:
        link(item.left_operation_id, item.right_operation_id,
             "resource_evidence_" + item.comparison)

    # Context is useful for grouping when the same recorded principal or
    # session appears in multiple operations. Field-name similarity is never
    # used as a grouping signal.
    context_members: dict[tuple[str, str, str], set[str]] = {}
    for operation in inventory.operations:
        for observation_id in operation.observation_ids:
            observation = observations[observation_id]
            for kind, reference in (("principal", observation.principal_ref),
                                    ("session", observation.session_ref)):
                if reference:
                    context_members.setdefault((operation.origin, kind, reference), set()).add(
                        operation.operation_id
                    )
    for member_ids in context_members.values():
        ordered = sorted(member_ids)
        for left, right in zip(ordered, ordered[1:]):
            link(left, right, "shared_recorded_context")

    components: dict[str, list[str]] = {}
    for operation_id in sorted(operations):
        components.setdefault(find(operation_id), []).append(operation_id)
    generated = []
    for members in components.values():
        chunks = [members[index:index + _MAX_OPERATIONS_PER_GROUP]
                  for index in range(0, len(members), _MAX_OPERATIONS_PER_GROUP)]
        for chunk in chunks:
            selected = set(chunk)
            dependency_ids = tuple(sorted(item.dependency_id for item in dependencies
                                          if item.producer_operation_id in selected
                                          and item.consumer_operation_id in selected))
            correlation_ids = tuple(sorted(item.value_correlation_id for item in correlations
                                           if correlation_operation_ids.get(item.value_correlation_id, set())
                                           and correlation_operation_ids[item.value_correlation_id] <= selected))
            resource_ids = tuple(sorted(item.evidence_id for item in resource_evidence
                                        if item.left_operation_id in selected
                                        and item.right_operation_id in selected))
            reasons = set()
            for pair, pair_values in pair_reasons.items():
                if set(pair) <= selected:
                    reasons.update(pair_values)
            if len(chunk) == 1:
                reasons.add("single_operation_no_linked_context")
            digest = sha256(json.dumps(chunk, separators=(",", ":")).encode()).hexdigest()[:12]
            generated.append((
                len(dependency_ids) * 4 + len(correlation_ids) * 2 + len(resource_ids),
                RelevantOperationGroup(
                    group_id="OG-" + digest,
                    operation_ids=tuple(chunk),
                    dependency_candidate_ids=dependency_ids,
                    correlation_ids=correlation_ids,
                    resource_evidence_ids=resource_ids,
                    grouping_reasons=tuple(sorted(reasons)),
                    split_from_oversized_component=len(members) > _MAX_OPERATIONS_PER_GROUP,
                ),
            ))
    generated.sort(key=lambda item: (-item[0], item[1].operation_ids))
    chosen = tuple(item[1] for item in generated[:_MAX_RELEVANT_GROUPS])
    truncation = []
    if len(generated) > len(chosen):
        truncation.append(("operation_groups_omitted", len(generated) - len(chosen)))
    omitted_operations = len(operations) - len({op for group in chosen for op in group.operation_ids})
    if omitted_operations:
        truncation.append(("operations_omitted", omitted_operations))
    oversized = sum(item[1].split_from_oversized_component for item in generated)
    if oversized:
        truncation.append(("oversized_components_split", oversized))
    return chosen, tuple(truncation)


def build_reasoning_input(
    evidence: PassiveDependencyResult | OperationInventory,
    dependencies: Iterable[object] = (),
    *,
    documentation: Iterable[Mapping[str, object] | SanitizedDocument] = (),
) -> SemanticReasoningInput:
    """Create a model input containing metadata only.

    ``PassiveDependencyResult`` is accepted as the normal entry point. An
    ``OperationInventory`` is also accepted for callers that have no HAR
    dependency candidates yet.
    """
    if isinstance(evidence, PassiveDependencyResult):
        inventory = evidence.inventory
        dependency_items = evidence.dependency_candidates
        correlation_items = evidence.correlations
        resource_items = evidence.resource_relationships.evidence
    elif isinstance(evidence, OperationInventory):
        inventory = evidence
        dependency_items = tuple(dependencies)
        correlation_items = ()
        resource_items = ()
    else:
        raise TypeError("evidence must be a PassiveDependencyResult or OperationInventory")
    observations = {item.observation_id: item for item in inventory.observations}
    operation_by_observation = {
        observation_id: operation.operation_id
        for operation in inventory.operations
        for observation_id in operation.observation_ids
    }
    dependency_items = tuple(sorted(dependency_items, key=lambda value: value.dependency_id))
    correlation_items = tuple(sorted(correlation_items, key=lambda value: value.value_correlation_id))
    resource_items = tuple(sorted(resource_items, key=lambda value: value.evidence_id))
    groups, truncation = _group_operations(inventory, dependency_items, correlation_items, resource_items)
    selected_operation_ids = {operation_id for group in groups for operation_id in group.operation_ids}
    selected_dependency_ids = {dependency_id for group in groups for dependency_id in group.dependency_candidate_ids}
    selected_correlation_ids = {correlation_id for group in groups for correlation_id in group.correlation_ids}
    selected_resource_ids = {evidence_id for group in groups for evidence_id in group.resource_evidence_ids}
    operations = tuple(_operation_summary(item, observations)
                       for item in sorted(inventory.operations, key=lambda value: value.operation_id)
                       if item.operation_id in selected_operation_ids)
    operation_metadata_omissions = sum(
        max(0, len(item.observation_ids) - _MAX_OBSERVATIONS_PER_OPERATION)
        + max(0, len(item.contexts) - _MAX_OBSERVATIONS_PER_OPERATION)
        + max(0, len(item.request_field_support) - _MAX_FIELDS_PER_OPERATION)
        + max(0, len(item.response_field_support) - _MAX_FIELDS_PER_OPERATION)
        + sum(max(0, len(field.observation_ids) - _MAX_FIELD_PROVENANCE)
              for field in (*item.request_field_support, *item.response_field_support))
        for item in inventory.operations if item.operation_id in selected_operation_ids
    )
    normalized_dependencies = tuple(
        _dependency_summary(item)
        for item in dependency_items
        if item.dependency_id in selected_dependency_ids
    )[:_MAX_DEPENDENCIES]
    normalized_correlations = tuple(
        _correlation_summary(item, operation_by_observation)
        for item in correlation_items
        if item.value_correlation_id in selected_correlation_ids
    )[:_MAX_CORRELATIONS]
    normalized_resource_evidence = tuple(SanitizedResourceEvidence(
        evidence_id=item.evidence_id,
        left_operation_id=item.left_operation_id,
        right_operation_id=item.right_operation_id,
        left_observation_id=item.left_observation_id,
        right_observation_id=item.right_observation_id,
        comparison=item.comparison,
        basis=item.basis,
    ) for item in resource_items if item.evidence_id in selected_resource_ids)[:_MAX_RESOURCE_EVIDENCE]
    retained_dependency_ids = {item.dependency_id for item in normalized_dependencies}
    retained_correlation_ids = {item.correlation_id for item in normalized_correlations}
    retained_resource_ids = {item.evidence_id for item in normalized_resource_evidence}
    groups = tuple(replace(
        group,
        dependency_candidate_ids=tuple(item for item in group.dependency_candidate_ids
                                       if item in retained_dependency_ids),
        correlation_ids=tuple(item for item in group.correlation_ids
                              if item in retained_correlation_ids),
        resource_evidence_ids=tuple(item for item in group.resource_evidence_ids
                                    if item in retained_resource_ids),
    ) for group in groups)
    docs = tuple(item if isinstance(item, SanitizedDocument)
                 else SanitizedDocument.from_mapping(item) for item in documentation)
    if len(docs) > _MAX_DOCUMENTS:
        truncation += (("documentation_records_omitted", len(docs) - _MAX_DOCUMENTS),)
        docs = docs[:_MAX_DOCUMENTS]
    if len(dependency_items) > _MAX_DEPENDENCIES:
        truncation += (("dependency_records_omitted", len(dependency_items) - _MAX_DEPENDENCIES),)
    if len(correlation_items) > _MAX_CORRELATIONS:
        truncation += (("correlation_records_omitted", len(correlation_items) - _MAX_CORRELATIONS),)
    if len(resource_items) > _MAX_RESOURCE_EVIDENCE:
        truncation += (("resource_records_omitted", len(resource_items) - _MAX_RESOURCE_EVIDENCE),)
    if operation_metadata_omissions:
        truncation += (("operation_metadata_items_omitted", operation_metadata_omissions),)
    selected_group_correlation_ids = {item for group in groups for item in group.correlation_ids}
    omitted_group_correlations = {item.value_correlation_id for item in correlation_items} - selected_group_correlation_ids
    if omitted_group_correlations:
        truncation += (("correlations_outside_selected_groups", len(omitted_group_correlations)),)
    selected_group_resource_ids = {item for group in groups for item in group.resource_evidence_ids}
    omitted_group_resources = {item.evidence_id for item in resource_items} - selected_group_resource_ids
    if omitted_group_resources:
        truncation += (("resource_evidence_outside_selected_groups", len(omitted_group_resources)),)
    unresolved = tuple(sorted(inventory.unresolved_observation_ids))
    if len(unresolved) > 256:
        truncation += (("unresolved_observations_omitted", len(unresolved) - 256),)
        unresolved = unresolved[:256]
    return SemanticReasoningInput(
        operations=operations,
        dependencies=normalized_dependencies,
        groups=groups,
        correlations=normalized_correlations,
        resource_evidence=normalized_resource_evidence,
        documentation=docs,
        unresolved_observation_ids=unresolved,
        truncation=truncation,
    )


def _provider_for_config(config: AIConfig) -> LLMProvider:
    config.validate()
    if not config.api_key:
        raise ProviderError("missing_api_key", f"{config.provider.upper()}_API_KEY is not configured")
    common = {
        "api_key": config.api_key,
        "model": config.model,
        "timeout_seconds": config.timeout_seconds,
        "retries": config.retries,
    }
    if config.provider == "gemini":
        return GeminiProvider(**common)
    if config.provider == "groq":
        return GroqProvider(**common)
    raise ValueError(f"unsupported AI provider: {config.provider}")


def _context_relation(source_observations: Iterable[EvidenceObservation],
                      target_observations: Iterable[EvidenceObservation]) -> str:
    source = tuple(source_observations)
    target = tuple(target_observations)
    source_principals = {item.principal_ref for item in source if item.principal_ref}
    target_principals = {item.principal_ref for item in target if item.principal_ref}
    source_sessions = {item.session_ref for item in source if item.session_ref}
    target_sessions = {item.session_ref for item in target if item.session_ref}
    if not (source_principals or source_sessions) or not (target_principals or target_sessions):
        return "unknown"
    same_principal = bool(source_principals & target_principals)
    same_session = bool(source_sessions & target_sessions)
    if same_principal and same_session:
        return "shared_principal_and_session"
    if same_principal:
        return "same_principal_different_session"
    if same_session:
        return "different_principal_shared_session"
    if source_principals and target_principals and source_sessions and target_sessions:
        return "distinct_principal_and_session"
    return "partially_known_distinct_context"


def verify_proposal(
    proposal: SemanticProposal,
    inventory: OperationInventory,
    dependencies: Iterable[object] = (),
    *,
    resource_relationships=None,
) -> ProposalVerification:
    """Check a proposal against the actual inventory without interpreting it as proof."""
    operations = {item.operation_id: item for item in inventory.operations}
    observations = {item.observation_id: item for item in inventory.observations}
    operation_by_observation = {
        observation_id: operation
        for operation in inventory.operations
        for observation_id in operation.observation_ids
    }
    dependency_by_id = {item.dependency_id: item for item in dependencies}
    source_ids = tuple(proposal.source_operation_ids)
    target_ids = tuple(proposal.target_operation_ids)
    all_operation_ids = tuple(dict.fromkeys(source_ids + target_ids))
    reasons: list[str] = []
    evidence_support_status = "not_established"

    if not source_ids:
        reasons.append("NO_SOURCE_OPERATION")
    if not target_ids:
        reasons.append("NO_TARGET_OPERATION")
    if set(source_ids) & set(target_ids):
        reasons.append("OVERLAPPING_OPERATION_ROLES")
    if not proposal.evidence_refs:
        reasons.append("NO_EVIDENCE_REFS")
    if proposal.relationship_type != "workflow_dependency":
        reasons.append("UNSUPPORTED_RELATIONSHIP_TYPE")
    missing_operations = [item for item in all_operation_ids if item not in operations]
    if missing_operations:
        reasons.append("UNKNOWN_OPERATION_ID")
    missing_observations = [item for item in proposal.evidence_refs if item not in observations]
    if missing_observations:
        reasons.append("UNKNOWN_EVIDENCE_REF")
    unbound_evidence = [item for item in proposal.evidence_refs
                        if item in observations and item not in operation_by_observation]
    if unbound_evidence:
        reasons.append("EVIDENCE_NOT_BOUND_TO_OPERATION")

    cited_operations = [operation_by_observation[item]
                        for item in proposal.evidence_refs if item in operation_by_observation]
    cited_operation_ids = tuple(dict.fromkeys(item.operation_id for item in cited_operations))
    expected_operations = set(all_operation_ids)
    if any(item not in expected_operations for item in cited_operation_ids):
        reasons.append("EVIDENCE_NOT_BOUND_TO_PROPOSED_OPERATIONS")
    if not expected_operations <= set(cited_operation_ids):
        reasons.append("MISSING_OPERATION_EVIDENCE")

    selected_operations = [operations[item] for item in all_operation_ids if item in operations]
    origins = {item.origin for item in selected_operations}
    if len(origins) > 1:
        reasons.append("CROSS_ORIGIN")

    dependency_ids_checked: list[str] = []
    for dependency_id in proposal.dependency_candidate_ids:
        dependency = dependency_by_id.get(dependency_id)
        if dependency is None:
            reasons.append("UNKNOWN_DEPENDENCY_ID")
            continue
        dependency_ids_checked.append(dependency_id)
        if (dependency.producer_operation_id not in source_ids
                or dependency.consumer_operation_id not in target_ids):
            reasons.append("DEPENDENCY_DIRECTION_CONFLICT")
            evidence_support_status = "conflicting"
        if not {dependency.producer_observation_id, dependency.consumer_observation_id} <= set(proposal.evidence_refs):
            reasons.append("DEPENDENCY_EVIDENCE_NOT_CITED")

    cited_source_observations = [observations[item] for item in proposal.evidence_refs
                                 if item in observations
                                 and operation_by_observation.get(item)
                                 and operation_by_observation[item].operation_id in source_ids]
    cited_target_observations = [observations[item] for item in proposal.evidence_refs
                                 if item in observations
                                 and operation_by_observation.get(item)
                                 and operation_by_observation[item].operation_id in target_ids]
    context_relation = _context_relation(cited_source_observations, cited_target_observations)
    if context_relation not in {"unknown", "shared_principal_and_session"}:
        reasons.append("CONTEXT_DIFFERENCE_RETAINED_AS_HYPOTHESIS")

    if resource_relationships is not None and len(selected_operations) == 2:
        relation = resource_relationships.assess(
            selected_operations[0].operation_id, selected_operations[1].operation_id
        )
        if relation.status == "conflicting":
            # Conflicting resource identity claims matter to later security
            # interpretation. They do not refute the broader workflow edge.
            reasons.append("RESOURCE_INTERPRETATION_CONFLICT_RETAINED")

    # Only a deterministic edge with matching direction and cited endpoints
    # supports the narrow workflow-dependency relationship. Membership of
    # operation and observation IDs alone cannot support the model's prose.
    matching_dependencies = [item for item in dependency_by_id.values()
                             if item.producer_operation_id in source_ids
                             and item.consumer_operation_id in target_ids
                             and {item.producer_observation_id, item.consumer_observation_id}
                             <= set(proposal.evidence_refs)]
    if evidence_support_status != "conflicting" and matching_dependencies:
        evidence_support_status = "supported"
        reasons.append("DETERMINISTIC_DEPENDENCY_SUPPORTS_WORKFLOW_DIRECTION")
    elif evidence_support_status != "conflicting":
        evidence_support_status = "not_established"
        reasons.append("TEMPORAL_SUPPORT_NOT_ESTABLISHED")

    hard_failures = [item for item in reasons if item not in {
        "CONTEXT_DIFFERENCE_RETAINED_AS_HYPOTHESIS",
        "RESOURCE_INTERPRETATION_CONFLICT_RETAINED",
        "DETERMINISTIC_DEPENDENCY_SUPPORTS_WORKFLOW_DIRECTION",
        "TEMPORAL_SUPPORT_NOT_ESTABLISHED",
    }]
    structural_status = "rejected" if hard_failures else "structurally_valid"
    classification = "inferred" if structural_status == "structurally_valid" else "rejected"
    return ProposalVerification(
        proposal_id=proposal.proposal_id,
        structural_status=structural_status,
        evidence_support_status=evidence_support_status,
        classification=classification,
        reason_codes=tuple(dict.fromkeys(reasons)),
        checked_operation_ids=tuple(all_operation_ids),
        checked_observation_ids=tuple(proposal.evidence_refs),
        checked_dependency_ids=tuple(dependency_ids_checked),
        context_relation=context_relation,
    )


@dataclass(frozen=True)
class SemanticDiscoveryResult:
    status: str
    config: dict[str, object]
    input_schema_version: int
    prompt_version: str
    input_sha256: str
    prompt_sha256: str | None
    proposals: tuple[SemanticProposal, ...]
    verifications: tuple[ProposalVerification, ...]
    error_code: str | None = None
    error_message: str | None = None
    output_sha256: str | None = None
    output_char_count: int | None = None
    provider_finish_reason: str | None = None

    @property
    def structurally_valid_proposals(self) -> tuple[SemanticProposal, ...]:
        """Return structurally valid inferred proposals, regardless of support status."""
        valid = {item.proposal_id for item in self.verifications
                 if item.structural_status == "structurally_valid"}
        return tuple(item for item in self.proposals if item.proposal_id in valid)

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "config": dict(self.config),
            "input_schema_version": self.input_schema_version,
            "prompt_version": self.prompt_version,
            "input_sha256": self.input_sha256,
            "prompt_sha256": self.prompt_sha256,
            "output_sha256": self.output_sha256,
            "output_char_count": self.output_char_count,
            "provider_finish_reason": self.provider_finish_reason,
            "proposals": [item.to_dict() for item in self.proposals],
            "verifications": [item.to_dict() for item in self.verifications],
            "structurally_valid_proposal_count": len(self.structurally_valid_proposals),
            "evidence_supported_proposal_count": sum(
                item.evidence_support_status == "supported"
                for item in self.verifications
                if item.structural_status == "structurally_valid"
            ),
            "error_code": self.error_code,
            "error_message": self.error_message,
        }


class SemanticReasoner:
    """Run one explicit-provider semantic discovery pass."""

    def __init__(self, config: AIConfig | None = None, *, provider: LLMProvider | None = None):
        self.config = config or config_from_env()
        self.provider = provider

    def discover(self, reasoning_input: SemanticReasoningInput,
                 *, inventory: OperationInventory | None = None,
                 dependencies: Iterable[object] = (), resource_relationships=None) -> SemanticDiscoveryResult:
        input_json = reasoning_input.to_json()
        input_hash = sha256(input_json.encode()).hexdigest()
        public_config = self.config.public_metadata()
        if not self.config.enabled:
            return SemanticDiscoveryResult(
                "disabled", public_config, reasoning_input.schema_version,
                self.config.prompt_version, input_hash, None, (), (),
            )
        prompt = build_prompt(reasoning_input)
        prompt_hash = sha256(prompt.encode()).hexdigest()
        output_hash = None
        output_char_count = None
        provider_finish_reason = None
        try:
            provider = self.provider or _provider_for_config(self.config)
            completion = provider.complete(
                system_prompt=SYSTEM_PROMPT,
                user_prompt=prompt,
                max_tokens=self.config.max_tokens,
                response_schema=(None if getattr(provider, "provider_name", None) == "gemini"
                                 else semantic_response_json_schema()),
            )
            raw = completion.text if isinstance(completion, ProviderCompletion) else completion
            if isinstance(completion, ProviderCompletion):
                provider_finish_reason = completion.finish_reason
            if isinstance(raw, str):
                output_hash = sha256(raw.encode()).hexdigest()
                output_char_count = len(raw)
            proposals = parse_semantic_response(raw)
            proposals = proposals[:self.config.max_proposals]
        except SchemaValidationError as exc:
            return SemanticDiscoveryResult(
                "invalid_response", public_config, reasoning_input.schema_version,
                self.config.prompt_version, input_hash, prompt_hash, (), (),
                exc.reason_code, str(exc), output_hash,
                output_char_count, provider_finish_reason,
            )
        except ProviderError as exc:
            return SemanticDiscoveryResult(
                "model_unavailable", public_config, reasoning_input.schema_version,
                self.config.prompt_version, input_hash, prompt_hash, (), (),
                exc.code, str(exc),
            )
        except ValueError as exc:
            return SemanticDiscoveryResult(
                "config_error", public_config, reasoning_input.schema_version,
                self.config.prompt_version, input_hash, prompt_hash, (), (),
                "invalid_config", str(exc),
            )
        except Exception as exc:  # provider adapters must not break deterministic discovery
            return SemanticDiscoveryResult(
                "model_unavailable", public_config, reasoning_input.schema_version,
                self.config.prompt_version, input_hash, prompt_hash, (), (),
                "unexpected_provider_error", type(exc).__name__,
            )

        if inventory is None:
            # The model output remains schema-valid but cannot be accepted as
            # evidence-backed without the inventory verifier.
            verifications = tuple(ProposalVerification(
                item.proposal_id, "rejected", "not_established", "rejected",
                ("INVENTORY_REQUIRED",),
            ) for item in proposals)
        else:
            dependency_items = tuple(dependencies)
            presented_operations = {item.operation_id for item in reasoning_input.operations}
            presented_observations = {
                observation_id for operation in reasoning_input.operations
                for observation_id in operation.observation_ids
            }
            presented_dependencies = {item.dependency_id for item in reasoning_input.dependencies}
            checked = []
            for item in proposals:
                verification = verify_proposal(
                    item, inventory, dependency_items,
                    resource_relationships=resource_relationships,
                )
                hidden_reference = (
                    not set(item.source_operation_ids + item.target_operation_ids) <= presented_operations
                    or not set(item.evidence_refs) <= presented_observations
                    or not set(item.dependency_candidate_ids) <= presented_dependencies
                )
                if hidden_reference:
                    verification = replace(
                        verification,
                        structural_status="rejected",
                        evidence_support_status="not_established",
                        classification="rejected",
                        reason_codes=verification.reason_codes + ("REFERENCE_OUTSIDE_PRESENTED_INPUT",),
                    )
                checked.append(verification)
            verifications = tuple(checked)
        return SemanticDiscoveryResult(
            "completed", public_config, reasoning_input.schema_version,
            self.config.prompt_version, input_hash, prompt_hash, tuple(proposals), verifications,
            output_sha256=output_hash,
            output_char_count=output_char_count,
            provider_finish_reason=provider_finish_reason,
        )


def run_semantic_discovery(
    evidence: PassiveDependencyResult | OperationInventory,
    *,
    config: AIConfig | None = None,
    provider: LLMProvider | None = None,
    documentation: Iterable[Mapping[str, object] | SanitizedDocument] = (),
) -> SemanticDiscoveryResult:
    """Convenience entry point that preserves the deterministic evidence result."""
    reasoning_input = build_reasoning_input(evidence, documentation=documentation)
    if isinstance(evidence, PassiveDependencyResult):
        return SemanticReasoner(config, provider=provider).discover(
            reasoning_input,
            inventory=evidence.inventory,
            dependencies=evidence.dependency_candidates,
            resource_relationships=evidence.resource_relationships,
        )
    return SemanticReasoner(config, provider=provider).discover(reasoning_input, inventory=evidence)
