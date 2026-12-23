"""Typed, serializable schemas for semantic discovery input and output."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import re
from typing import Any, Mapping

from config.redaction import redact_sensitive_text


SCHEMA_VERSION = 1
ALLOWED_RELATIONSHIP_TYPES = frozenset({"workflow_dependency"})
UNCERTAINTY_VALUES = frozenset({"low", "medium", "high", "unknown"})
_ID = re.compile(r"(?:OP|EO|OBS|DC|DOC)-?[A-Za-z0-9_-]{1,80}\Z")


class SchemaValidationError(ValueError):
    """Structured model-output validation failure."""

    def __init__(self, reason_code: str, message: str, *, proposal_index: int | None = None):
        self.reason_code = reason_code
        self.proposal_index = proposal_index
        super().__init__(message)


def _bounded_text(value: Any, field: str, *, limit: int = 1200, required: bool = True) -> str:
    if not isinstance(value, str) or (required and not value.strip()):
        raise SchemaValidationError("INVALID_FIELD_TYPE", f"{field} must be a non-empty string")
    if len(value) > limit:
        raise SchemaValidationError("FIELD_TOO_LONG", f"{field} exceeds {limit} characters")
    return redact_sensitive_text(value, limit=limit)


def _id_list(value: Any, field: str, *, prefix: str | tuple[str, ...] | None = None,
             required: bool = True, maximum: int = 32) -> tuple[str, ...]:
    if not isinstance(value, list) or (required and not value) or len(value) > maximum:
        raise SchemaValidationError("INVALID_ID_LIST", f"{field} must be a bounded list of IDs")
    values = []
    for item in value:
        if not isinstance(item, str) or not _ID.fullmatch(item):
            raise SchemaValidationError("INVALID_ID", f"{field} contains an invalid ID")
        prefixes = (prefix,) if isinstance(prefix, str) else prefix
        if prefixes and not any(item.startswith(value) for value in prefixes):
            raise SchemaValidationError("INVALID_ID_PREFIX", f"{field} contains an invalid ID prefix")
        values.append(item)
    if len(set(values)) != len(values):
        raise SchemaValidationError("DUPLICATE_ID", f"{field} contains duplicate IDs")
    return tuple(values)


def _text_list(value: Any, field: str, *, maximum: int = 12) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > maximum:
        raise SchemaValidationError("INVALID_TEXT_LIST", f"{field} must be a bounded list of strings")
    return tuple(_bounded_text(item, field, limit=500, required=False) for item in value)


@dataclass(frozen=True)
class SanitizedField:
    name: str
    observation_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {"name": self.name, "observation_ids": list(self.observation_ids)}


@dataclass(frozen=True)
class SanitizedContext:
    observation_id: str
    principal_ref: str | None
    session_ref: str | None

    def to_dict(self) -> dict[str, object]:
        return {"observation_id": self.observation_id,
                "principal_ref": self.principal_ref, "session_ref": self.session_ref}


@dataclass(frozen=True)
class SanitizedOperation:
    operation_id: str
    origin: str
    method: str
    route_template: str
    observation_ids: tuple[str, ...]
    request_fields: tuple[SanitizedField, ...]
    response_fields: tuple[SanitizedField, ...]
    contexts: tuple[SanitizedContext, ...]
    operation_roles: tuple[str, ...] = ()
    field_semantics: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "operation_id": self.operation_id,
            "origin": self.origin,
            "method": self.method,
            "route_template": self.route_template,
            "observation_ids": list(self.observation_ids),
            "request_fields": [item.to_dict() for item in self.request_fields],
            "response_fields": [item.to_dict() for item in self.response_fields],
            "contexts": [item.to_dict() for item in self.contexts],
            "operation_roles": list(self.operation_roles),
            "field_semantics": [{"name": name, "meaning": meaning}
                                for name, meaning in self.field_semantics],
        }


@dataclass(frozen=True)
class SanitizedDependency:
    dependency_id: str
    producer_operation_id: str
    consumer_operation_id: str
    producer_observation_id: str
    consumer_observation_id: str
    producer_location: str
    consumer_location: str
    correlation_kind: str
    interpretation: str
    resource_identity_status: str
    temporal_basis: str
    capture_order_relation: str
    timing_source: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class SanitizedDocument:
    document_id: str
    source_type: str
    scope: str
    description: str

    @classmethod
    def from_mapping(cls, item: Mapping[str, object]) -> "SanitizedDocument":
        document_id = item.get("document_id") or item.get("id")
        if not isinstance(document_id, str) or not re.fullmatch(r"DOC-[A-Za-z0-9_-]{1,80}", document_id):
            raise ValueError("documentation requires an opaque DOC- identifier")
        return cls(
            document_id=document_id,
            source_type=redact_sensitive_text(item.get("source_type", "unknown"), limit=80),
            scope=redact_sensitive_text(item.get("scope", "application"), limit=160),
            description=redact_sensitive_text(item.get("description", ""), limit=1200),
        )

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class SanitizedCorrelationParticipant:
    observation_id: str | None
    operation_id: str | None
    role: str
    entry_index: int
    location: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class SanitizedCorrelation:
    correlation_id: str
    status: str
    capture_order_relation: str
    participants: tuple[SanitizedCorrelationParticipant, ...]
    producer_started_at: str | None = None
    producer_completed_at: str | None = None
    consumer_started_at: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "correlation_id": self.correlation_id,
            "status": self.status,
            "capture_order_relation": self.capture_order_relation,
            "participants": [item.to_dict() for item in self.participants],
            "producer_started_at": self.producer_started_at,
            "producer_completed_at": self.producer_completed_at,
            "consumer_started_at": self.consumer_started_at,
        }


@dataclass(frozen=True)
class SanitizedResourceEvidence:
    evidence_id: str
    left_operation_id: str
    right_operation_id: str
    left_observation_id: str
    right_observation_id: str
    comparison: str
    basis: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class RelevantOperationGroup:
    group_id: str
    operation_ids: tuple[str, ...]
    dependency_candidate_ids: tuple[str, ...] = ()
    correlation_ids: tuple[str, ...] = ()
    resource_evidence_ids: tuple[str, ...] = ()
    grouping_reasons: tuple[str, ...] = ()
    split_from_oversized_component: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "group_id": self.group_id,
            "operation_ids": list(self.operation_ids),
            "dependency_candidate_ids": list(self.dependency_candidate_ids),
            "correlation_ids": list(self.correlation_ids),
            "resource_evidence_ids": list(self.resource_evidence_ids),
            "grouping_reasons": list(self.grouping_reasons),
            "split_from_oversized_component": self.split_from_oversized_component,
        }


@dataclass(frozen=True)
class SemanticReasoningInput:
    operations: tuple[SanitizedOperation, ...]
    dependencies: tuple[SanitizedDependency, ...]
    groups: tuple[RelevantOperationGroup, ...] = ()
    correlations: tuple[SanitizedCorrelation, ...] = ()
    resource_evidence: tuple[SanitizedResourceEvidence, ...] = ()
    documentation: tuple[SanitizedDocument, ...] = ()
    unresolved_observation_ids: tuple[str, ...] = ()
    truncation: tuple[tuple[str, int], ...] = ()
    schema_version: int = SCHEMA_VERSION

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "operations": [item.to_dict() for item in self.operations],
            "dependencies": [item.to_dict() for item in self.dependencies],
            "groups": [item.to_dict() for item in self.groups],
            "correlations": [item.to_dict() for item in self.correlations],
            "resource_evidence": [item.to_dict() for item in self.resource_evidence],
            "documentation": [item.to_dict() for item in self.documentation],
            "unresolved_observation_ids": list(self.unresolved_observation_ids),
            "truncation": {key: count for key, count in self.truncation},
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=True, sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class SemanticProposal:
    proposal_id: str
    relationship_type: str
    source_operation_ids: tuple[str, ...]
    target_operation_ids: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    explanation: str
    assumptions: tuple[str, ...]
    missing_evidence: tuple[str, ...]
    uncertainty: str
    dependency_candidate_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "proposal_id": self.proposal_id,
            "relationship_type": self.relationship_type,
            "source_operation_ids": list(self.source_operation_ids),
            "target_operation_ids": list(self.target_operation_ids),
            "evidence_refs": list(self.evidence_refs),
            "dependency_candidate_ids": list(self.dependency_candidate_ids),
            "explanation": self.explanation,
            "assumptions": list(self.assumptions),
            "missing_evidence": list(self.missing_evidence),
            "uncertainty": self.uncertainty,
        }


@dataclass(frozen=True)
class ProposalVerification:
    proposal_id: str
    structural_status: str
    evidence_support_status: str
    classification: str
    reason_codes: tuple[str, ...]
    checked_operation_ids: tuple[str, ...] = ()
    checked_observation_ids: tuple[str, ...] = ()
    checked_dependency_ids: tuple[str, ...] = ()
    context_relation: str = "unknown"

    @property
    def status(self) -> str:
        """Compatibility accessor. Structural status makes the meaning explicit."""
        return self.structural_status

    def to_dict(self) -> dict[str, object]:
        return {
            "proposal_id": self.proposal_id,
            "structural_status": self.structural_status,
            "evidence_support_status": self.evidence_support_status,
            "classification": self.classification,
            "reason_codes": list(self.reason_codes),
            "checked_operation_ids": list(self.checked_operation_ids),
            "checked_observation_ids": list(self.checked_observation_ids),
            "checked_dependency_ids": list(self.checked_dependency_ids),
            "context_relation": self.context_relation,
        }


def semantic_response_json_schema() -> dict[str, object]:
    """Return the provider-side JSON schema; local validation remains authoritative."""
    id_array = {"type": "array", "items": {"type": "string"}, "maxItems": 32}
    text_array = {"type": "array", "items": {"type": "string"}, "maxItems": 12}
    proposal = {
        "type": "object",
        "additionalProperties": False,
        "required": ["proposal_id", "relationship_type", "source_operation_ids",
                      "target_operation_ids", "evidence_refs", "dependency_candidate_ids", "explanation",
                      "assumptions", "missing_evidence", "uncertainty"],
        "properties": {
            "proposal_id": {"type": "string"},
            "relationship_type": {"type": "string", "enum": sorted(ALLOWED_RELATIONSHIP_TYPES)},
            "source_operation_ids": id_array,
            "target_operation_ids": id_array,
            "evidence_refs": id_array,
            "dependency_candidate_ids": id_array,
            "explanation": {"type": "string"},
            "assumptions": text_array,
            "missing_evidence": text_array,
            "uncertainty": {"type": "string", "enum": sorted(UNCERTAINTY_VALUES)},
        },
    }
    return {"type": "object", "additionalProperties": False,
            "required": ["proposals"],
            "properties": {"proposals": {"type": "array", "items": proposal, "maxItems": 100}}}


def _parse_proposal(item: Any, index: int) -> SemanticProposal:
    if not isinstance(item, dict):
        raise SchemaValidationError("PROPOSAL_NOT_OBJECT", "proposal must be an object", proposal_index=index)
    allowed = {
        "proposal_id", "relationship_type", "source_operation_ids", "target_operation_ids",
        "evidence_refs", "dependency_candidate_ids", "explanation", "assumptions",
        "missing_evidence", "uncertainty",
    }
    unknown = set(item) - allowed
    if unknown:
        raise SchemaValidationError("UNKNOWN_PROPOSAL_FIELD", "proposal contains unsupported fields",
                                    proposal_index=index)
    proposal_id = item.get("proposal_id")
    if not isinstance(proposal_id, str) or not re.fullmatch(r"AI-P[-_]?[A-Za-z0-9_-]{1,64}", proposal_id):
        raise SchemaValidationError("INVALID_PROPOSAL_ID", "proposal_id must be an opaque AI-P- identifier",
                                    proposal_index=index)
    relationship_type = item.get("relationship_type")
    if relationship_type not in ALLOWED_RELATIONSHIP_TYPES:
        raise SchemaValidationError("UNSUPPORTED_RELATIONSHIP_TYPE", "relationship_type is not permitted",
                                    proposal_index=index)
    source = _id_list(item.get("source_operation_ids"), "source_operation_ids", prefix="OP-")
    target = _id_list(item.get("target_operation_ids"), "target_operation_ids", prefix="OP-")
    if set(source) & set(target):
        raise SchemaValidationError("OVERLAPPING_OPERATION_ROLES", "source and target operations must differ",
                                    proposal_index=index)
    evidence = _id_list(item.get("evidence_refs"), "evidence_refs", prefix=("EO-", "OBS-"))
    dependencies = _id_list(item.get("dependency_candidate_ids", []), "dependency_candidate_ids",
                            prefix="DC-", required=False)
    explanation = _bounded_text(item.get("explanation"), "explanation", limit=1600)
    assumptions = _text_list(item.get("assumptions", []), "assumptions")
    missing = _text_list(item.get("missing_evidence", []), "missing_evidence")
    uncertainty = item.get("uncertainty")
    if uncertainty not in UNCERTAINTY_VALUES:
        raise SchemaValidationError("INVALID_UNCERTAINTY", "uncertainty is not permitted",
                                    proposal_index=index)
    return SemanticProposal(proposal_id, relationship_type, source, target, evidence,
                            explanation, assumptions, missing, uncertainty, dependencies)


def parse_semantic_response(payload: str | Mapping[str, object]) -> tuple[SemanticProposal, ...]:
    """Parse and validate a provider response before it reaches verification."""
    if isinstance(payload, str):
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise SchemaValidationError("INVALID_JSON", "model response was not valid JSON") from exc
    else:
        parsed = payload
    if not isinstance(parsed, dict) or set(parsed) != {"proposals"} or not isinstance(parsed.get("proposals"), list):
        raise SchemaValidationError("INVALID_RESPONSE_SHAPE", "response must contain only a proposals array")
    proposals = parsed["proposals"]
    if len(proposals) > 100:
        raise SchemaValidationError("TOO_MANY_PROPOSALS", "response exceeded the proposal limit")
    output = tuple(_parse_proposal(item, index) for index, item in enumerate(proposals))
    ids = [item.proposal_id for item in output]
    if len(ids) != len(set(ids)):
        raise SchemaValidationError("DUPLICATE_PROPOSAL_ID", "proposal IDs must be unique")
    return output
