"""Infer bounded, opaque value correlations from passive HAR records.

Exact response-value recurrence is evidence of value reuse. It can support a
workflow dependency candidate only when one producer event and one consumer
event are unambiguous and HAR timing shows the producer response completed
before the consumer request began. It also binds explicit successful session
responses to later matching Authorization requests, retaining opaque principal
references and source provenance. Value flow alone does not establish resource
identity, authorization policy, or security impact. Separate multi-signal
resource and grant inferences are explicitly labelled and remain advisory.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from hashlib import sha256
import hmac
import json
from pathlib import Path
import re
import secrets
from urllib.parse import parse_qsl, unquote, urlsplit

from evidence.records import OperationInventory, build_operation_inventory, observation_from_finding
from evidence.relationships import (
    ResourceRelationshipClaim,
    ResourceRelationshipModel,
    build_resource_relationship_model,
)
from evidence.interaction_links import InteractionLink
from evidence.principal_context import (
    PrincipalContextEvidence,
    reconstruct_principal_context,
)
from normalize.imported_specs import import_har

_MAX_FILE_BYTES = 16 * 1024 * 1024
_MAX_JSON_TEXT_BYTES = 256 * 1024
_MAX_ENTRIES = 3000
_MAX_JSON_DEPTH = 10
_MAX_JSON_SCALARS_PER_BODY = 500
_MAX_OCCURRENCES_PER_VALUE = 16
_MAX_DEPENDENCIES = 5000
_REFERENCE_VALUE = re.compile(r"[A-Za-z0-9_-]{6,128}\Z")
_PATH_LOCATION = re.compile(r"request_path_segment\[(\d+)\]\Z")
_ROUTE_VARIABLE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}\Z")
_SENSITIVE_KEY = re.compile(
    r"(?:auth|cookie|password|passwd|secret|token|csrf|email|phone|session|credential|api[_-]?key)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class PassiveValueOccurrence:
    finding_id: str
    observation_id: str | None
    operation_id: str | None
    entry_index: int
    location: str
    role: str


@dataclass(frozen=True)
class PassiveValueCorrelation:
    value_correlation_id: str
    status: str
    participants: tuple[PassiveValueOccurrence, ...]
    capture_order_relation: str
    producer_started_at: str | None = None
    producer_completed_at: str | None = None
    consumer_started_at: str | None = None


@dataclass(frozen=True)
class ResourceIdentityInference:
    hypothesis_id: str
    resource_ref: str
    create_observation_id: str
    read_observation_id: str
    create_response_location: str
    read_request_location: str
    read_response_location: str
    resource_collection_segment: str
    status: str
    supporting_signals: tuple[str, ...]


@dataclass(frozen=True)
class AuthorizationGrantInference:
    hypothesis_id: str
    resource_ref: str
    create_observation_id: str
    grant_observation_id: str
    read_observation_id: str
    grantor_principal_ref: str
    grantee_principal_ref: str
    reader_principal_ref: str | None
    reader_relation_to_grant: str
    permission: str
    grant_response_status: int
    grant_response_state: str
    read_response_status: int | None
    grant_completed_before_read: bool
    revocation_evidence: str
    resource_identity_status: str
    authorization_entitlement: str
    status: str
    supporting_signals: tuple[str, ...]


@dataclass(frozen=True)
class OperationDependencyCandidate:
    dependency_id: str
    value_correlation_id: str
    producer_finding_id: str
    consumer_finding_id: str
    producer_observation_id: str
    consumer_observation_id: str
    producer_operation_id: str
    consumer_operation_id: str
    producer_location: str
    consumer_location: str
    correlation_kind: str
    interpretation: str
    resource_identity_status: str = "not_established"
    temporal_basis: str = "producer_response_completed_before_consumer_request"
    capture_order_relation: str = "producer_before_consumer"
    timing_source: str = "har_startedDateTime_plus_time"
    evidence_basis: str = "passive_exact_value_recurrence"
    producer_completed_at: str | None = None
    consumer_started_at: str | None = None


@dataclass(frozen=True)
class PassiveDependencyResult:
    inventory: OperationInventory
    correlations: tuple[PassiveValueCorrelation, ...]
    dependency_candidates: tuple[OperationDependencyCandidate, ...]
    resource_relationships: ResourceRelationshipModel
    diagnostics: dict
    interaction_links: tuple[InteractionLink, ...] = ()
    principal_context_evidence: tuple[PrincipalContextEvidence, ...] = ()
    resource_identity_inferences: tuple[ResourceIdentityInference, ...] = ()
    authorization_grant_inferences: tuple[AuthorizationGrantInference, ...] = ()

    @property
    def dependencies(self) -> tuple[OperationDependencyCandidate, ...]:
        """Compatibility name for callers that consume workflow edges."""
        return self.dependency_candidates

    @property
    def resource_claims(self) -> tuple[()]:
        """Value recurrence deliberately creates no resource identity claims."""
        return ()


@dataclass(frozen=True)
class _Occurrence:
    entry_index: int
    finding_id: str
    value: str
    location: str
    kind: str


@dataclass(frozen=True)
class _EntryTiming:
    started: datetime | None
    completed: datetime | None
    started_text: str | None
    completed_text: str | None
    start_uncertainty: timedelta = timedelta(0)


def _reference_value(value: object) -> str | None:
    if type(value) is int:
        text = str(value)
        return text if abs(value) >= 10000 else None
    if not isinstance(value, str) or not _REFERENCE_VALUE.fullmatch(value):
        return None
    if value.isdigit():
        return value if len(value) >= 5 else None
    if not any(char.isalpha() for char in value) or not any(char.isdigit() for char in value):
        return None
    return value


def reference_value_eligibility(value: object) -> str:
    """Report whether the current reference-shape filter accepts a value."""
    return "supported" if _reference_value(value) is not None else "excluded"


def _json_pointer_part(value: str) -> str:
    return value.replace("~", "~0").replace("/", "~1")


def _field_path(pointer: str) -> str:
    return pointer.removeprefix("/").replace("/", ".")


def _json_occurrences(value: object, entry_index: int, finding_id: str,
                      kind: str) -> tuple[list[_Occurrence], list[str], int]:
    occurrences = []
    paths = []
    sensitive_skipped = 0

    def walk(current, pointer: str, depth: int) -> None:
        nonlocal sensitive_skipped
        if depth > _MAX_JSON_DEPTH or len(occurrences) >= _MAX_JSON_SCALARS_PER_BODY:
            return
        if isinstance(current, dict):
            for key, child in current.items():
                if not isinstance(key, str) or len(key) > 80:
                    continue
                if _SENSITIVE_KEY.search(key):
                    sensitive_skipped += 1
                    continue
                next_pointer = pointer + "/" + _json_pointer_part(key)
                walk(child, next_pointer, depth + 1)
            return
        if isinstance(current, list):
            for index, child in enumerate(current[:_MAX_JSON_SCALARS_PER_BODY]):
                walk(child, pointer + f"/{index}", depth + 1)
            return
        token = _reference_value(current)
        if token is None:
            return
        location = f"{kind}:{pointer or '/'}"
        occurrences.append(_Occurrence(entry_index, finding_id, token, location, kind))
        if pointer:
            path = _field_path(pointer)
            if len(path) <= 80 and re.fullmatch(r"[A-Za-z0-9_.\[\]-]+", path):
                paths.append(path)

    walk(value, "", 0)
    return occurrences, sorted(set(paths)), sensitive_skipped


def _read_json_body(text: object, mime_type: object) -> object | None:
    if not isinstance(text, str) or len(text.encode("utf-8", errors="ignore")) > _MAX_JSON_TEXT_BYTES:
        return None
    if not isinstance(mime_type, str):
        mime_type = ""
    stripped = text.lstrip()
    if "json" not in mime_type.casefold() and not stripped.startswith(("{", "[")):
        return None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return None


def _path_occurrences(url: str, entry_index: int, finding_id: str) -> list[_Occurrence]:
    try:
        path = urlsplit(url).path
    except ValueError:
        return []
    segments = path.split("/")
    occurrences = []
    for index, raw_segment in enumerate(segments):
        segment = unquote(raw_segment)
        if index and _SENSITIVE_KEY.search(segments[index - 1]):
            continue
        token = _reference_value(segment)
        if token is not None:
            occurrences.append(_Occurrence(
                entry_index, finding_id, token,
                f"request_path_segment[{index}]", "path",
            ))
    return occurrences


def _query_occurrences(request: dict, entry_index: int, finding_id: str) -> list[_Occurrence]:
    """Extract bounded query values while keeping parameter names out of links."""
    values = request.get("queryString")
    if not isinstance(values, list) or not values:
        url = request.get("url")
        if not isinstance(url, str):
            return []
        try:
            values = [
                {"name": name, "value": value}
                for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True)
            ]
        except ValueError:
            return []
    occurrences = []
    for index, item in enumerate(values[:_MAX_JSON_SCALARS_PER_BODY]):
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        value = item.get("value")
        if not isinstance(name, str) or _SENSITIVE_KEY.search(name):
            continue
        token = _reference_value(value)
        if token is None:
            continue
        occurrences.append(_Occurrence(
            entry_index,
            finding_id,
            token,
            f"request_query_parameter[{index}]",
            "query",
        ))
    return occurrences


def _parse_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed


def _timestamp_resolution(value: object) -> timedelta:
    """Conservatively bound timestamp quantization from its serialized precision."""
    if not isinstance(value, str):
        return timedelta(0)
    match = re.search(r"T\d{2}:\d{2}:\d{2}(?:[.,](\d+))?", value)
    if match is None or match.group(1) is None:
        return timedelta(seconds=1)
    digits = min(len(match.group(1)), 6)
    return timedelta(microseconds=10 ** (6 - digits))


def _entry_timing(entry: object) -> _EntryTiming:
    if not isinstance(entry, dict):
        return _EntryTiming(None, None, None, None)
    started_text = entry.get("startedDateTime")
    started = _parse_timestamp(started_text)
    duration = entry.get("time")
    completed = None
    completed_text = None
    if (started is not None and isinstance(duration, (int, float))
            and not isinstance(duration, bool) and 0 <= duration <= 86_400_000):
        completed = started + timedelta(milliseconds=duration)
        completed_text = completed.isoformat().replace("+00:00", "Z")
    return _EntryTiming(
        started,
        completed,
        started.isoformat().replace("+00:00", "Z") if started else None,
        completed_text,
        _timestamp_resolution(started_text) if started is not None else timedelta(0),
    )


def _capture_order_relation(producer_index: int, consumer_index: int) -> str:
    if producer_index < consumer_index:
        return "producer_before_consumer"
    if producer_index > consumer_index:
        return "consumer_before_producer"
    return "same_entry"


def _correlation_status(producer: _Occurrence, consumer: _Occurrence,
                        producer_timing: _EntryTiming,
                        consumer_timing: _EntryTiming) -> tuple[str, str]:
    order = _capture_order_relation(producer.entry_index, consumer.entry_index)
    if producer_timing.started is not None and consumer_timing.started is not None:
        producer_start_earliest = producer_timing.started - producer_timing.start_uncertainty
        consumer_start_latest = consumer_timing.started + consumer_timing.start_uncertainty
        if consumer_start_latest < producer_start_earliest:
            return "entry_order_conflict", order
        if producer_timing.completed is None:
            return "timestamp_completion_unknown", order
        producer_completion_latest = (
            producer_timing.completed + producer_timing.start_uncertainty
        )
        producer_completion_earliest = (
            producer_timing.completed - producer_timing.start_uncertainty
        )
        consumer_start_earliest = (
            consumer_timing.started - consumer_timing.start_uncertainty
        )
        if producer_completion_latest < consumer_start_earliest:
            status = ("unique_temporal_recurrence" if order == "producer_before_consumer"
                      else "timestamp_supported_array_order_conflict")
            return status, order
        consumer_start_latest = (
            consumer_timing.started + consumer_timing.start_uncertainty
        )
        if producer_completion_earliest > consumer_start_latest:
            return "temporal_overlap", order
        return "temporal_order_indeterminate", order
    if order == "producer_before_consumer":
        return "capture_order_only", order
    return "entry_order_conflict", order


def _shared_resource_collection(create_route: str, read_route: str) -> str | None:
    create_parts = [item for item in create_route.rstrip("/").split("/") if item]
    read_parts = [item for item in read_route.rstrip("/").split("/") if item]
    if (not create_parts or len(read_parts) < 2
            or _ROUTE_VARIABLE.fullmatch(create_parts[-1])
            or not _ROUTE_VARIABLE.fullmatch(read_parts[-1])):
        return None
    create_collection = create_parts[-1].casefold()
    read_collection = read_parts[-2].casefold()
    return create_collection if create_collection == read_collection else None


def _collection_forms(value: str) -> set[str]:
    forms = {value}
    if value.endswith("ies") and len(value) > 3:
        forms.add(value[:-3] + "y")
    elif value.endswith("s") and len(value) > 1:
        forms.add(value[:-1])
    return forms


def _resource_response_parent(location: str) -> str | None:
    if not location.startswith("response_json:/"):
        return None
    components = location.removeprefix("response_json:/").split("/")
    if len(components) < 2 or components[-1].casefold() not in {"id", "key"}:
        return None
    return components[-2].casefold()


def _infer_resource_identity(
    correlation_work: list[dict],
    timing_by_index: dict[int, _EntryTiming],
    entry_by_index: dict[int, object],
    observation_by_reference: dict[str, object],
    operation_by_observation: dict[str, str],
    operation_by_id: dict[str, object],
    resource_salt: bytes,
) -> tuple[tuple[ResourceIdentityInference, ...], tuple[ResourceRelationshipClaim, ...]]:
    hypotheses = []
    claims = []
    for item in correlation_work:
        if len(item["producers"]) != 2 or len(item["consumers"]) != 1:
            continue
        producer_events = {occurrence.entry_index for occurrence in item["producers"]}
        consumer = item["consumers"][0]
        if len(producer_events) != 2 or consumer.entry_index not in producer_events:
            continue
        create_producer = next(
            occurrence for occurrence in item["producers"]
            if occurrence.entry_index != consumer.entry_index
        )
        read_response = next(
            occurrence for occurrence in item["producers"]
            if occurrence.entry_index == consumer.entry_index
        )
        create_observation = observation_by_reference.get(create_producer.finding_id)
        read_observation = observation_by_reference.get(consumer.finding_id)
        if create_observation is None or read_observation is None:
            continue
        create_operation_id = operation_by_observation.get(create_observation.observation_id)
        read_operation_id = operation_by_observation.get(read_observation.observation_id)
        if create_operation_id is None or read_operation_id is None:
            continue
        create_operation = operation_by_id[create_operation_id]
        read_operation = operation_by_id[read_operation_id]
        if create_operation.method != "POST" or read_operation.method != "GET":
            continue
        if create_operation.origin != read_operation.origin:
            continue
        if create_producer.location != read_response.location:
            continue
        response_parent = _resource_response_parent(create_producer.location)
        collection = _shared_resource_collection(
            create_operation.route_template, read_operation.route_template
        )
        if (collection is None or response_parent is None
                or response_parent not in _collection_forms(collection)):
            continue
        create_entry = entry_by_index.get(create_producer.entry_index)
        read_entry = entry_by_index.get(consumer.entry_index)
        create_response = create_entry.get("response") if isinstance(create_entry, dict) else None
        read_response_body = read_entry.get("response") if isinstance(read_entry, dict) else None
        create_status = create_response.get("status") if isinstance(create_response, dict) else None
        read_status = read_response_body.get("status") if isinstance(read_response_body, dict) else None
        if (type(create_status) is not int or not 200 <= create_status < 300
                or type(read_status) is not int or not 200 <= read_status < 300):
            continue
        create_timing = timing_by_index.get(
            create_producer.entry_index, _EntryTiming(None, None, None, None)
        )
        read_timing = timing_by_index.get(
            consumer.entry_index, _EntryTiming(None, None, None, None)
        )
        temporal_status, _order = _correlation_status(
            create_producer, consumer, create_timing, read_timing
        )
        if temporal_status not in {
            "unique_temporal_recurrence", "timestamp_supported_array_order_conflict"
        }:
            continue

        resource_ref = "R-" + hmac.new(
            resource_salt, item["value"].encode("utf-8"), "sha256"
        ).hexdigest()[:20]
        identity_record = [
            create_producer.finding_id,
            consumer.finding_id,
            create_producer.location,
            consumer.location,
            read_response.location,
            collection,
        ]
        hypothesis_id = "RI-" + sha256(
            json.dumps(identity_record, separators=(",", ":")).encode()
        ).hexdigest()[:16]
        hypotheses.append(ResourceIdentityInference(
            hypothesis_id,
            resource_ref,
            create_observation.observation_id,
            read_observation.observation_id,
            create_producer.location,
            consumer.location,
            read_response.location,
            collection,
            "inferred",
            (
                "same_value_in_create_response",
                "same_value_in_read_request_path",
                "same_value_in_read_response",
                "matching_response_json_pointer",
                "post_to_get_same_named_resource_collection",
                "create_response_precedes_read_request",
            ),
        ))
        claims.append(ResourceRelationshipClaim(
            create_observation.observation_id,
            read_observation.observation_id,
            resource_ref,
            resource_ref,
            "same_resource",
            "inferred",
        ))
    return tuple(hypotheses), tuple(claims)


def _json_pointer_value(value: object, pointer: str) -> object | None:
    current = value
    for raw_part in pointer.removeprefix("/").split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdigit():
            index = int(part)
            current = current[index] if index < len(current) else None
        else:
            return None
        if current is None:
            return None
    return current


def _entry_json(entry: object, direction: str) -> object | None:
    if not isinstance(entry, dict):
        return None
    if direction == "request":
        request = entry.get("request")
        post_data = request.get("postData") if isinstance(request, dict) else None
        if not isinstance(post_data, dict):
            return None
        return _read_json_body(post_data.get("text"), post_data.get("mimeType"))
    response = entry.get("response")
    content = response.get("content") if isinstance(response, dict) else None
    if not isinstance(content, dict) or content.get("encoding") == "base64":
        return None
    return _read_json_body(content.get("text"), content.get("mimeType"))


def _entry_request_path(entry: object) -> str | None:
    request = entry.get("request") if isinstance(entry, dict) else None
    raw_url = request.get("url") if isinstance(request, dict) else None
    if not isinstance(raw_url, str):
        return None
    try:
        return unquote(urlsplit(raw_url).path)
    except ValueError:
        return None


def _principal_refs_by_identity_value(
    entries: list,
    principal_evidence: tuple[PrincipalContextEvidence, ...],
) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}
    for evidence in principal_evidence:
        for finding_id in evidence.authentication_response_finding_ids:
            match = re.fullmatch(r"HAR-(\d{4})", finding_id)
            if match is None:
                continue
            entry_index = int(match.group(1))
            if entry_index >= len(entries):
                continue
            response_body = _entry_json(entries[entry_index], "response")
            for location in evidence.subject_locations:
                value = _json_pointer_value(response_body, location)
                if isinstance(value, bool) or not isinstance(value, (str, int)):
                    continue
                text = str(value)
                if text:
                    result.setdefault(text, set()).add(evidence.principal_ref)
    return result


def _infer_authorization_grants(
    entries: list,
    observation_by_reference: dict[str, object],
    operation_by_observation: dict[str, str],
    operation_by_id: dict[str, object],
    principal_evidence: tuple[PrincipalContextEvidence, ...],
    timing_by_index: dict[int, _EntryTiming],
    resource_salt: bytes,
) -> tuple[AuthorizationGrantInference, ...]:
    """Record narrow, explicit share-operation evidence without judging policy."""
    principal_refs_by_identity = _principal_refs_by_identity_value(
        entries, principal_evidence
    )
    creates_by_resource: dict[str, list[tuple[int, object, object]]] = {}
    for entry_index, entry in enumerate(entries):
        request = entry.get("request") if isinstance(entry, dict) else None
        method = request.get("method") if isinstance(request, dict) else None
        if not isinstance(method, str) or method.upper() != "POST":
            continue
        if _entry_request_path(entry) != "/api/documents":
            continue
        response = entry.get("response") if isinstance(entry, dict) else None
        status = response.get("status") if isinstance(response, dict) else None
        body = _entry_json(entry, "response")
        resource_value = _json_pointer_value(body, "/document/id")
        finding_id = f"HAR-{entry_index:04d}"
        observation = observation_by_reference.get(finding_id)
        if (type(status) is int and 200 <= status < 300
                and isinstance(resource_value, str) and _reference_value(resource_value)
                and observation is not None):
            creates_by_resource.setdefault(resource_value, []).append(
                (entry_index, observation, body)
            )

    inferences = []
    for grant_index, grant_entry in enumerate(entries):
        request = grant_entry.get("request") if isinstance(grant_entry, dict) else None
        method = request.get("method") if isinstance(request, dict) else None
        if not isinstance(method, str) or method.upper() != "POST":
            continue
        if _entry_request_path(grant_entry) != "/api/shares":
            continue
        body = _entry_json(grant_entry, "request")
        if not isinstance(body, dict):
            continue
        resource_value = body.get("document_id")
        recipient_value = body.get("account_id")
        permission = body.get("permission")
        if (not isinstance(resource_value, str) or not isinstance(recipient_value, str)
                or permission != "read"):
            continue
        resource_creates = creates_by_resource.get(resource_value, [])
        if len(resource_creates) != 1:
            continue
        create_index, create_observation, _create_body = resource_creates[0]
        create_finding_id = f"HAR-{create_index:04d}"
        grant_finding_id = f"HAR-{grant_index:04d}"
        grant_observation = observation_by_reference.get(grant_finding_id)
        create_operation_id = operation_by_observation.get(create_observation.observation_id)
        grant_operation_id = (
            operation_by_observation.get(grant_observation.observation_id)
            if grant_observation is not None else None
        )
        if (grant_observation is None or create_operation_id is None
                or grant_operation_id is None):
            continue
        create_operation = operation_by_id[create_operation_id]
        grant_operation = operation_by_id[grant_operation_id]
        if (create_operation.origin != grant_operation.origin
                or grant_observation.principal_ref is None):
            continue
        recipient_refs = principal_refs_by_identity.get(recipient_value, set())
        if len(recipient_refs) != 1:
            continue
        grantee_principal_ref = next(iter(recipient_refs))
        grant_response = grant_entry.get("response") if isinstance(grant_entry, dict) else None
        grant_status = grant_response.get("status") if isinstance(grant_response, dict) else None
        grant_response_body = _entry_json(grant_entry, "response")
        grant_state = _json_pointer_value(grant_response_body, "/share/state")
        if (type(grant_status) is not int or not 200 <= grant_status < 300
                or grant_state != "active"):
            continue

        create_timing = timing_by_index.get(
            create_index, _EntryTiming(None, None, None, None)
        )
        grant_timing = timing_by_index.get(
            grant_index, _EntryTiming(None, None, None, None)
        )
        if (create_timing.completed is None or grant_timing.started is None
                or create_timing.completed + create_timing.start_uncertainty
                >= grant_timing.started - grant_timing.start_uncertainty):
            continue

        resource_ref = "R-" + hmac.new(
            resource_salt, resource_value.encode("utf-8"), "sha256"
        ).hexdigest()[:20]
        for read_index, read_entry in enumerate(entries):
            read_request = read_entry.get("request") if isinstance(read_entry, dict) else None
            read_method = read_request.get("method") if isinstance(read_request, dict) else None
            if not isinstance(read_method, str) or read_method.upper() != "GET":
                continue
            read_path = _entry_request_path(read_entry)
            if (read_path is None or not read_path.startswith("/api/documents/")
                    or read_path.removeprefix("/api/documents/") != resource_value):
                continue
            read_timing = timing_by_index.get(
                read_index, _EntryTiming(None, None, None, None)
            )
            if (grant_timing.completed is None or read_timing.started is None
                    or grant_timing.completed + grant_timing.start_uncertainty
                    >= read_timing.started - read_timing.start_uncertainty):
                continue
            read_finding_id = f"HAR-{read_index:04d}"
            read_observation = observation_by_reference.get(read_finding_id)
            if read_observation is None:
                continue
            read_operation_id = operation_by_observation.get(read_observation.observation_id)
            if read_operation_id is None:
                continue
            read_operation = operation_by_id[read_operation_id]
            if read_operation.origin != create_operation.origin:
                continue
            if read_observation.principal_ref is None:
                reader_relation = "unknown"
            elif read_observation.principal_ref == grant_observation.principal_ref:
                reader_relation = "grantor"
            elif read_observation.principal_ref == grantee_principal_ref:
                reader_relation = "grantee"
            else:
                reader_relation = "other_authenticated_principal"
            response = read_entry.get("response") if isinstance(read_entry, dict) else None
            read_status = response.get("status") if isinstance(response, dict) else None
            grant_id = json.dumps(
                [create_finding_id, grant_finding_id, read_finding_id,
                 create_observation.observation_id, grant_observation.observation_id,
                 read_observation.observation_id],
                separators=(",", ":"),
            )
            hypothesis_id = "AG-" + sha256(grant_id.encode()).hexdigest()[:16]
            revocation_id = _json_pointer_value(grant_response_body, "/share/id")
            revocation_seen = False
            if isinstance(revocation_id, str):
                for revocation_index, revocation_entry in enumerate(entries):
                    revocation_request = (
                        revocation_entry.get("request")
                        if isinstance(revocation_entry, dict) else None
                    )
                    revocation_method = (
                        revocation_request.get("method")
                        if isinstance(revocation_request, dict) else None
                    )
                    revocation_path = _entry_request_path(revocation_entry)
                    revocation_timing = timing_by_index.get(
                        revocation_index, _EntryTiming(None, None, None, None)
                    )
                    if (isinstance(revocation_method, str)
                            and revocation_method.upper() == "DELETE"
                            and revocation_path == f"/api/shares/{revocation_id}"
                            and revocation_timing.started is not None
                            and grant_timing.completed is not None
                            and grant_timing.completed <= revocation_timing.started < read_timing.started):
                        revocation_seen = True
                        break
            inferences.append(AuthorizationGrantInference(
                hypothesis_id,
                resource_ref,
                create_observation.observation_id,
                grant_observation.observation_id,
                read_observation.observation_id,
                grant_observation.principal_ref,
                grantee_principal_ref,
                read_observation.principal_ref,
                reader_relation,
                permission,
                grant_status,
                grant_state,
                read_status if type(read_status) is int else None,
                True,
                "matching_revocation_observed"
                if revocation_seen else "none_observed_in_har",
                "inferred_from_repeated_resource_reference",
                "unknown",
                "inferred",
                (
                    "successful_create_response_contains_resource_id",
                    "share_request_repeats_resource_id_and_named_recipient_id",
                    "share_request_permission_is_read",
                    "share_request_is_authenticated_as_grantor",
                    "successful_share_response_reports_active_state",
                    "grant_completion_precedes_read_request",
                    "reader_context_compared_with_grantor_and_grantee",
                ),
            ))
    return tuple(sorted(inferences, key=lambda item: item.hypothesis_id))


def _append_limited(target: dict[str, list[_Occurrence]], occurrence: _Occurrence) -> None:
    values = target.setdefault(occurrence.value, [])
    if len(values) <= _MAX_OCCURRENCES_PER_VALUE:
        values.append(occurrence)


def _value_correlation_id(producers: list[_Occurrence],
                          consumers: list[_Occurrence]) -> str:
    """Identify the participant relationship without using the matched value."""
    participants = sorted(
        {(item.finding_id, item.location, "producer_response") for item in producers}
        | {(item.finding_id, item.location, "consumer_request") for item in consumers}
    )
    correlation_kinds = sorted({
        "response_to_path" if item.kind == "path" else "response_to_json_body"
        for item in consumers
    })
    identity = json.dumps(
        [participants, correlation_kinds], separators=(",", ":")
    )
    return "VC-" + sha256(identity.encode()).hexdigest()[:16]


def infer_passive_dependencies_from_har(path: str | Path, target_url: str) -> PassiveDependencyResult:
    """Extract exact response-value recurrences from a local HAR.

    Matched values remain local to this call. A response-to-path recurrence is
    typed as an observed value flow, with resource identity left unresolved. A
    response-to-JSON-body recurrence is a generic producer-consumer candidate.
    Entry order is retained separately from timestamp support and never
    establishes a dependency by itself. Successful explicit session responses
    can bind later matching Authorization credentials to opaque principal and
    session references, with source locations retained as provenance.
    """
    artifact = Path(path)
    if artifact.stat().st_size > _MAX_FILE_BYTES:
        raise ValueError(f"HAR exceeds {_MAX_FILE_BYTES} bytes")
    try:
        document = json.loads(artifact.read_text(encoding="utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("HAR must be valid UTF-8 JSON") from exc
    log = document.get("log") if isinstance(document, dict) else None
    log = log if isinstance(log, dict) else {}
    entries = log.get("entries", [])
    if not isinstance(entries, list):
        raise ValueError("HAR document must contain log.entries")
    if len(entries) > _MAX_ENTRIES:
        raise ValueError(f"HAR exceeds {_MAX_ENTRIES} entries")

    findings, import_diagnostics = import_har(artifact, target_url)
    finding_by_index = {}
    for finding in findings:
        reference = finding.get("finding_id")
        match = re.fullmatch(r"HAR-(\d{4})", reference or "")
        if match:
            finding_by_index[int(match.group(1))] = finding

    response_by_value: dict[str, list[_Occurrence]] = {}
    request_by_value: dict[str, list[_Occurrence]] = {}
    timing_by_index = {index: _entry_timing(entry) for index, entry in enumerate(entries)}
    response_count = request_json_count = request_path_count = 0
    request_query_count = sensitive_skipped = 0

    for entry_index, finding in sorted(finding_by_index.items()):
        entry = entries[entry_index]
        request = entry.get("request") if isinstance(entry, dict) else {}
        response = entry.get("response") if isinstance(entry, dict) else {}
        request = request if isinstance(request, dict) else {}
        response = response if isinstance(response, dict) else {}
        finding_id = finding["finding_id"]

        response_content = response.get("content") if isinstance(response.get("content"), dict) else {}
        if response_content.get("encoding") != "base64":
            response_json = _read_json_body(
                response_content.get("text"), response_content.get("mimeType")
            )
            if response_json is not None:
                occurrences, paths, skipped = _json_occurrences(
                    response_json, entry_index, finding_id, "response_json"
                )
                sensitive_skipped += skipped
                response_count += len(occurrences)
                for occurrence in occurrences:
                    _append_limited(response_by_value, occurrence)
                if paths:
                    detail = finding.setdefault("detail", {})
                    detail["response_json_paths"] = sorted(set(
                        detail.get("response_json_paths", []) + paths
                    ))

        request_url = request.get("url")
        if isinstance(request_url, str):
            path_values = _path_occurrences(request_url, entry_index, finding_id)
            request_path_count += len(path_values)
            for occurrence in path_values:
                _append_limited(request_by_value, occurrence)
        query_values = _query_occurrences(request, entry_index, finding_id)
        request_query_count += len(query_values)
        for occurrence in query_values:
            _append_limited(request_by_value, occurrence)

        post_data = request.get("postData") if isinstance(request.get("postData"), dict) else {}
        request_json = _read_json_body(post_data.get("text"), post_data.get("mimeType"))
        if request_json is not None:
            occurrences, paths, skipped = _json_occurrences(
                request_json, entry_index, finding_id, "request_json"
            )
            sensitive_skipped += skipped
            request_json_count += len(occurrences)
            for occurrence in occurrences:
                _append_limited(request_by_value, occurrence)
            if paths:
                detail = finding.setdefault("detail", {})
                detail["input_names"] = sorted(set(detail.get("input_names", [])) | set(paths))

    matched_values = response_by_value.keys() & request_by_value.keys()
    value_sort_keys = {
        value: min((item.entry_index, item.location, item.finding_id)
                   for item in response_by_value[value] + request_by_value[value])
        for value in matched_values
    }
    ordered_values = sorted(matched_values, key=lambda value: value_sort_keys[value])
    if len(ordered_values) > _MAX_DEPENDENCIES:
        raise ValueError(f"HAR produces more than {_MAX_DEPENDENCIES} value correlations")

    correlation_work = []
    overflow_count = 0
    ambiguous_value_count = 0
    consumer_response_echo_count = 0
    for value in ordered_values:
        producers = sorted(response_by_value[value],
                           key=lambda item: (item.entry_index, item.location, item.finding_id))
        consumers = sorted(request_by_value[value],
                           key=lambda item: (item.entry_index, item.location, item.finding_id))
        dependency_producers = producers
        overflow = (len(producers) > _MAX_OCCURRENCES_PER_VALUE
                    or len(consumers) > _MAX_OCCURRENCES_PER_VALUE)
        if overflow:
            overflow_count += 1
        producer_events = {item.entry_index for item in producers}
        consumer_events = {item.entry_index for item in consumers}
        if overflow:
            status = "ambiguous_occurrence_limit"
            order = "uncertain"
        elif (
            len(producer_events) == 2
            and len(consumer_events) == 1
            and len(producers) == 2
            and len(consumers) >= 1
            and next(iter(consumer_events)) in producer_events
            and all(item.kind == "query" for item in consumers)
        ):
            consumer_event = next(iter(consumer_events))
            prior_producers = [
                item for item in producers if item.entry_index != consumer_event
            ]
            echoed_producers = [
                item for item in producers if item.entry_index == consumer_event
            ]
            if len(prior_producers) == 1 and len(echoed_producers) == 1:
                consumer = consumers[0]
                prior = prior_producers[0]
                status, order = _correlation_status(
                    prior,
                    consumer,
                    timing_by_index.get(
                        prior.entry_index, _EntryTiming(None, None, None, None)
                    ),
                    timing_by_index.get(
                        consumer.entry_index, _EntryTiming(None, None, None, None)
                    ),
                )
                dependency_producers = prior_producers
                if status in {
                    "unique_temporal_recurrence",
                    "timestamp_supported_array_order_conflict",
                }:
                    consumer_response_echo_count += 1
            else:
                status, order = "ambiguous_multiple_producers", "uncertain"
        elif len(producer_events) > 1 and len(consumer_events) > 1:
            status = "ambiguous_multiple_producers_and_consumers"
            order = "uncertain"
        elif len(producer_events) > 1:
            status = "ambiguous_multiple_producers"
            order = "uncertain"
        elif len(consumer_events) > 1:
            status = "ambiguous_multiple_consumers"
            order = "uncertain"
        else:
            producer = producers[0]
            consumer = consumers[0]
            status, order = _correlation_status(
                producer, consumer,
                timing_by_index.get(producer.entry_index, _EntryTiming(None, None, None, None)),
                timing_by_index.get(consumer.entry_index, _EntryTiming(None, None, None, None)),
            )
        if status.startswith("ambiguous_"):
            ambiguous_value_count += 1
        correlation_work.append({
            "correlation_id": _value_correlation_id(producers, consumers),
            "value": value,
            "producers": producers,
            "dependency_producers": dependency_producers,
            "consumers": consumers,
            "status": status,
            "capture_order_relation": order,
        })

    # Template only path segments that participated in a detected recurrence.
    correlated_path_segments: dict[str, set[int]] = {}
    for item in correlation_work:
        for occurrence in item["consumers"]:
            match = _PATH_LOCATION.fullmatch(occurrence.location)
            if match:
                correlated_path_segments.setdefault(occurrence.finding_id, set()).add(
                    int(match.group(1))
                )
    for finding_id, indexes in correlated_path_segments.items():
        finding = next(item for item in findings if item["finding_id"] == finding_id)
        parsed_url = urlsplit(finding["value"])
        segments = parsed_url.path.split("/")
        for index in indexes:
            if 0 <= index < len(segments):
                segments[index] = "{opaque}"
        template = "/".join(segments)
        finding["value"] = f"{parsed_url.scheme}://{parsed_url.netloc}{template}"
        finding.setdefault("detail", {})["route_template"] = template

    principal_context = reconstruct_principal_context(entries, finding_by_index)
    contexts_by_finding = {
        finding_id: (principal_ref, session_ref)
        for finding_id, principal_ref, session_ref in principal_context.observation_contexts
    }
    observations = [observation_from_finding(item) for item in findings]
    if any(item is None for item in observations):
        raise ValueError("HAR importer produced an unusable route observation")
    observations = [
        replace(item, principal_ref=contexts_by_finding[item.source_reference][0],
                session_ref=contexts_by_finding[item.source_reference][1])
        if item.source_reference in contexts_by_finding else item
        for item in observations
    ]
    inventory = build_operation_inventory(observations)
    resource_salt = secrets.token_bytes(32)
    observation_by_reference = {
        item.source_reference: item for item in inventory.observations
        if item.source_reference is not None
    }
    operation_by_observation = {
        observation_id: operation.operation_id
        for operation in inventory.operations
        for observation_id in operation.observation_ids
    }
    operation_by_id = {item.operation_id: item for item in inventory.operations}
    resource_identity_inferences, inferred_resource_claims = _infer_resource_identity(
        correlation_work,
        timing_by_index,
        {index: entry for index, entry in enumerate(entries)},
        observation_by_reference,
        operation_by_observation,
        operation_by_id,
        resource_salt,
    )
    authorization_grant_inferences = _infer_authorization_grants(
        entries,
        observation_by_reference,
        operation_by_observation,
        operation_by_id,
        principal_context.evidence,
        timing_by_index,
        resource_salt,
    )

    correlations = []
    candidates = []
    for item in correlation_work:
        all_occurrences = [(occurrence, "producer_response")
                           for occurrence in item["producers"]]
        all_occurrences.extend((occurrence, "consumer_request")
                               for occurrence in item["consumers"])
        participants = tuple(
            PassiveValueOccurrence(
                occurrence.finding_id,
                observation_by_reference.get(occurrence.finding_id).observation_id
                if observation_by_reference.get(occurrence.finding_id) else None,
                operation_by_observation.get(
                    observation_by_reference[occurrence.finding_id].observation_id
                ) if occurrence.finding_id in observation_by_reference else None,
                occurrence.entry_index,
                occurrence.location,
                role,
            )
            for occurrence, role in all_occurrences
        )
        causal_producers = item.get("dependency_producers", item["producers"])
        producer = causal_producers[0]
        consumer = item["consumers"][0]
        producer_timing = timing_by_index.get(
            producer.entry_index, _EntryTiming(None, None, None, None)
        )
        consumer_timing = timing_by_index.get(
            consumer.entry_index, _EntryTiming(None, None, None, None)
        )
        correlations.append(PassiveValueCorrelation(
            item["correlation_id"],
            item["status"],
            participants,
            item["capture_order_relation"],
            producer_timing.started_text,
            producer_timing.completed_text,
            consumer_timing.started_text,
        ))

        if item["status"] not in {
            "unique_temporal_recurrence", "timestamp_supported_array_order_conflict"
        }:
            continue
        producer_id = producer.finding_id
        consumer_entries = {entry for entry in {part.entry_index for part in item["consumers"]}}
        if len(consumer_entries) != 1:
            continue
        consumer_id = item["consumers"][0].finding_id
        producer_observation = observation_by_reference.get(producer_id)
        consumer_observation = observation_by_reference.get(consumer_id)
        if producer_observation is None or consumer_observation is None:
            continue
        producer_operation_id = operation_by_observation.get(producer_observation.observation_id)
        consumer_operation_id = operation_by_observation.get(consumer_observation.observation_id)
        if producer_operation_id is None or consumer_operation_id is None:
            continue
        producer_locations = sorted({part.location for part in causal_producers})
        by_kind: dict[str, set[str]] = {}
        for part in item["consumers"]:
            if part.kind == "path":
                kind = "response_to_path"
            elif part.kind == "query":
                kind = "response_to_query"
            else:
                kind = "response_to_json_body"
            by_kind.setdefault(kind, set()).add(part.location)
        for kind, locations in sorted(by_kind.items()):
            producer_location = ",".join(producer_locations)
            consumer_location = ",".join(sorted(locations))
            candidate_identity = json.dumps(
                [item["correlation_id"], producer_id, consumer_id, kind,
                 producer_location, consumer_location], separators=(",", ":")
            )
            dependency_id = "DC-" + sha256(candidate_identity.encode()).hexdigest()[:16]
            interpretation = (
                "response_value_to_path_value_flow" if kind == "response_to_path"
                else "producer_consumer_dependency_candidate"
            )
            candidates.append(OperationDependencyCandidate(
                dependency_id,
                item["correlation_id"],
                producer_id,
                consumer_id,
                producer_observation.observation_id,
                consumer_observation.observation_id,
                producer_operation_id,
                consumer_operation_id,
                producer_location,
                consumer_location,
                kind,
                interpretation,
                "not_established",
                "producer_response_completed_before_consumer_request",
                item["capture_order_relation"],
                producer_completed_at=producer_timing.completed_text,
                consumer_started_at=consumer_timing.started_text,
            ))

    relationship_model = build_resource_relationship_model(inventory, inferred_resource_claims)
    interaction_links = tuple(
        InteractionLink(
            link_id=item.dependency_id,
            producer_operation_id=item.producer_operation_id,
            consumer_operation_id=item.consumer_operation_id,
            producer_observation_id=item.producer_observation_id,
            consumer_observation_id=item.consumer_observation_id,
            producer_location=item.producer_location,
            consumer_location=item.consumer_location,
            value_ref=item.value_correlation_id,
            capture_order_relation=item.capture_order_relation,
            producer_completed_at=item.producer_completed_at,
            consumer_started_at=item.consumer_started_at,
        )
        for item in candidates
        if item.correlation_kind in {"response_to_path", "response_to_query"}
        and item.capture_order_relation == "producer_before_consumer"
        and item.producer_completed_at is not None
        and item.consumer_started_at is not None
    )
    status_counts: dict[str, int] = {}
    for correlation in correlations:
        status_counts[correlation.status] = status_counts.get(correlation.status, 0) + 1
    diagnostics = {
        **import_diagnostics,
        **principal_context.diagnostics,
        "har_entry_count": len(entries),
        "response_json_reference_count": response_count,
        "request_json_reference_count": request_json_count,
        "request_path_reference_count": request_path_count,
        "request_query_reference_count": request_query_count,
        "matched_value_correlation_count": len(correlations),
        "matched_opaque_reference_count": len(correlations),
        "correlation_status_counts": status_counts,
        "ambiguous_repeated_value_count": ambiguous_value_count,
        "consumer_response_echo_count": consumer_response_echo_count,
        "correlation_occurrence_limit_count": overflow_count,
        "dependency_candidate_count": len(candidates),
        "dependency_count": len(candidates),
        "resource_identity_inference_count": len(resource_identity_inferences),
        "inferred_resource_claim_count": len(inferred_resource_claims),
        "authorization_grant_inference_count": len(authorization_grant_inferences),
        "matched_reference_values_retained": False,
    }
    return PassiveDependencyResult(
        inventory,
        tuple(correlations),
        tuple(sorted(candidates, key=lambda item: item.dependency_id)),
        relationship_model,
        diagnostics,
        interaction_links,
        principal_context.evidence,
        resource_identity_inferences,
        authorization_grant_inferences,
    )


def longest_workflow_paths(result: PassiveDependencyResult, *, max_edges: int = 8) -> list[dict]:
    """Compose simple directed operation paths from dependency candidates."""
    if type(max_edges) is not int or not 1 <= max_edges <= 12:
        raise ValueError("max_edges must be between 1 and 12")
    operation_by_id = {item.operation_id: item for item in result.inventory.operations}
    adjacency = {operation_id: set() for operation_id in operation_by_id}
    edge_ids = {}
    for edge in result.dependency_candidates:
        adjacency.setdefault(edge.producer_operation_id, set()).add(edge.consumer_operation_id)
        edge_ids.setdefault(
            (edge.producer_operation_id, edge.consumer_operation_id), set()
        ).add(edge.dependency_id)
    paths = set()

    def walk(current: str, path: tuple[str, ...]) -> None:
        paths.add(path)
        if len(path) >= max_edges + 1:
            return
        for child in sorted(adjacency.get(current, ())):
            if child not in path:
                walk(child, path + (child,))

    for operation_id in sorted(adjacency):
        walk(operation_id, (operation_id,))
    longest = max((len(path) for path in paths), default=0)
    selected = sorted(path for path in paths if len(path) == longest)
    output = []
    for path in selected:
        edge_path = [
            sorted(edge_ids[(left, right)])
            for left, right in zip(path, path[1:])
        ]
        output.append({
            "operation_ids": list(path),
            "routes": [operation_by_id[item].route_template for item in path],
            "methods": [operation_by_id[item].method for item in path],
            "dependency_ids_by_step": edge_path,
            "node_count": len(path),
        })
    return output
