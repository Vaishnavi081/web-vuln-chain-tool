"""Infer bounded, opaque value correlations from passive HAR records.

Exact response-value recurrence is evidence of value reuse. It can support a
workflow dependency candidate only when one producer event and one consumer
event are unambiguous and HAR timing shows the producer response completed
before the consumer request began. It also binds explicit successful session
responses to later matching Authorization requests, retaining opaque principal
references and source provenance. It does not establish resource identity or
security impact.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

from evidence.records import OperationInventory, build_operation_inventory, observation_from_finding
from evidence.relationships import ResourceRelationshipModel, build_resource_relationship_model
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
    response_count = request_json_count = request_path_count = sensitive_skipped = 0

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
    for value in ordered_values:
        producers = sorted(response_by_value[value],
                           key=lambda item: (item.entry_index, item.location, item.finding_id))
        consumers = sorted(request_by_value[value],
                           key=lambda item: (item.entry_index, item.location, item.finding_id))
        overflow = (len(producers) > _MAX_OCCURRENCES_PER_VALUE
                    or len(consumers) > _MAX_OCCURRENCES_PER_VALUE)
        if overflow:
            overflow_count += 1
        producer_events = {item.entry_index for item in producers}
        consumer_events = {item.entry_index for item in consumers}
        if overflow:
            status = "ambiguous_occurrence_limit"
            order = "uncertain"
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
    observation_by_reference = {
        item.source_reference: item for item in inventory.observations
        if item.source_reference is not None
    }
    operation_by_observation = {
        observation_id: operation.operation_id
        for operation in inventory.operations
        for observation_id in operation.observation_ids
    }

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
        producer = item["producers"][0]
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
        producer_locations = sorted({part.location for part in item["producers"]})
        by_kind: dict[str, set[str]] = {}
        for part in item["consumers"]:
            kind = "response_to_path" if part.kind == "path" else "response_to_json_body"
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

    relationship_model = build_resource_relationship_model(inventory, [])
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
        if item.correlation_kind == "response_to_path"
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
        "matched_value_correlation_count": len(correlations),
        "matched_opaque_reference_count": len(correlations),
        "correlation_status_counts": status_counts,
        "ambiguous_repeated_value_count": ambiguous_value_count,
        "correlation_occurrence_limit_count": overflow_count,
        "dependency_candidate_count": len(candidates),
        "dependency_count": len(candidates),
        "inferred_resource_claim_count": 0,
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
