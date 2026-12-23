"""Infer opaque producer-consumer dependencies from passive HAR records.

Only JSON scalar recurrences are compared. Matched values stay in memory and
are replaced by inventory-scoped opaque references in the returned evidence.
A response-to-path recurrence can suggest a resource reference. A response-to
JSON-body recurrence records data flow without asserting resource identity.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

from evidence.records import OperationInventory, build_operation_inventory, observation_from_finding
from evidence.relationships import ResourceRelationshipClaim, ResourceRelationshipModel
from evidence.relationships import build_resource_relationship_model
from normalize.imported_specs import import_har

_MAX_FILE_BYTES = 16 * 1024 * 1024
_MAX_JSON_TEXT_BYTES = 256 * 1024
_MAX_ENTRIES = 3000
_MAX_JSON_DEPTH = 10
_MAX_JSON_SCALARS_PER_BODY = 500
_MAX_OCCURRENCES_PER_VALUE = 16
_MAX_PAIRS_PER_VALUE = 64
_MAX_DEPENDENCIES = 5000
_REFERENCE_VALUE = re.compile(r"[A-Za-z0-9_-]{6,128}\Z")
_SENSITIVE_KEY = re.compile(
    r"(?:auth|cookie|password|passwd|secret|token|csrf|email|phone|session|credential|api[_-]?key)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class PassiveDependency:
    dependency_id: str
    producer_finding_id: str
    consumer_finding_id: str
    producer_observation_id: str
    consumer_observation_id: str
    producer_operation_id: str
    consumer_operation_id: str
    opaque_reference: str
    producer_location: str
    consumer_location: str
    correlation_kind: str
    interpretation: str
    evidence_basis: str = "passive_exact_value_recurrence"


@dataclass(frozen=True)
class PassiveDependencyResult:
    inventory: OperationInventory
    dependencies: tuple[PassiveDependency, ...]
    resource_claims: tuple[ResourceRelationshipClaim, ...]
    resource_relationships: ResourceRelationshipModel
    diagnostics: dict


@dataclass(frozen=True)
class _Occurrence:
    entry_index: int
    finding_id: str
    value: str
    location: str
    kind: str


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


def _path_reference_indexes(url: str) -> set[int]:
    try:
        segments = urlsplit(url).path.split("/")
    except ValueError:
        return set()
    return {
        index for index, segment in enumerate(segments)
        if _reference_value(unquote(segment)) is not None
    }


def infer_passive_dependencies_from_har(path: str | Path, target_url: str) -> PassiveDependencyResult:
    """Extract value-reuse dependencies from a local HAR without retaining values.

    The HAR entry order supplies temporal order. The only positive signal is an
    exact, sufficiently specific JSON scalar in an earlier response that is
    reused in a later same-origin request path or JSON body. Common short values,
    query values, headers, cookies, and fields with sensitive names are ignored.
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
    path_segments_by_finding: dict[str, set[int]] = {}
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
                    response_by_value.setdefault(occurrence.value, []).append(occurrence)
                if paths:
                    detail = finding.setdefault("detail", {})
                    detail["response_json_paths"] = sorted(set(
                        detail.get("response_json_paths", []) + paths
                    ))

        request_url = request.get("url")
        if isinstance(request_url, str):
            path_segments_by_finding[finding_id] = _path_reference_indexes(request_url)
            path_values = _path_occurrences(request_url, entry_index, finding_id)
            request_path_count += len(path_values)
            for occurrence in path_values:
                request_by_value.setdefault(occurrence.value, []).append(occurrence)

        post_data = request.get("postData") if isinstance(request.get("postData"), dict) else {}
        request_json = _read_json_body(post_data.get("text"), post_data.get("mimeType"))
        if request_json is not None:
            occurrences, paths, skipped = _json_occurrences(
                request_json, entry_index, finding_id, "request_json"
            )
            sensitive_skipped += skipped
            request_json_count += len(occurrences)
            for occurrence in occurrences:
                request_by_value.setdefault(occurrence.value, []).append(occurrence)
            if paths:
                detail = finding.setdefault("detail", {})
                detail["input_names"] = sorted(set(detail.get("input_names", [])) | set(paths))

    grouped = {}
    ambiguous_values = 0
    for value in response_by_value.keys() & request_by_value.keys():
        produced = sorted(response_by_value[value], key=lambda item: (item.entry_index, item.location))
        consumed = sorted(request_by_value[value], key=lambda item: (item.entry_index, item.location))
        if (len(produced) > _MAX_OCCURRENCES_PER_VALUE
                or len(consumed) > _MAX_OCCURRENCES_PER_VALUE):
            ambiguous_values += 1
            continue
        pair_count = sum(left.entry_index < right.entry_index
                         for left in produced for right in consumed)
        if pair_count > _MAX_PAIRS_PER_VALUE:
            ambiguous_values += 1
            continue
        for left in produced:
            for right in consumed:
                if left.entry_index >= right.entry_index:
                    continue
                correlation_kind = (
                    "response_to_path" if right.kind == "path" else "response_to_json_body"
                )
                key = (left.finding_id, right.finding_id, value, correlation_kind)
                group = grouped.setdefault(key, {"producer": set(), "consumer": set()})
                group["producer"].add(left.location)
                group["consumer"].add(right.location)
                if len(grouped) > _MAX_DEPENDENCIES:
                    raise ValueError(f"HAR produces more than {_MAX_DEPENDENCIES} dependency links")

    first_occurrence = {}
    for (producer_id, _consumer_id, value, _kind), group in grouped.items():
        producer_index = int(producer_id[4:])
        source_location = min(group["producer"])
        sort_key = (producer_index, source_location, value)
        first_occurrence[value] = min(first_occurrence.get(value, sort_key), sort_key)
    reference_by_value = {
        value: f"R-auto-{index:04d}"
        for index, (value, _sort_key) in enumerate(
            sorted(first_occurrence.items(), key=lambda item: item[1]), start=1
        )
    }

    for finding_id, segment_indexes in path_segments_by_finding.items():
        finding = next(item for item in findings if item["finding_id"] == finding_id)
        parsed_url = urlsplit(finding["value"])
        safe_path = parsed_url.path
        segments = safe_path.split("/")
        for index in segment_indexes:
            if 0 <= index < len(segments):
                segments[index] = "{opaque}"
        sanitized_path = "/".join(segments)
        finding["value"] = f"{parsed_url.scheme}://{parsed_url.netloc}{sanitized_path}"
        finding.setdefault("detail", {})["route_template"] = sanitized_path

    observations = [observation_from_finding(item) for item in findings]
    if any(item is None for item in observations):
        raise ValueError("HAR importer produced an unusable route observation")
    inventory = build_operation_inventory(observations)
    observation_by_reference = {
        item.source_reference: item for item in inventory.observations
    }
    operation_by_observation = {
        observation_id: operation
        for operation in inventory.operations
        for observation_id in operation.observation_ids
    }

    dependencies = []
    claims = []
    for key, group in sorted(grouped.items()):
        producer_id, consumer_id, value, kind = key
        producer = observation_by_reference[producer_id]
        consumer = observation_by_reference[consumer_id]
        producer_operation = operation_by_observation[producer.observation_id]
        consumer_operation = operation_by_observation[consumer.observation_id]
        if producer_operation.operation_id == consumer_operation.operation_id:
            continue
        producer_location = ",".join(sorted(group["producer"]))
        consumer_location = ",".join(sorted(group["consumer"]))
        opaque_reference = reference_by_value[value]
        identity = json.dumps(
            [producer_id, consumer_id, opaque_reference, kind,
             producer_location, consumer_location],
            separators=(",", ":"),
        )
        dependency_id = "PD-" + sha256(identity.encode()).hexdigest()[:16]
        interpretation = (
            "resource_reference_candidate" if kind == "response_to_path"
            else "producer_consumer_dependency"
        )
        dependencies.append(PassiveDependency(
            dependency_id,
            producer_id,
            consumer_id,
            producer.observation_id,
            consumer.observation_id,
            producer_operation.operation_id,
            consumer_operation.operation_id,
            opaque_reference,
            producer_location,
            consumer_location,
            kind,
            interpretation,
        ))
        if kind == "response_to_path":
            claims.append(ResourceRelationshipClaim(
                producer.observation_id,
                consumer.observation_id,
                opaque_reference,
                opaque_reference,
                "same_resource",
                "inferred",
            ))

    relationship_model = build_resource_relationship_model(inventory, claims)
    diagnostics = {
        **import_diagnostics,
        "har_entry_count": len(entries),
        "response_json_reference_count": response_count,
        "request_json_reference_count": request_json_count,
        "request_path_reference_count": request_path_count,
        "matched_opaque_reference_count": len(reference_by_value),
        "ambiguous_repeated_value_count": ambiguous_values,
        "dependency_count": len(dependencies),
        "inferred_resource_claim_count": len(claims),
        "matched_reference_values_retained": False,
    }
    return PassiveDependencyResult(
        inventory,
        tuple(sorted(dependencies, key=lambda item: item.dependency_id)),
        tuple(claims),
        relationship_model,
        diagnostics,
    )


def longest_workflow_paths(result: PassiveDependencyResult, *, max_edges: int = 8) -> list[dict]:
    """Compose simple directed operation paths without assigning a security meaning."""
    if type(max_edges) is not int or not 1 <= max_edges <= 12:
        raise ValueError("max_edges must be between 1 and 12")
    operation_by_id = {item.operation_id: item for item in result.inventory.operations}
    adjacency = {operation_id: set() for operation_id in operation_by_id}
    edge_ids = {}
    for edge in result.dependencies:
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
