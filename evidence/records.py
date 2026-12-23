"""Passive operation inventory built from metadata in existing findings.

This module does not construct hypotheses or issue requests. It keeps each
observation so a merged operation never loses its source or context.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import ipaddress
import json
import re
from urllib.parse import urlsplit


_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
_ENDPOINT_TYPES = {"endpoint", "hidden_endpoint", "discovered_endpoint"}
_FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.\[\]-]{0,79}\Z")
_REFERENCE = re.compile(r"[A-Za-z0-9_-]{1,80}\Z")
_OPAQUE_SEGMENT = re.compile(r"[A-Za-z0-9_-]{24,}\Z")
_NUMERIC_IDENTIFIER = re.compile(r"[0-9]{5,}\Z")
_MEDIA_TYPE = re.compile(r"[a-z0-9.+-]+/[a-z0-9.+-]+\Z")
_PRINCIPAL_REF = re.compile(r"P-[A-Za-z0-9_-]{1,64}\Z")
_SESSION_REF = re.compile(r"S-[A-Za-z0-9_-]{1,64}\Z")
_BAD_PERCENT_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_TEMPLATE_VARIABLE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}\Z")
_SCANNER_SOURCES = {"katana", "ffuf", "nuclei", "arjun"}
_OPERATION_ROLES = {"registration", "authentication", "object_create", "object_read", "privileged_access"}
_FIELD_SEMANTICS = {"identity", "credential", "privilege", "authorization_level",
                    "principal_id", "object_id", "owner_id", "auth_token", "marker"}


@dataclass(frozen=True)
class EvidenceObservation:
    observation_id: str
    source: str
    source_reference: str | None
    observation_mode: str
    verification_state: str
    evidence_kinds: tuple[str, ...]
    origin: str | None
    observed_route: str | None
    route_template: str | None
    route_template_issue: str | None
    method: str | None
    request_fields: tuple[str, ...] = ()
    response_fields: tuple[str, ...] = ()
    request_media_type: str | None = None
    response_media_type: str | None = None
    response_status: int | None = None
    principal_ref: str | None = None
    session_ref: str | None = None
    operation_role: str | None = None
    field_semantics: tuple[tuple[str, str], ...] = ()

    def __post_init__(self):
        _validate_context_refs(self.principal_ref, self.session_ref)


@dataclass(frozen=True)
class FieldSupport:
    name: str
    observation_ids: tuple[str, ...]


@dataclass(frozen=True)
class ObservationContext:
    observation_id: str
    principal_ref: str | None
    session_ref: str | None

    def __post_init__(self):
        _validate_context_refs(self.principal_ref, self.session_ref)


@dataclass(frozen=True)
class ApplicationOperation:
    operation_id: str
    origin: str
    route_template: str
    method: str
    observation_ids: tuple[str, ...]
    request_field_support: tuple[FieldSupport, ...]
    response_field_support: tuple[FieldSupport, ...]
    contexts: tuple[ObservationContext, ...]


@dataclass(frozen=True)
class OperationInventory:
    observations: tuple[EvidenceObservation, ...]
    operations: tuple[ApplicationOperation, ...]
    unresolved_observation_ids: tuple[str, ...]


def _validate_context_refs(principal_ref: str | None, session_ref: str | None) -> None:
    if principal_ref is not None and (
        not isinstance(principal_ref, str) or not _PRINCIPAL_REF.fullmatch(principal_ref)
    ):
        raise ValueError("principal_ref must be an opaque P- reference")
    if session_ref is not None and (
        not isinstance(session_ref, str) or not _SESSION_REF.fullmatch(session_ref)
    ):
        raise ValueError("session_ref must be an opaque S- reference")


def _names(*values: object) -> tuple[str, ...]:
    names = set()
    for value in values:
        if isinstance(value, str):
            value = [value]
        if isinstance(value, (list, tuple, set)):
            names.update(item for item in value
                         if isinstance(item, str) and _FIELD_NAME.fullmatch(item))
    return tuple(sorted(names))


def _source_state(source: str) -> tuple[str, str]:
    if source in _SCANNER_SOURCES or source.startswith("katana_"):
        return "scanner_output", "reported"
    if source == "openapi":
        return "imported_documentation", "documented"
    if source in {"har", "adaptive_validator"}:
        return "recorded_transaction", "recorded"
    return "unknown", "unknown"


def _canonical_origin(url) -> str | None:
    scheme = url.scheme.lower()
    if scheme not in {"http", "https"} or not url.hostname:
        return None
    host = url.hostname.rstrip(".").lower()
    if not host:
        return None
    try:
        if ":" in host:
            host = f"[{ipaddress.IPv6Address(host).compressed}]"
        else:
            host = host.encode("idna").decode("ascii").lower()
        port = url.port
    except (UnicodeError, ValueError):
        return None
    default_port = 80 if scheme == "http" else 443
    return f"{scheme}://{host}" + (f":{port}" if port is not None and port != default_port else "")


def _display_route(path: str) -> str:
    return "/".join(
        "{identifier}" if _NUMERIC_IDENTIFIER.fullmatch(part) else
        "{opaque}" if _OPAQUE_SEGMENT.fullmatch(part) else part
        for part in (path or "/").split("/")
    )


def _validated_route_template(value: object) -> str | None:
    if (not isinstance(value, str) or not value.startswith("/") or value.startswith("//")
            or len(value) > 2048 or any(char.isspace() or ord(char) < 32 or ord(char) == 127
                                     for char in value)
            or any(char in value for char in ("?", "#", "\\"))
            or _BAD_PERCENT_ESCAPE.search(value)):
        return None
    for segment in value.split("/"):
        if segment in {".", ".."}:
            return None
        if ("{" in segment or "}" in segment) and not _TEMPLATE_VARIABLE.fullmatch(segment):
            return None
    return _display_route(value)


def _template_matches_path(template: str, path: str) -> bool:
    template_segments = template.split("/")
    path_segments = path.split("/")
    if len(template_segments) != len(path_segments):
        return False
    return all(
        bool(actual) if _TEMPLATE_VARIABLE.fullmatch(expected) else expected == actual
        for expected, actual in zip(template_segments, path_segments)
    )


def _media_type(value: object) -> str | None:
    media_type = str(value or "").partition(";")[0].strip().lower()
    return media_type if _MEDIA_TYPE.fullmatch(media_type) else None


def observation_from_finding(finding: dict) -> EvidenceObservation | None:
    """Copy bounded protocol metadata without query, header, cookie, or body values."""
    if not isinstance(finding, dict) or finding.get("type") not in _ENDPOINT_TYPES:
        return None
    raw_url = str(finding.get("value") or "")
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in raw_url):
        return None
    try:
        url = urlsplit(raw_url)
    except ValueError:
        return None
    origin = _canonical_origin(url)
    if origin is None:
        return None
    observed_route = _display_route(url.path or "/")
    detail = finding.get("detail") if isinstance(finding.get("detail"), dict) else {}
    context = finding.get("response_context") if isinstance(finding.get("response_context"), dict) else {}
    supplied_template = detail.get("route_template")
    route_template = (observed_route if supplied_template is None
                      else _validated_route_template(supplied_template))
    route_template_issue = None
    if supplied_template is not None:
        if route_template is None:
            route_template_issue = "invalid_supplied_template"
        elif not _template_matches_path(supplied_template, url.path or "/"):
            route_template = None
            route_template_issue = "template_does_not_match_observed_route"
    raw_method = str(detail.get("method") or "").upper()
    method = raw_method if raw_method in _METHODS else None
    request_fields = _names(detail.get("input_names"), detail.get("body_fields"),
                            detail.get("parameter_names"))
    response_fields = _names(detail.get("response_json_paths"),
                             context.get("response_json_paths"), context.get("json_top_level_keys"))
    raw_role = detail.get("operation_role")
    operation_role = (raw_role.casefold() if isinstance(raw_role, str)
                      and raw_role.casefold() in _OPERATION_ROLES else None)
    raw_semantics = detail.get("field_semantics")
    field_semantics = tuple(sorted((name, meaning.casefold())
                                   for name, meaning in raw_semantics.items()
                                   if isinstance(name, str) and _FIELD_NAME.fullmatch(name)
                                   and isinstance(meaning, str)
                                   and meaning.casefold() in _FIELD_SEMANTICS)) if isinstance(raw_semantics, dict) and len(raw_semantics) <= 80 else ()
    request_media_type = _media_type(detail.get("content_type"))
    response_media_type = _media_type(context.get("media_type"))
    status = context.get("status")
    if type(status) is not int or not 100 <= status <= 599:
        status = None
    source = str(finding.get("source") or "unknown").lower()
    observation_mode, verification_state = _source_state(source)
    evidence_kinds = ["route"]
    if method:
        evidence_kinds.append("method")
    if request_fields:
        evidence_kinds.append("request_fields")
    if response_fields:
        evidence_kinds.append("response_fields")
    if status is not None:
        evidence_kinds.append("response_status")
    if operation_role:
        evidence_kinds.append("declared_operation_role")
    if field_semantics:
        evidence_kinds.append("declared_field_semantics")
    raw_reference = finding.get("finding_id")
    source_reference = (raw_reference if isinstance(raw_reference, str)
                        and _REFERENCE.fullmatch(raw_reference) else None)
    record = {
        "source": source, "source_reference": source_reference,
        "origin": origin, "observed_route": observed_route,
        "route_template": route_template, "route_template_issue": route_template_issue,
        "method": method,
        "request_fields": request_fields, "response_fields": response_fields,
        "request_media_type": request_media_type, "response_media_type": response_media_type,
        "response_status": status,
        "operation_role": operation_role, "field_semantics": field_semantics,
    }
    digest = sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()[:16]
    return EvidenceObservation(
        observation_id=f"EO-{digest}", source=source, source_reference=source_reference,
        observation_mode=observation_mode, verification_state=verification_state,
        evidence_kinds=tuple(evidence_kinds),
        origin=origin, observed_route=observed_route,
        route_template=route_template, route_template_issue=route_template_issue,
        method=method,
        request_fields=request_fields, response_fields=response_fields,
        request_media_type=request_media_type, response_media_type=response_media_type,
        response_status=status,
        operation_role=operation_role, field_semantics=field_semantics,
    )


def _field_support(observations: list[EvidenceObservation], attribute: str):
    support: dict[str, set[str]] = {}
    for observation in observations:
        for name in getattr(observation, attribute):
            support.setdefault(name, set()).add(observation.observation_id)
    return tuple(FieldSupport(name, tuple(sorted(ids))) for name, ids in sorted(support.items()))


def build_operation_inventory(observations: list[EvidenceObservation]) -> OperationInventory:
    """Group known method-specific operations while retaining source evidence."""
    by_id: dict[str, EvidenceObservation] = {}
    for observation in observations:
        previous = by_id.get(observation.observation_id)
        if previous is not None and previous != observation:
            raise ValueError("conflicting observation IDs")
        by_id[observation.observation_id] = observation
    ordered = tuple(by_id[key] for key in sorted(by_id))
    groups: dict[tuple[str, str, str], list[EvidenceObservation]] = {}
    unresolved = []
    for observation in ordered:
        if not observation.origin or not observation.route_template or not observation.method:
            unresolved.append(observation.observation_id)
            continue
        groups.setdefault((observation.origin, observation.route_template, observation.method), []).append(observation)
    operations = []
    for (origin, route_template, method), members in sorted(groups.items()):
        key = json.dumps([origin, route_template, method], separators=(",", ":"))
        operation_id = "OP-" + sha256(key.encode()).hexdigest()[:16]
        operations.append(ApplicationOperation(
            operation_id=operation_id, origin=origin, route_template=route_template, method=method,
            observation_ids=tuple(item.observation_id for item in members),
            request_field_support=_field_support(members, "request_fields"),
            response_field_support=_field_support(members, "response_fields"),
            contexts=tuple(ObservationContext(item.observation_id, item.principal_ref, item.session_ref)
                           for item in members),
        ))
    return OperationInventory(ordered, tuple(operations), tuple(unresolved))
